//! The multi-cycle soak: four correct nodes run through repeated cycles of a
//! network fault, its heal, and a crash and restart, then every node's
//! database is reopened from its partitions and read back.
//!
//! Each cycle cuts one node off the network while the other three, a quorum,
//! apply new heights; restores its links and waits until every node, the cut
//! one included, applies new heights; then crashes and restarts another node
//! and waits for new heights again. Pruning is off, so a node that fell
//! behind can always catch up, and every wait is for progress a fault-free
//! network must make.
//!
//! After the last cycle every link is cut, and the soak waits until every
//! node applied every height it was delivered and none recorded anything for
//! a quiet period, so no engine is applying a height it has not recorded.
//! I20 is checked, every engine stops, and the end-of-run invariants of the
//! restart driver run over the nodes' observations. Each node's
//! database is then opened at its latest checkpoint, outside any engine. Its
//! root must be one the correct nodes applied at some height (I2), that
//! height no lower than the highest the node applied less its
//! acknowledgement window, which the node had made durable, and no higher
//! than that highest (I13), and its state the closed form of that height
//! (I14).

use super::{
    NUM_IDENTITIES, QMDB_PAGE_SIZE,
    backend::{Backend, Databases, FoldPlan, plant},
    input::StatefulRestartsFuzzInput,
    invariants::{self, Counts, EngineObservations},
    knobs::ClusterSettings,
    liveness,
    marshal::{Marshal, Standard},
    runner::{self, CorrectEngine, LINK, NodeConfig},
    sizes,
    stack::PipelineConfig,
    storage_io, yielding_sync,
};
use commonware_consensus::types::TermLength;
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{FuzzRng, NZU32};
use std::time::Duration;

/// The cycles one soak runs.
const CYCLES: usize = 3;

/// The heights every waited node applies in each phase of a cycle, above the
/// highest any node had applied when the phase began.
const HEIGHTS: u64 = 2;

/// The longest one phase waits for its heights.
const PHASE_WAIT: Duration = Duration::from_secs(60);

/// How long a restarted node stays down.
const DOWNTIME: Duration = Duration::from_millis(500);

/// What one soak checked: the end-of-run counts, the height each node's
/// reopened database was read back at, and the height each node had made
/// durable, which that one could not fall below.
struct Soaked {
    counts: Counts,
    reopened: Vec<u64>,
    durable: Vec<u64>,
}

/// A fault at the observation boundary of one node's reopened database, with
/// every check unchanged.
#[derive(Clone, Copy, Debug)]
enum Planted {
    /// The root that node's reopened read-back checks against has one byte
    /// flipped ([`plant::Observed::RootCorrupted`]).
    RootCorrupted(usize),
    /// That node's reopened database reads as the checkpoint of the lowest
    /// height above genesis it applied, one every later cycle moved past.
    Stale(usize),
    /// That node's highest application goes unrecorded, as for an engine
    /// that made a height durable without reporting it: the reopen reads the
    /// highest height the node applied as one lower.
    Unrecorded(usize),
}

/// Waits until every node of `waited` applied [`HEIGHTS`] above the highest
/// height any node had applied, and panics naming `phase` if one did not
/// within [`PHASE_WAIT`].
async fn advance(
    context: &deterministic::Context,
    observations: &[EngineObservations],
    waited: &[usize],
    phase: &str,
) {
    let target = observations
        .iter()
        .map(EngineObservations::max_applied)
        .max()
        .unwrap_or(0)
        + HEIGHTS;
    let reached = runner::wait_for_progress(context, PHASE_WAIT, || {
        waited
            .iter()
            .all(|node| observations[*node].max_applied() >= target)
    })
    .await;
    let applied: Vec<u64> = observations
        .iter()
        .map(EngineObservations::max_applied)
        .collect();
    assert!(
        reached,
        "soak stalled {phase}: nodes {waited:?} did not reach height {target}, applied {applied:?}"
    );
}

/// Removes every link between `node` and the other participants when `up`
/// is false, and restores each at [`LINK`] when it is true.
async fn set_links<M: Marshal>(cluster: &runner::Cluster<M>, node: usize, up: bool) {
    let oracle = &cluster.oracle;
    let cut = &cluster.participants[node];
    for (index, peer) in cluster.participants.iter().enumerate() {
        if index == node {
            continue;
        }
        for (sender, receiver) in [(cut, peer), (peer, cut)] {
            if up {
                oracle
                    .add_link(sender.clone(), receiver.clone(), LINK)
                    .await
                    .expect("a removed link is restored");
            } else {
                oracle
                    .remove_link(sender.clone(), receiver.clone())
                    .await
                    .expect("a link is removed");
            }
        }
    }
}

/// Removes every link of the network, so no message reaches any node.
pub(super) async fn cut_all<M: Marshal>(cluster: &runner::Cluster<M>) {
    for sender in cluster.participants.iter() {
        for receiver in cluster.participants.iter() {
            if sender != receiver {
                cluster
                    .oracle
                    .remove_link(sender.clone(), receiver.clone())
                    .await
                    .expect("a link is removed");
            }
        }
    }
}

/// Waits, with every link cut, until every node applied every height it was
/// delivered and no node recorded a start, a delivery or an application for
/// one quiet period, [`liveness::longest_latency`] of [`LINK`] plus
/// [`liveness::PROCESSING_ALLOWANCE`], and panics if that did not happen
/// within [`PHASE_WAIT`].
///
/// The quiet period lets messages in flight land and every node apply what
/// it already holds. A node applies only heights marshal delivered, applies
/// them in order, and every delivery is recorded before the engine sees it,
/// so once this holds, any height a node may still be applying is one it
/// applied and recorded before.
pub(super) async fn settle(context: &deterministic::Context, observations: &[EngineObservations]) {
    let quiet = liveness::longest_latency(&LINK) + liveness::PROCESSING_ALLOWANCE;
    let deadline = context.current() + PHASE_WAIT;
    let events = || -> Vec<usize> {
        observations
            .iter()
            .map(EngineObservations::events)
            .collect()
    };
    loop {
        let before = events();
        context.sleep(quiet).await;
        let caught_up = observations
            .iter()
            .all(|node| node.max_applied() >= node.max_delivered());
        if caught_up && events() == before {
            return;
        }
        let applied: Vec<u64> = observations
            .iter()
            .map(EngineObservations::max_applied)
            .collect();
        let delivered: Vec<u64> = observations
            .iter()
            .map(EngineObservations::max_delivered)
            .collect();
        assert!(
            context.current() < deadline,
            "soak did not settle with every link cut: applied {applied:?}, delivered {delivered:?}"
        );
    }
}

/// Runs the soak over backend `B` from the tape of `seed`, with the fault
/// `planted` at one node's reopened database, if any.
fn soak<B: Backend>(seed: u8, planted: Option<Planted>) -> Soaked {
    let tape: Vec<u8> = (0..64u8)
        .map(|byte| byte.wrapping_mul(29).wrapping_add(seed))
        .collect();
    let input = StatefulRestartsFuzzInput {
        required_heights: 1,
        term_length: TermLength::new(NZU32!(2)),
        restarts: 0,
        prune: None,
        raw_bytes: tape.clone(),
    };
    // Without the branch key: the reopened read-back names no block, so it
    // has no branch tag to expect.
    let pipeline = PipelineConfig {
        branch_key: false,
        ..input.pipeline()
    };
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(tape))
        .with_timeout(Some(Duration::from_secs(3_600)));
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    deterministic::Runner::new(config).start(|mut context| async move {
        let cluster = runner::setup::<B, Standard>(&mut context).await;
        let nodes = ClusterSettings::DEFAULT.nodes(pipeline, input.term_length);
        let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
            .map(|_| EngineObservations::new())
            .collect();
        let mut correct = Vec::with_capacity(observations.len());
        for (index, node) in observations.iter().enumerate() {
            correct.push(
                CorrectEngine::<B, Standard, _>::start(
                    &context,
                    &cluster,
                    index,
                    NodeConfig::round_robin(input.term_length, None, pipeline, nodes[index]),
                    node.clone(),
                )
                .await,
            );
        }
        let every: Vec<usize> = (0..NUM_IDENTITIES as usize).collect();
        advance(&context, &observations, &every, "before the first cycle").await;

        for cycle in 0..CYCLES {
            let cut = cycle % every.len();
            let others: Vec<usize> = every.iter().copied().filter(|node| *node != cut).collect();
            set_links(&cluster, cut, false).await;
            advance(
                &context,
                &observations,
                &others,
                &format!("in cycle {cycle} with node {cut} cut off"),
            )
            .await;
            set_links(&cluster, cut, true).await;
            advance(
                &context,
                &observations,
                &every,
                &format!("in cycle {cycle} after node {cut} rejoined"),
            )
            .await;

            let restarted = (cycle + 2) % every.len();
            runner::restart_observed_with(&context, &cluster, &mut correct[restarted], DOWNTIME)
                .await;
            advance(
                &context,
                &observations,
                &every,
                &format!("in cycle {cycle} after node {restarted} restarted"),
            )
            .await;
        }

        cut_all(&cluster).await;
        settle(&context, &observations).await;
        invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
        for node in &mut correct {
            node.stop(&context).await;
        }
        let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, None);

        // Every root a correct node applied, with its height.
        let applied: Vec<(u64, super::Digest)> = observations
            .iter()
            .flat_map(|node| {
                node.states().into_iter().flat_map(|(height, roots)| {
                    roots.into_iter().map(move |root| (height.get(), root))
                })
            })
            .collect();
        // Marshal hands an engine a height only while fewer than `window` of
        // its acknowledgements are outstanding, and the engine acknowledges a
        // height only once its database made it durable, so every height at
        // least `window` below the highest one it applied survives the reopen.
        // No node peer syncs, and every node settled before it stopped, so a
        // database holds no height its node did not apply and record.
        let window = sizes::max_pending_acks().get() as u64;
        let (mut reopened, mut durable) = (Vec::new(), Vec::new());
        for (index, node) in observations.iter().enumerate() {
            let databases = Databases::<B>::init(
                storage_io::passthrough(yielding_sync::YieldingSyncContext::new(
                    context.child("reopened").with_attribute("index", index),
                    yielding_sync::turns(),
                )),
                B::config(
                    &format!("engine-{index}"),
                    CacheRef::new(QMDB_PAGE_SIZE, sizes::page_cache()),
                ),
                None,
            )
            .await;
            let reader = databases.reader();
            let db = reader.read().await.expect("database writer is live");
            let root = match planted {
                Some(Planted::Stale(stale)) if stale == index => node
                    .states()
                    .into_iter()
                    .find(|(height, _)| height.get() > 0)
                    .and_then(|(_, roots)| roots.into_iter().next())
                    .expect("every node applied a height"),
                _ => B::canonical_root(&db),
            };
            let height = applied
                .iter()
                .find(|(_, applied)| *applied == root)
                .map(|(height, _)| *height)
                .unwrap_or_else(|| {
                    panic!(
                        "I2 violated: engine{index} reopened at root {root}, which no correct \
                         node applied"
                    )
                });
            let unrecorded = matches!(planted, Some(Planted::Unrecorded(node)) if node == index);
            let max_applied = node.max_applied() - u64::from(unrecorded);
            let floor = max_applied.saturating_sub(window);
            assert!(
                height >= floor,
                "I13 violated: engine{index} reopened its database at height {height}, below \
                 the height {floor} it had made durable"
            );
            assert!(
                height <= max_applied,
                "I13 violated: engine{index} reopened its database at height {height}, above \
                 the height {max_applied} it applied"
            );
            // `root` is the reopened database's own, which the I2 lookup
            // above matched to what the correct nodes applied; the
            // read-back judges the state at that height against it.
            let plan = FoldPlan::new(height, max_applied, true).with_root(root);
            let corrupted = matches!(planted, Some(Planted::RootCorrupted(node)) if node == index);
            let _planted =
                corrupted.then(|| plant::observe(plant::Observed::RootCorrupted(height)));
            let fold = B::read_back(&db, &plan)
                .await
                .expect("every adapter reads back");
            if let Some(mismatch) = fold.mismatch {
                panic!("I14 violated: engine{index} reopened at height {height} but {mismatch}");
            }
            reopened.push(height);
            durable.push(floor);
        }
        Soaked {
            counts,
            reopened,
            durable,
        }
    })
}

mod tests {
    use super::*;
    use crate::stateful::backend::{Any, ImmutableCompact, KeylessStandard};

    /// Runs the soak over `B` and asserts it measured what it claims: every
    /// check compared something, every cycle's restart was executed on a
    /// node with state, and every node's database reopened at a height above
    /// genesis, against a durable height above genesis, and was read back.
    fn soaked<B: Backend>(seed: u8) {
        let Soaked {
            counts,
            reopened,
            durable,
        } = soak::<B>(seed, None);
        println!(
            "{} {counts:?} reopened={reopened:?} durable={durable:?}",
            B::NAME
        );
        assert_eq!(counts.correct_nodes, NUM_IDENTITIES as usize, "{}", B::NAME);
        assert!(counts.chain_heights > 0, "{}", B::NAME);
        assert_eq!(counts.unlinked_anchors, 0, "{}", B::NAME);
        assert!(counts.state_comparisons > 0, "{}", B::NAME);
        assert!(
            counts.fold_checks.is_some_and(|checks| checks > 0),
            "{}",
            B::NAME
        );
        assert_eq!(counts.restarts, CYCLES, "{}", B::NAME);
        assert_eq!(counts.live_restarts, CYCLES, "{}", B::NAME);
        assert_eq!(reopened.len(), NUM_IDENTITIES as usize, "{}", B::NAME);
        assert!(reopened.iter().all(|height| *height > 0), "{}", B::NAME);
        assert!(durable.iter().all(|height| *height > 0), "{}", B::NAME);
    }

    /// The message the soak over `B` from `seed` fails with under `planted`,
    /// after the same soak without the fault passed.
    fn planted_failure<B: Backend>(seed: u8, planted: Planted) -> String {
        soaked::<B>(seed);
        runner::failure(|| soak::<B>(seed, Some(planted)))
    }

    /// The soak over the keyed `any` adapter.
    #[test]
    fn any_soaks_through_repeated_faults_and_restarts() {
        soaked::<Any>(1);
    }

    /// The soak over the compact immutable adapter, which keeps no history:
    /// its reopened read-back judges its size and root.
    #[test]
    fn immutable_compact_soaks_through_repeated_faults_and_restarts() {
        soaked::<ImmutableCompact>(2);
    }

    /// The soak over the journaled keyless adapter, whose reopened read-back
    /// proves every retained write.
    #[test]
    fn keyless_standard_soaks_through_repeated_faults_and_restarts() {
        soaked::<KeylessStandard>(3);
    }

    /// A negative control of the reopened read-back at the observation
    /// boundary: the root one node's reopened database is checked against has
    /// one byte flipped, with the check unchanged. The same soak without the
    /// fault passes; with it the live checks, which run first, pass, and the
    /// reopened read-back fails I14 on that node, by its proof on `any` and
    /// by its root on the compact adapter.
    #[test]
    fn a_reopened_root_corrupted_fails_the_soak() {
        let keyed = planted_failure::<Any>(1, Planted::RootCorrupted(1));
        assert!(keyed.starts_with("I14 violated: "), "{keyed}");
        assert!(keyed.contains(" but the proof failed: "), "{keyed}");
        let compact = planted_failure::<ImmutableCompact>(2, Planted::RootCorrupted(1));
        assert!(compact.starts_with("I14 violated: "), "{compact}");
        assert!(
            compact.contains(" but the database's root is "),
            "{compact}"
        );
    }

    /// A negative control of the reopen's durability bound at the
    /// observation boundary: one node's reopened database reads as the
    /// checkpoint of the lowest height it applied, which the later cycles
    /// moved past, with the check unchanged. The same soak without the fault
    /// passes; with it the reopen fails I13 on that node.
    #[test]
    fn a_reopened_stale_checkpoint_fails_the_soak() {
        let message = planted_failure::<Any>(1, Planted::Stale(1));
        assert!(
            message.starts_with("I13 violated: engine1 reopened its database at height "),
            "{message}"
        );
        assert!(message.contains(", below the height "), "{message}");
    }

    /// A negative control of the reopen's upper bound at the record
    /// boundary: one node's highest application goes unrecorded, with the
    /// check unchanged. The same soak without the fault passes; with it the
    /// reopen fails I13 on that node.
    #[test]
    fn a_reopened_unrecorded_height_fails_the_soak() {
        let message = planted_failure::<Any>(1, Planted::Unrecorded(1));
        assert!(
            message.starts_with("I13 violated: engine1 reopened its database at height "),
            "{message}"
        );
        assert!(message.contains(", above the height "), "{message}");
    }
}
