//! The clean, faulty, clean durable-state sequence: four correct nodes on the keyed `any`
//! adapter run three stages, each on a runtime of its own over the storage the stage before it
//! left, and what the run applied and made durable is compared with a clean run of the same
//! sequence.
//!
//! Every stage starts the four engines on what storage kept, waits until every node applied
//! the stage's target height, cuts every link, waits until every node applied every height it
//! was delivered and recorded nothing for a quiet period ([`soak::settle`]), and stops every
//! engine. Only plain data crosses from one stage to the next: the identities, their schemes,
//! the genesis block, the observations and the highest height of each stage
//! ([`torn_crash::run`], with no write ever torn).
//!
//! The first stage runs to [`BASELINE`]. The middle stage of a faulty run plants a
//! wrong-but-well-formed write in the workload at a height every node first executes in that
//! stage ([`plant::Workload::RewriteAccount`]): the state is unchanged while the operation log,
//! and with it the root, is not, and every node applies the same, so the checks of one run (I2,
//! I14 and the rest) hold. The planted height is [`PLANT_GAP`] above the highest height any
//! node applied in the first stage, above every block the first stage proposed, and the middle
//! stage runs [`DURABLE_MARGIN`] heights past it beyond the acknowledgement window, so every
//! node has made it durable and the last stage never executes it again. The last stage reopens
//! each node's database before its engines start, runs clean for [`FINAL_HEIGHTS`] heights past
//! the middle stage's target, runs the end-of-run checks of the restart driver, and reopens each
//! database again. Every target follows from the first stage's highest height alone, so a clean
//! run and a faulty run of one sequence share them.
//!
//! [`check_against`] is the cross-stage check. It compares the roots every correct node applied
//! at each height through the last stage's target, then each node's database as the last stage
//! recovered it and as it left it: the height it reopened at, the value of every key of the
//! keyed workload at that height and its root. It fails naming every divergence it finds, and
//! fails as blind when either run did not apply a height it compares or the last stage applied
//! no height above both middle stages.

use super::{
    Digest, NUM_IDENTITIES, PublicKey, QMDB_PAGE_SIZE, Scheme,
    app::Block,
    backend::{Any, Backend, Databases, FoldKey, FoldPlan, plant},
    input::StatefulRestartsFuzzInput,
    invariants::{Counts, EngineObservations},
    knobs::ClusterSettings,
    marshal::Standard,
    runner::{self, Cluster, CorrectEngine, NodeConfig},
    sizes, soak,
    stack::PipelineConfig,
    storage_io,
    torn_crash::{self, Phase},
    yielding_sync,
};
use commonware_consensus::types::TermLength;
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_utils::{FuzzRng, NZU32};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// The height every node applies in the first stage.
const BASELINE: u64 = 8;

/// How far above the highest height any node applied in the first stage the middle stage
/// plants its write.
const PLANT_GAP: u64 = 4;

/// The heights every node applies in the middle stage past the planted height and the
/// acknowledgement window.
const DURABLE_MARGIN: u64 = 2;

/// The heights every node applies in the last stage past the middle stage's target.
const FINAL_HEIGHTS: u64 = 4;

/// The longest one stage waits for its target height.
const STAGE_WAIT: Duration = Duration::from_secs(120);

/// The names of the stages, in order.
const STAGES: [&str; 3] = ["first", "middle", "last"];

/// The start of the cross-stage check's failure message.
const VIOLATED: &str = "CLEAN-FAULTY-CLEAN violated: ";

/// The start of the cross-stage check's message when a run did not apply a height it compares.
const BLIND: &str = "CLEAN-FAULTY-CLEAN blind: ";

/// The roots the correct nodes of one run applied, by height.
type Roots = BTreeMap<u64, BTreeSet<Digest>>;

/// What one node's reopened database held.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Durable {
    /// The height whose applied root the database's root is.
    height: u64,
    /// The database's canonical root.
    root: Digest,
    /// Every key the keyed workload's read-back reads at `height`, with the value the database
    /// held for it.
    values: Vec<(FoldKey, Option<Digest>)>,
}

/// What crosses from one stage to the next: plain data only, so no context, task handle or
/// channel of one stage's runtime reaches the next one.
struct Carry {
    participants: Arc<[PublicKey]>,
    schemes: Vec<Scheme>,
    genesis: Block<Standard>,
    observations: Vec<EngineObservations>,
    /// The highest height any node applied by the end of each stage so far.
    tops: Vec<u64>,
    /// Each node's database as the last stage reopened it before its engines started.
    recovered: Vec<Durable>,
}

/// What the cross-stage check compares of one run of the sequence.
#[derive(Debug, PartialEq, Eq)]
struct Trace {
    /// The roots every correct node applied, by height.
    roots: Roots,
    /// The highest height any node applied by the end of each stage.
    tops: Vec<u64>,
    /// The height every node applied in the last stage.
    target: u64,
    /// Each node's database as the last stage reopened it before its engines started.
    recovered: Vec<Durable>,
    /// Each node's database as the last stage reopened it after its engines stopped.
    committed: Vec<Durable>,
}

/// What one run of the sequence measured.
struct Sequence {
    /// The counts of the end-of-run checks of the last stage.
    counts: Counts,
    /// The height of the middle stage's write, planted or not.
    planted_at: u64,
    trace: Trace,
}

/// Waits until every node applied `target`, and panics naming `stage` if one did not within
/// [`STAGE_WAIT`].
async fn advance(
    context: &deterministic::Context,
    observations: &[EngineObservations],
    target: u64,
    stage: &str,
) {
    let reached = runner::wait_for_progress(context, STAGE_WAIT, || {
        observations.iter().all(|node| node.max_applied() >= target)
    })
    .await;
    let applied: Vec<u64> = observations
        .iter()
        .map(EngineObservations::max_applied)
        .collect();
    assert!(
        reached,
        "clean-faulty-clean {stage} stage stalled: not every node reached height {target}, \
         applied {applied:?}"
    );
}

/// The highest height any node of `observations` applied.
fn top(observations: &[EngineObservations]) -> u64 {
    observations
        .iter()
        .map(EngineObservations::max_applied)
        .max()
        .unwrap_or(0)
}

/// The roots every node of `observations` applied, by height.
fn roots(observations: &[EngineObservations]) -> Roots {
    let mut roots = Roots::new();
    for node in observations {
        for (height, applied) in node.states() {
            roots.entry(height.get()).or_default().extend(applied);
        }
    }
    roots
}

/// The middle stage's planted height after a first stage whose nodes applied up to `top`.
const fn planted_height(top: u64) -> u64 {
    top + PLANT_GAP
}

/// Reopens the database of every node of `observations`, while no engine runs, and reads what
/// it holds. `when` names the reopen in a failure.
///
/// # Panics
///
/// When a read fails, and with [`VIOLATED`] when a database's root is one no correct node
/// applied.
async fn reopen(
    context: &deterministic::Context,
    observations: &[EngineObservations],
    when: &str,
) -> Vec<Durable> {
    let applied = roots(observations);
    let mut durable = Vec::with_capacity(observations.len());
    for index in 0..observations.len() {
        let databases = Databases::<Any>::init(
            storage_io::passthrough(yielding_sync::YieldingSyncContext::new(
                context.child("reopened").with_attribute("index", index),
                yielding_sync::turns(),
            )),
            Any::config(
                &format!("engine-{index}"),
                CacheRef::new(QMDB_PAGE_SIZE, sizes::page_cache()),
            ),
            None,
        )
        .await;
        let reader = databases.reader();
        let db = reader.read().await.expect("database writer is live");
        let root = Any::canonical_root(&db);
        let height = applied
            .iter()
            .find(|(_, roots)| roots.contains(&root))
            .map(|(height, _)| *height)
            .unwrap_or_else(|| {
                panic!(
                    "{VIOLATED}engine{index} {when} at root {root}, which no correct node \
                     applied"
                )
            });
        let keys = FoldPlan::new(height, height, true).named_keys();
        let digests: Vec<Digest> = keys.iter().map(|(_, digest)| *digest).collect();
        let values = db
            .get_many(&digests)
            .await
            .unwrap_or_else(|error| panic!("engine{index} {when}: reading failed: {error}"));
        durable.push(Durable {
            height,
            root,
            values: keys.into_iter().map(|(key, _)| key).zip(values).collect(),
        });
    }
    durable
}

/// How `observed` departs from the clean `reference`: its height, then the first key whose
/// value differs at a height both hold, then its root. `None` when it holds what the reference
/// holds.
fn durable_divergence(reference: &Durable, observed: &Durable) -> Option<String> {
    if observed.height != reference.height {
        return Some(format!(
            "at height {} with root {} where the clean run was at height {} with root {}",
            observed.height, observed.root, reference.height, reference.root
        ));
    }
    let key = reference
        .values
        .iter()
        .zip(&observed.values)
        .find(|(expected, found)| expected != found);
    match key {
        Some(((key, expected), (_, found))) => Some(format!(
            "at height {}: {key} holds {found:?} where the clean run held {expected:?}, root {} \
             where the clean run had {}",
            observed.height, observed.root, reference.root
        )),
        None if observed.values.len() != reference.values.len() => Some(format!(
            "at height {} read {} keys where the clean run read {}",
            observed.height,
            observed.values.len(),
            reference.values.len()
        )),
        None if observed.root != reference.root => Some(format!(
            "at height {} has root {} where the clean run had {}, and no key of the workload \
             differs",
            observed.height, observed.root, reference.root
        )),
        None => None,
    }
}

/// Checks `observed` against the clean `reference`: the roots applied at every height from 1
/// through the lower of the two last-stage targets, then each node's database as the last
/// stage recovered it and as it left it ([`durable_divergence`]).
///
/// # Panics
///
/// With [`VIOLATED`] and every divergence found, the first height whose roots differ (naming
/// the stage of `observed` that first applied it) before the databases. With [`BLIND`] when
/// that target is not above the middle stage's highest height of both runs, at the first
/// height either run did not apply, or when the runs reopened no database or different
/// numbers of them.
fn check_against(reference: &Trace, observed: &Trace) {
    let through = reference.target.min(observed.target);
    let middle = |trace: &Trace| trace.tops.get(1).copied().unwrap_or(u64::MAX);
    let above = middle(reference).max(middle(observed));
    assert!(
        through > above,
        "{BLIND}the last stage's target {through} is not above the middle stages' highest \
         height {above}"
    );
    let mut divergences = Vec::new();
    for height in 1..=through {
        let (Some(expected), Some(found)) =
            (reference.roots.get(&height), observed.roots.get(&height))
        else {
            panic!(
                "{BLIND}height {height} was not applied by both runs: reference {:?}, observed \
                 {:?}",
                reference.roots.get(&height),
                observed.roots.get(&height)
            );
        };
        if expected != found {
            let stage = observed
                .tops
                .iter()
                .position(|top| height <= *top)
                .and_then(|stage| STAGES.get(stage))
                .unwrap_or(&"unknown");
            divergences.push(format!(
                "height {height}, first applied in the {stage} stage, has root {found:?} where \
                 the clean run applied {expected:?}"
            ));
            break;
        }
    }
    for (when, expected, found) in [
        ("recovered", &reference.recovered, &observed.recovered),
        ("committed", &reference.committed, &observed.committed),
    ] {
        assert!(
            !expected.is_empty() && expected.len() == found.len(),
            "{BLIND}the {when} databases: {} in the clean run, {} observed",
            expected.len(),
            found.len()
        );
        for (index, (expected, found)) in expected.iter().zip(found).enumerate() {
            if let Some(divergence) = durable_divergence(expected, found) {
                divergences.push(format!("engine{index} {when} {divergence}"));
            }
        }
    }
    assert!(
        divergences.is_empty(),
        "{VIOLATED}{}",
        divergences.join("; ")
    );
}

/// Runs the sequence from the tape of `seed`, with the middle stage's write planted when
/// `faulty`.
fn sequence(seed: u8, faulty: bool) -> Sequence {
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
    // Without the branch key, the state of a height is the closed form of that height alone.
    let pipeline = PipelineConfig {
        branch_key: false,
        ..input.pipeline()
    };
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(tape))
        .with_timeout(Some(Duration::from_secs(3_600)));
    torn_crash::run(deterministic::Runner::new(config), |context, carry| {
        stage(context, carry, input.term_length, pipeline, faulty)
    })
}

/// One stage of the sequence on its own runtime: the first without a carry, the next ones on
/// the storage and the carry the stage before left.
async fn stage(
    mut context: deterministic::Context,
    carry: Option<Carry>,
    term_length: TermLength,
    pipeline: PipelineConfig,
    faulty: bool,
) -> Phase<Carry, Sequence> {
    let (cluster, mut carry) = match carry {
        None => {
            let cluster = runner::setup::<Any, Standard>(&mut context).await;
            let carry = Carry {
                participants: cluster.participants.clone(),
                schemes: cluster.schemes.clone(),
                genesis: cluster.genesis.clone(),
                observations: (0..NUM_IDENTITIES)
                    .map(|_| EngineObservations::new())
                    .collect(),
                tops: Vec::new(),
                recovered: Vec::new(),
            };
            (cluster, carry)
        }
        Some(carry) => {
            let oracle = runner::network(&context, &carry.participants).await;
            let cluster = Cluster {
                participants: carry.participants.clone(),
                schemes: carry.schemes.clone(),
                oracle,
                genesis: carry.genesis.clone(),
            };
            (cluster, carry)
        }
    };
    let current = carry.tops.len();
    let window = sizes::max_pending_acks().get() as u64;
    let planted_at = carry.tops.first().copied().map(planted_height);
    let middle = planted_at.map(|planted_at| planted_at + window + DURABLE_MARGIN);
    let target = match (current, middle) {
        (0, _) | (_, None) => BASELINE,
        (1, Some(middle)) => middle,
        (_, Some(middle)) => middle + FINAL_HEIGHTS,
    };
    let last = current + 1 == STAGES.len();
    if last {
        carry.recovered = reopen(&context, &carry.observations, "recovered").await;
    }
    // A write takes the plant when it executes, so the plant is armed before any engine of the
    // middle stage starts and stays armed until every one stopped.
    let _planted = planted_at
        .filter(|_| faulty && current == 1)
        .map(|at| plant::arm(plant::Workload::RewriteAccount(at)));

    let nodes = ClusterSettings::DEFAULT.nodes(pipeline, term_length);
    let mut correct = Vec::with_capacity(carry.observations.len());
    for (index, node) in carry.observations.iter().enumerate() {
        correct.push(
            CorrectEngine::<Any, Standard, _>::start(
                &context,
                &cluster,
                index,
                NodeConfig::round_robin(term_length, None, pipeline, nodes[index]),
                node.clone(),
            )
            .await,
        );
    }
    advance(&context, &carry.observations, target, STAGES[current]).await;
    soak::cut_all(&cluster).await;
    soak::settle(&context, &carry.observations).await;
    for node in &mut correct {
        node.stop(&context).await;
    }
    carry.tops.push(top(&carry.observations));
    if !last {
        for node in &carry.observations {
            let live = node.live();
            node.note_restart(live);
            node.clear_waiters();
        }
        return Phase::Crash(carry);
    }

    let counts = runner::check_invariants(&correct, &carry.observations, &cluster.genesis, None);
    let committed = reopen(&context, &carry.observations, "committed").await;
    Phase::Done(Sequence {
        counts,
        planted_at: planted_at.expect("the last stage follows the first"),
        trace: Trace {
            roots: roots(&carry.observations),
            tops: carry.tops,
            target,
            recovered: carry.recovered,
            committed,
        },
    })
}

/// Checks `observed` against the clean `reference`, after printing what both measured.
fn checked(reference: &Sequence, observed: &Sequence) {
    println!(
        "{} reference tops={:?} target={} observed tops={:?} target={} planted_at={} \
         recovered={:?} committed={:?} {:?}",
        Any::NAME,
        reference.trace.tops,
        reference.trace.target,
        observed.trace.tops,
        observed.trace.target,
        observed.planted_at,
        observed
            .trace
            .recovered
            .iter()
            .map(|durable| durable.height)
            .collect::<Vec<_>>(),
        observed
            .trace
            .committed
            .iter()
            .map(|durable| durable.height)
            .collect::<Vec<_>>(),
        observed.counts
    );
    check_against(&reference.trace, &observed.trace);
}

mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};

    fn digest(byte: u8) -> Digest {
        Sha256::hash(&[&[byte]])
    }

    /// The roots `[(height, root byte)]` names, one root per height.
    fn synthetic(heights: &[(u64, u8)]) -> Roots {
        heights
            .iter()
            .map(|(height, byte)| (*height, BTreeSet::from([digest(*byte)])))
            .collect()
    }

    /// A database at `height` with root `root` holding `account` for account 0.
    fn durable(height: u64, root: u8, account: u8) -> Durable {
        Durable {
            height,
            root: digest(root),
            values: vec![
                (FoldKey::Counter, Some(digest(100))),
                (FoldKey::Account(0), Some(digest(account))),
            ],
        }
    }

    /// A trace whose middle stage ended at `middle` and whose last stage ran to `target`.
    fn trace(roots: Roots, middle: u64, target: u64, databases: Vec<Durable>) -> Trace {
        Trace {
            roots,
            tops: vec![1, middle, target],
            target,
            recovered: databases.clone(),
            committed: databases,
        }
    }

    fn failure(reference: &Trace, observed: &Trace) -> String {
        runner::failure(|| check_against(reference, observed))
    }

    #[test]
    fn the_cross_stage_check_names_the_first_height_that_differs() {
        let heights = synthetic(&[(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);
        let same = vec![durable(2, 2, 7)];
        let reference = trace(heights.clone(), 2, 4, same.clone());
        check_against(&reference, &reference);

        // Asymmetric middle stages: the observed last stage's higher target is not compared.
        let observed = trace(heights.clone(), 3, 5, same.clone());
        check_against(&reference, &observed);

        let observed = trace(
            synthetic(&[(1, 1), (2, 2), (3, 9), (4, 9)]),
            3,
            4,
            same.clone(),
        );
        let message = failure(&reference, &observed);
        assert!(
            message.starts_with(&format!(
                "{VIOLATED}height 3, first applied in the middle stage, "
            )),
            "{message}"
        );

        let short = trace(synthetic(&[(1, 1), (2, 2), (3, 3)]), 2, 4, same.clone());
        for (reference, observed) in [(&reference, &short), (&short, &reference)] {
            let message = failure(reference, observed);
            assert!(
                message.starts_with(&format!("{BLIND}height 4 ")),
                "{message}"
            );
        }
        let stalled = trace(heights.clone(), 4, 4, same.clone());
        let message = failure(&reference, &stalled);
        assert!(
            message.starts_with(&format!("{BLIND}the last stage's target 4 ")),
            "{message}"
        );
        let unopened = trace(heights, 2, 4, Vec::new());
        let message = failure(&reference, &unopened);
        assert!(
            message.starts_with(&format!("{BLIND}the recovered ")),
            "{message}"
        );
    }

    /// The check of a reopened database names the key whose value differs, a root that
    /// differs with no key that does, and a height that differs; every divergence of every
    /// database is in the one failure.
    #[test]
    fn the_cross_stage_check_names_the_database_divergence() {
        let reference = durable(6, 1, 7);
        assert_eq!(durable_divergence(&reference, &reference), None);

        let value = durable_divergence(&reference, &durable(6, 2, 8)).expect("a divergence");
        assert!(
            value.starts_with("at height 6: the key of account 0 holds "),
            "{value}"
        );
        let root = durable_divergence(&reference, &durable(6, 2, 7)).expect("a divergence");
        assert!(
            root.ends_with("and no key of the workload differs"),
            "{root}"
        );
        let height = durable_divergence(&reference, &durable(5, 1, 7)).expect("a divergence");
        assert!(height.starts_with("at height 5 with root "), "{height}");

        let heights = synthetic(&[(1, 1), (2, 2), (3, 3), (4, 4)]);
        let clean = trace(heights.clone(), 2, 4, vec![reference.clone(), reference]);
        let mut observed = trace(heights, 2, 4, vec![durable(6, 1, 7), durable(6, 2, 7)]);
        observed.committed[0] = durable(6, 2, 8);
        let message = failure(&clean, &observed);
        assert!(message.starts_with(VIOLATED), "{message}");
        for part in [
            "engine1 recovered at height 6 has root ",
            "engine0 committed at height 6: the key of account 0 holds ",
            "engine1 committed at height 6 has root ",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }

    /// Two clean runs of the sequence apply the same root at every height, reach the same
    /// highest height in each stage and reopen the same databases, so the cross-stage check
    /// holds.
    #[test]
    fn a_clean_sequence_matches_its_clean_run() {
        let reference = sequence(1, false);
        let observed = sequence(1, false);
        assert_eq!(reference.trace, observed.trace);
        checked(&reference, &observed);
    }

    /// A negative control of the cross-stage check: the middle stage writes one account with
    /// its own balance at the planted height on every node. The checks of the run hold, and the
    /// cross-stage check fails.
    #[test]
    fn a_wrong_but_well_formed_write_in_the_middle_stage_fails_the_cross_stage_check() {
        let reference = sequence(1, false);
        let message = runner::failure(|| checked(&reference, &sequence(1, true)));
        assert!(message.starts_with(VIOLATED), "{message}");
    }
}
