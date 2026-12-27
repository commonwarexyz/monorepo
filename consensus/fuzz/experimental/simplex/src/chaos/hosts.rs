//! Chaos on hosts: the chaos episode with every validator on a simulated
//! machine of its own.
//!
//! The episode is [`runner::episode`], with its schedule, its pacing and every
//! check unchanged. Only the layout and the three lifecycle actions differ. The
//! simulated network, the reporters and the episode loop run on the simulator
//! host of a [`Cluster`], each validator on its own host, and [`Hosts`] enacts
//! the actions on those hosts:
//!
//! | chaos action | on hosts |
//! |---|---|
//! | `Kill` | the plan's wait, then `Host::crash` behind the crash barrier ([`Cluster::crash_now`]) |
//! | `Start` | `Host::restart` with fresh channels ([`Cluster::restart`]), the durability check on the restarted host, then a new engine |
//! | `Reload` | the crash of `Kill`, the reload downtime, then `Start` |
//!
//! A crash stops every task of the validator's host and settles the host's
//! storage under the torn plan the cluster armed for it: the runtime itself
//! keeps all, part or none of each write no sync covered. Every restart draws
//! and arms the plan of the next crash. The plans are drawn from the input's
//! runtime tape, each byte XORed with [`TEAR_TAG`], as Chaos draws its
//! single-node tears; the two never run together, since a cluster refuses a
//! tear scope.
//!
//! The decision log gets one line per crash, written at the restart that
//! judges it: the plan, the number of blobs of the validator's voter journal,
//! and how many of them the crash changed, that is, in which it kept part or
//! all of a write no sync covered.

use super::{
    log,
    runner::{
        self, CHAOS_CERTIFICATION_TIMEOUT, CHAOS_EPISODE_STEPS, CHAOS_LEADER_TIMEOUT,
        CHAOS_RESTART_DOWNTIME, ChaosReporter, ChaosValidator, Crashes,
    },
    storage::StorageFaults,
};
use crate::mallory::lifecycle;
use commonware_consensus::simplex::mocks::{relay, reporter};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV, FuzzInput, Mode, NAMESPACE, NetworkChannels, PublicKeyOf,
    build_validator_with_reporter, channel_cut::ChannelCutPlan, congestion::CongestionPlan,
    fault_profile::FaultProfilePlan, hetero::HeteroPlan, hosts::Cluster, knobs::KnobPlan,
    print_fuzz_input, simplex::Simplex, single_node_tear::TEAR_TAG, torn_crash::TornCrash,
    yielding_sync,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{
    Clock as _, Error as RuntimeError, Storage as _, Supervisor as _, deterministic,
};
use commonware_utils::FuzzRng;
use std::{collections::BTreeMap, sync::Arc};

/// The durable bytes of each blob of a partition, by name; `None` for a blob
/// whose header no sync covered.
type Images = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// The durable bytes of every blob of `partition` on the host of `context`.
async fn durable_images(context: &deterministic::Context, partition: &str) -> Images {
    let names = match context.scan(partition).await {
        Ok(names) => names,
        Err(RuntimeError::PartitionMissing(_)) => Vec::new(),
        Err(err) => panic!("chaos harness: cannot scan partition {partition}: {err}"),
    };
    names
        .into_iter()
        .map(|name| {
            let image = context.logical_blob(partition, &name);
            (name, image)
        })
        .collect()
}

/// The number of blobs whose durable bytes differ between `before` and
/// `after`, a blob missing on one side counting as one with no bytes.
fn changed(before: &Images, after: &Images) -> usize {
    let mut names: Vec<&Vec<u8>> = before.keys().chain(after.keys()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| before.get(*name).cloned().flatten() != after.get(*name).cloned().flatten())
        .count()
}

/// A host crash, kept until the restart that judges it.
struct Crash {
    /// The plan the crash ran under.
    plan: TornCrash,
    /// The validator's voter journal right before the crash.
    before: Images,
}

/// The [`Crashes`] backend of a run on hosts.
pub(super) struct Hosts<P: Simplex> {
    cluster: Cluster<P>,
    /// A plan armed in place of every drawn one.
    plans: Option<TornCrash>,
    /// The last crash of each validator, until its restart.
    crashes: Vec<Option<Crash>>,
}

impl<P: Simplex> Hosts<P> {
    fn new(mut cluster: Cluster<P>, plans: Option<TornCrash>) -> Self {
        let n = cluster.participants().len();
        if let Some(plan) = plans {
            for index in 0..n {
                cluster.arm(index, plan);
            }
        }
        Self {
            cluster,
            plans,
            crashes: (0..n).map(|_| None).collect(),
        }
    }

    /// Crashes the host of `mv` behind the crash barrier once its plan's wait
    /// has passed, and awaits the engine and application handles the crash
    /// aborted.
    async fn crash(&mut self, mv: &mut ChaosValidator<P>) {
        let index = mv.idx();
        let plan = self.cluster.plan(index);
        plan.wait(self.cluster.world()).await;
        // Simulated storage completes a scan in one poll, so nothing runs
        // between this snapshot and the crash.
        let before = durable_images(self.cluster.node(index), mv.partition()).await;
        assert!(
            self.cluster.crash_now(index),
            "chaos harness: validator {index} crashed while down"
        );
        runner::record_tear(plan.torn);
        lifecycle::abort_tasks(mv).await;
        self.crashes[index] = Some(Crash { plan, before });
    }

    /// Restarts the crashed host of `mv`, logs what its crash did to the voter
    /// journal, judges that journal against what `mv` reported
    /// ([`runner::check_durable_restart`]) and starts the next incarnation on
    /// the new channels, with the retained reporter.
    async fn restart(
        &mut self,
        mv: &mut ChaosValidator<P>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
    ) {
        let index = mv.idx();
        let crash = self.crashes[index]
            .take()
            .expect("chaos harness: a restart with no crash");
        let channels = self.cluster.restart(index).await;
        if let Some(plan) = self.plans {
            self.cluster.arm(index, plan);
        }
        let node = self.cluster.node(index);
        let after = durable_images(node, mv.partition()).await;
        let changed = changed(&crash.before, &after);
        let line = format!(
            "crash node={index} plan={:?} blobs={} changed={changed}",
            crash.plan,
            after.len()
        );
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            eprintln!("chaos: {line}");
        }
        log::push(line);
        #[cfg(test)]
        if crash.plan.torn
            && runner::seams::take(|plant| plant == runner::seams::Plant::ReplayTornRecord)
                .is_some()
        {
            tests::append_torn_record(node, mv.partition()).await;
        }

        let reporter = mv.reporter();
        runner::check_durable_restart(mv, reporter.inner(), node).await;
        let rebuilt = build(
            node,
            self.cluster.oracle(),
            participants,
            P::restart_scheme(mv.scheme(), NAMESPACE),
            mv.validator().clone(),
            reporter,
            channels,
            relay,
            input,
        );
        mv.adopt(rebuilt);
        // Stamp the retained audit log so post-restart events carry the new
        // incarnation.
        mv.reporter().set_generation(mv.generation());
    }
}

// The crash and restart futures are boxed: nested in the episode's and the
// cluster's futures, they are past the compiler's layout depth.
impl<P: Simplex> Crashes<P> for Hosts<P> {
    async fn kill(&mut self, mv: &mut ChaosValidator<P>, _context: &deterministic::Context) {
        Box::pin(self.crash(mv)).await;
        mv.mark_crashed();
    }

    async fn start(
        &mut self,
        mv: &mut ChaosValidator<P>,
        _context: &deterministic::Context,
        _oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
    ) {
        Box::pin(self.restart(mv, participants, relay, input)).await;
    }

    async fn reload_crash(
        &mut self,
        mv: &mut ChaosValidator<P>,
        _context: &deterministic::Context,
    ) {
        Box::pin(self.crash(mv)).await;
    }

    async fn reload_restart(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        _oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
    ) {
        context.sleep(CHAOS_RESTART_DOWNTIME).await;
        Box::pin(self.restart(mv, participants, relay, input)).await;
    }
}

/// Builds an incarnation of `validator` on `node`, the running root context of
/// its host, with the engine settings of every chaos validator, the channels
/// its host registered, and `reporter`, which lives on the simulator host.
#[allow(clippy::too_many_arguments)]
fn build<P: Simplex>(
    node: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    validator: PublicKeyOf<P>,
    reporter: ChaosReporter<P>,
    (pending, recovered, resolver): NetworkChannels<PublicKeyOf<P>>,
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &FuzzInput,
) -> ChaosValidator<P> {
    let partition = validator.to_string();
    build_validator_with_reporter::<P, P::Elector, _, _, _, _, _, _, _>(
        Some(reporter),
        node.child("validator")
            .with_attribute("public_key", &validator),
        oracle,
        participants,
        scheme,
        validator,
        P::elector(
            P::effective_term_length(input.term_length),
            input.optimistic_views,
        ),
        relay.clone(),
        CHAOS_LEADER_TIMEOUT,
        CHAOS_CERTIFICATION_TIMEOUT,
        input.mailbox_size,
        input.forwarding,
        partition,
        pending,
        recovered,
        resolver,
        input.certify,
        input.handoff,
        input.reporting,
    )
}

/// Runs one chaos episode on hosts.
pub(crate) fn run<P: Simplex>(input: FuzzInput) {
    let steps = CHAOS_EPISODE_STEPS.max(input.required_containers as usize);
    run_with::<P>(input, steps, None);
}

/// `input` pinned as Chaos pins it ([`runner::pin_input`]), with its knobs,
/// congestion, heterogeneous settings, channel cut and fault profile cleared:
/// every engine runs the chaos settings and the hosts apply none of these, so
/// the checks expect none of them.
fn hosts_input(mut input: FuzzInput) -> FuzzInput {
    runner::pin_input(&mut input);
    input.knobs = KnobPlan::DEFAULT;
    input.congestion = CongestionPlan::OFF;
    input.hetero = HeteroPlan::DEFAULT;
    input.channel_cut = ChannelCutPlan::OFF;
    input.fault_profile = FaultProfilePlan::OFF;
    input
}

/// [`run`] with an explicit hard step cap and, when `plans` is set, that plan
/// armed in place of every drawn one. Returns the auditor state at the end of
/// the episode. Syncs are suspended as in Chaos, so a crash can land between a
/// write and its sync and every restart runs the durability check; the scope
/// is taken here, so the fuzz entry and the controls cannot differ in it.
/// The episode runs `input` as [`hosts_input`] pins it.
fn run_with<P: Simplex>(input: FuzzInput, steps: usize, plans: Option<TornCrash>) -> String {
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let input = hosts_input(input);
    // The engines, restarted ones included, take a stall timeout drawn per
    // input for their stable terms.
    let _stall = commonware_consensus_fuzz_core::simplex::arm_stall_timeout(
        input.runtime_tape(),
        CHAOS_CERTIFICATION_TIMEOUT,
    );

    log::clear();

    let rng = FuzzRng::new(input.runtime_tape().to_vec());
    let executor = deterministic::Runner::new(
        deterministic::Config::new()
            .with_rng(rng)
            .with_timeout(Some(runner::runtime_deadline(steps, input.window_scale()))),
    );
    let crash_plans = FuzzRng::new(
        input
            .runtime_tape()
            .iter()
            .map(|byte| byte ^ TEAR_TAG)
            .collect(),
    );

    executor.orchestrate(|world| async move {
        let (cluster, schemes, channels) =
            Cluster::<P>::start(world, input.configuration.n, crash_plans).await;
        print_fuzz_input::<P>(Mode::Chaos, &input);
        // Arm the replacement plans before any engine writes.
        let mut hosts = Hosts::new(cluster, plans);
        let participants = hosts.cluster.participants().to_vec();
        let elector = P::elector(
            P::effective_term_length(input.term_length),
            input.optimistic_views,
        );
        let relay = Arc::new(relay::Relay::new());

        let mut managed: Vec<ChaosValidator<P>> = Vec::with_capacity(participants.len());
        for (index, (scheme, channels)) in schemes.into_iter().zip(channels).enumerate() {
            let validator = participants[index].clone();
            // A reporter outlives every crash of its validator, so it lives on
            // the simulator host: a crashed host's context panics when sampled.
            let reporter = ChaosReporter::<P>::new(
                hosts
                    .cluster
                    .harness()
                    .child("reporter")
                    .with_attribute("public_key", &validator),
                validator.clone(),
                0,
                reporter::Config {
                    participants: participants
                        .as_slice()
                        .try_into()
                        .expect("public keys are unique"),
                    scheme: scheme.clone(),
                    elector: elector.clone(),
                },
            );
            managed.push(build(
                hosts.cluster.node(index),
                hosts.cluster.oracle(),
                &participants,
                scheme,
                validator,
                reporter,
                channels,
                &relay,
                &input,
            ));
        }

        let mut context = hosts.cluster.harness().child("chaos");
        let mut oracle = hosts.cluster.oracle().clone();
        runner::episode::<P, _>(
            &mut context,
            &mut oracle,
            &participants,
            &mut managed,
            &relay,
            &input,
            steps,
            &mut hosts,
            None,
            &mut StorageFaults::none(),
        )
        .await
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos::runner::seams;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_codec::{EncodeSize, Error as CodecError, Read, Write};
    use commonware_consensus_fuzz_core::{PAGE_CACHE_SIZE, PAGE_SIZE};
    use commonware_runtime::{ReadOptions, buffer::paged::CacheRef};
    use commonware_storage::journal::segmented::variable::{Config, Journal};
    use commonware_utils::NZUsize;
    use rand::RngExt as _;

    /// A journal record taken as raw bytes, whatever item it encodes.
    struct Record(Vec<u8>);

    impl Write for Record {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            buf.put_slice(&self.0);
        }
    }

    impl EncodeSize for Record {
        fn encode_size(&self) -> usize {
            self.0.len()
        }
    }

    impl Read for Record {
        type Cfg = ();

        fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
            let mut bytes = vec![0; buf.remaining()];
            buf.copy_to_slice(&mut bytes);
            Ok(Self(bytes))
        }
    }

    /// A voter journal record torn after its first byte: the tag of a
    /// notarize vote with none of the vote.
    const TORN_RECORD: [u8; 1] = [0];

    /// Appends [`TORN_RECORD`] as an item to the newest section of the voter
    /// journal in `partition` (section 0 when it has none) and syncs it, so
    /// the next replay yields a torn record as a recovery that accepted one
    /// would. It plants the same item whatever the journal holds.
    pub(super) async fn append_torn_record(context: &deterministic::Context, partition: &str) {
        let mut replay = Journal::<_, Record>::init(
            context.child("torn_record"),
            Config {
                partition: partition.to_string(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1 << 20),
                replay_buffer: NZUsize!(1 << 20),
            },
            ReadOptions::DONT_CACHE,
        )
        .await
        .expect("the planted record needs the journal open");
        while let Some(item) = replay.next().await {
            item.expect("the journal replays as raw records");
        }
        let journal = replay.finish().expect("the raw replay finishes");
        let section = journal.newest_section().unwrap_or(0);
        let (journal, _, _) = journal
            .append(section, &Record(TORN_RECORD.to_vec()))
            .await
            .expect("the planted record appends");
        journal
            .sync(section)
            .await
            .expect("the planted record syncs");
    }

    type P = commonware_consensus_fuzz_core::simplex::SimplexCertificateMock;

    /// Steps and finalizations of the episodes the planted controls run.
    const PLANTED_STEPS: usize = 8;

    /// The plan the torn-record control arms at every crash: each byte no sync
    /// covered survives with probability one half.
    const TORN: TornCrash = TornCrash {
        torn: true,
        mode: deterministic::PartialWriteMode::Subset,
        retention: 50,
        wait: std::time::Duration::ZERO,
    };

    /// The plan the cleared runs arm at every crash: nothing no sync covered
    /// survives, so no crash changes a durable image.
    const CLEAN: TornCrash = TornCrash {
        torn: false,
        mode: deterministic::PartialWriteMode::Subset,
        retention: 0,
        wait: std::time::Duration::ZERO,
    };

    fn input(seed: u64) -> FuzzInput {
        let mut input = runner::tests::chaos_input(seed);
        input.required_containers = PLANTED_STEPS as u64;
        input
    }

    fn episode(seed: u64, plans: Option<TornCrash>) -> (String, Vec<String>) {
        let _episode = crate::chaos::episode_held();
        let _ = log::take();
        let state = run_with::<P>(input(seed), PLANTED_STEPS, plans);
        (state, log::take())
    }

    /// The message the episode of `seed` on hosts fails with while `plant` is
    /// planted and `plans` armed at every crash. The same episode passes
    /// unplanted.
    fn planted_failure(seed: u64, plans: Option<TornCrash>, plant: seams::Plant) -> String {
        episode(seed, plans);
        let _planted = seams::plant(plant);
        let payload =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| episode(seed, plans)))
                .expect_err("the planted episode must fail");
        let _ = log::take();
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("an invariant fails with a formatted message")
    }

    /// A journal that replays a torn record fails the restart: at the first
    /// restart after a crash under a torn plan, the restarted validator's
    /// journal gets a record torn after its first byte, as a recovery that
    /// accepted a torn record would replay it, and the durability read of
    /// that restart fails on it. The trigger is the crash's plan, not what
    /// the crash happened to tear, and the planted record does not depend on
    /// what the journal holds, so the planted run fails at its first restart
    /// whatever the episode wrote. With every crash clean the plant never
    /// fires and the same input passes, through at least one restart. A
    /// recovery that really accepts a torn tail lives in the storage crate,
    /// so this control covers the restart oracle, not the recovery itself.
    #[test]
    fn a_journal_that_replays_a_torn_record_fails_a_restart_on_hosts() {
        let message = planted_failure(7, Some(TORN), seams::Plant::ReplayTornRecord);
        assert!(
            message.starts_with("unable to replay the voter journal"),
            "{message}"
        );
        let _planted = seams::plant(seams::Plant::ReplayTornRecord);
        let (_, log) = episode(7, Some(CLEAN));
        assert!(
            log.iter().any(|line| line.starts_with("crash node=")),
            "the cleared episode must restart a validator: {log:?}"
        );
    }

    /// The durability check runs at every restart on hosts: a restarted
    /// validator's reporter holding an own nullify its journal never held
    /// fails it.
    #[test]
    fn an_undurable_vote_fails_a_restart_on_hosts() {
        let message = planted_failure(7, None, seams::Plant::UndurableVote);
        assert!(
            message.starts_with("Invariant violation: validator ")
                && message.contains(" reported its own nullify vote in view ")
                && message.contains(" before it was durable (journal floor "),
            "{message}"
        );
    }

    /// The journal frontier is judged at every restart on hosts: an earlier
    /// read holding a finalization at the last view, which the real read falls
    /// short of, fails it.
    #[test]
    fn a_lost_frontier_fails_a_restart_on_hosts() {
        let message = planted_failure(7, None, seams::Plant::LostFrontier);
        assert!(
            message.starts_with("Invariant violation: validator ")
                && message.contains(&format!(
                    " highest journaled finalization moved from {} to ",
                    u64::MAX
                ))
                && message.ends_with(" across a restart"),
            "{message}"
        );
    }

    /// A crash input replays the same execution on hosts: the same episode
    /// twice gives the same auditor state and the same decision log, crash
    /// lines included.
    #[test]
    fn an_episode_on_hosts_replays_exactly() {
        assert_eq!(episode(7, None), episode(7, None));
    }

    /// The hosts run every engine at the chaos settings, also for an input
    /// whose heterogeneous settings raise an honest engine's lookahead: its
    /// checks expect the run's own lookahead, which the engines hold.
    #[test]
    fn heterogeneous_settings_do_not_reach_the_hosts() {
        use commonware_consensus::types::{TermLength, ViewDelta};
        use commonware_consensus_fuzz_core::{
            N4F0C4,
            hetero::{HeteroMode, LOOKAHEAD, Pattern},
        };
        let mut input = input(7);
        input.configuration = N4F0C4;
        input.term_length = TermLength::new(commonware_utils::NZU32!(3));
        input.optimistic_views = ViewDelta::zero();
        input.hetero = HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0);
        assert!(input.max_honest_optimistic_views(input.term_length) > input.optimistic_views);
        let _episode = crate::chaos::episode_held();
        let _ = log::take();
        let _ = run_with::<P>(input, PLANTED_STEPS, Some(CLEAN));
    }

    /// The control of the cleared fault profile: an input with a persistent
    /// profile turns the terminal liveness gate off, and the hosts, which apply
    /// no profile, clear it, so their episode keeps the gate.
    #[test]
    fn a_fault_profile_does_not_reach_the_hosts() {
        use commonware_consensus_fuzz_core::fault_profile::Profile;
        let mut input = input(7);
        input.fault_profile = FaultProfilePlan {
            profile: Profile::PersistentGrayAndClog,
            seed_salt: 1,
        };
        assert!(!runner::checks_liveness(&input));
        let pinned = hosts_input(input);
        assert!(pinned.fault_profile.is_mild() && runner::checks_liveness(&pinned));
    }

    /// The fuzz entry runs the empty input and a few short random inputs
    /// without a panic.
    #[test]
    fn short_inputs_run_on_hosts() {
        let mut rng = commonware_utils::test_rng();
        let mut inputs = vec![Vec::new()];
        for len in [4usize, 16, 64] {
            inputs.push((0..len).map(|_| rng.random()).collect::<Vec<u8>>());
        }
        for bytes in inputs {
            let input = FuzzInput::arbitrary(&mut Unstructured::new(&bytes))
                .expect("a short input decodes");
            crate::fuzz_chaos_hosts::<P>(input);
        }
    }

    #[test]
    fn changed_counts_blobs_whose_durable_bytes_differ() {
        let images = |entries: &[(&[u8], Option<&[u8]>)]| -> Images {
            entries
                .iter()
                .map(|(name, image)| (name.to_vec(), image.map(<[u8]>::to_vec)))
                .collect()
        };
        let before = images(&[(b"a", Some(b"1")), (b"b", Some(b"2")), (b"c", None)]);
        assert_eq!(changed(&before, &before), 0);
        let after = images(&[
            (b"a", Some(b"1")),
            (b"b", Some(b"22")),
            (b"c", Some(b"3")),
            (b"d", Some(b"4")),
            (b"e", None),
        ]);
        assert_eq!(changed(&before, &after), 3);
        assert_eq!(changed(&before, &images(&[(b"a", Some(b"1"))])), 1);
    }
}
