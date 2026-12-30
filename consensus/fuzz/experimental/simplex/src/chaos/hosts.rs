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
        self, CHAOS_RESTART_DOWNTIME, ChaosReporter, ChaosValidator, Crashes, admit_profile,
        episode_steps, pin_input, rollback_extra,
    },
    storage::{STORAGE_IO_EXTRA, StorageFaults},
};
use crate::mallory::lifecycle;
use commonware_consensus::simplex::mocks::{relay, reporter};
use commonware_consensus_fuzz_core::{
    EngineSettings, FUZZ_LOG_ENV, FuzzInput, Mode, NAMESPACE, NetworkChannels, PublicKeyOf,
    build_validator_with_settings,
    channel_cut::{self, ChannelCutGate},
    clog, congestion, default_link, fault_log, fault_profile, gray_failure,
    hosts::Cluster,
    print_fuzz_input, rollback,
    run_digest::RecordedRunner as _,
    simplex::Simplex,
    single_node_tear::TEAR_TAG,
    slow,
    torn_crash::TornCrash,
    utils::apply_partition,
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
    /// The gate of the episode's channel cut, which every incarnation's
    /// receivers sit behind.
    gate: Arc<ChannelCutGate<PublicKeyOf<P>>>,
}

impl<P: Simplex> Hosts<P> {
    fn new(
        mut cluster: Cluster<P>,
        plans: Option<TornCrash>,
        gate: Arc<ChannelCutGate<PublicKeyOf<P>>>,
    ) -> Self {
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
            gate,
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

    /// Restarts the host of validator `index` and arms the replacement plan
    /// on it. Returns the channels of the new incarnation.
    async fn boot(&mut self, index: usize) -> NetworkChannels<PublicKeyOf<P>> {
        let channels = self.cluster.restart(index).await;
        if let Some(plan) = self.plans {
            self.cluster.arm(index, plan);
        }
        channels
    }

    /// Restarts `mv` on its host: crashes the host first when its engine
    /// stopped on a storage failure without a crash, logs what the crash did
    /// to the voter journal, judges that journal against what `mv` reported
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
        if self.crashes[index].is_none() {
            self.crash(mv).await;
        }
        let crash = self.crashes[index]
            .take()
            .expect("chaos harness: a restart with no crash");
        let channels = self.boot(index).await;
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
            index,
            reporter,
            channels,
            &self.gate,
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

    /// A child of the root context of `mv`'s crashed host, restarted for a
    /// visit to its storage only ([`Cluster::open_storage`]): no channel, no
    /// peer set and no task, so the validator stays unreachable.
    async fn storage(
        &mut self,
        mv: &ChaosValidator<P>,
        _context: &deterministic::Context,
    ) -> deterministic::Context {
        self.cluster.open_storage(mv.idx()).child("storage")
    }

    /// Crashes the host of `mv` again behind the barrier
    /// ([`Cluster::close_storage`]), so the validator stays down until its
    /// start.
    async fn release(&mut self, mv: &ChaosValidator<P>) {
        assert!(
            self.cluster.close_storage(mv.idx()),
            "chaos harness: validator {} released storage it did not visit",
            mv.idx()
        );
    }
}

/// Builds an incarnation of validator `index` on `node`, the running root
/// context of its host, with the validator's own settings
/// ([`FuzzInput::node_config`]), the channels its host registered behind the
/// episode's channel cut `gate`, and `reporter`, which lives on the simulator
/// host.
#[allow(clippy::too_many_arguments)]
fn build<P: Simplex>(
    node: &deterministic::Context,
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    scheme: P::Scheme,
    index: usize,
    reporter: ChaosReporter<P>,
    channels: NetworkChannels<PublicKeyOf<P>>,
    gate: &Arc<ChannelCutGate<PublicKeyOf<P>>>,
    relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
    input: &FuzzInput,
) -> ChaosValidator<P> {
    let validator = participants[index].clone();
    let partition = validator.to_string();
    let term_length = P::effective_term_length(input.term_length);
    let settings = input.node_config(index, term_length);
    let (pending, recovered, resolver) = channel_cut::wrap(gate, &validator, channels);
    #[cfg(test)]
    log::push(format!(
        "build node={index} {} lookahead={}",
        settings.knobs, settings.optimistic_views,
    ));
    build_validator_with_settings::<P, P::Elector, _, _, _, _, _, _, _>(
        Some(reporter),
        node.child("validator")
            .with_attribute("public_key", &validator),
        oracle,
        participants,
        scheme,
        validator,
        P::elector(term_length, settings.optimistic_views),
        relay.clone(),
        settings.knobs.leader_timeout(),
        settings.knobs.certification_timeout(),
        input.mailbox_size,
        settings.forwarding,
        partition,
        pending,
        recovered,
        resolver,
        input.certify,
        settings.handoff,
        input.reporting,
        EngineSettings::from_knobs(&settings.knobs),
    )
}

/// Runs one chaos episode on hosts.
pub(crate) fn run<P: Simplex>(input: FuzzInput) {
    let steps = episode_steps(&input);
    run_with::<P>(input, steps, None);
}

/// [`run`] with an explicit hard step cap and, when `plans` is set, that plan
/// armed in place of every drawn one. Returns the auditor state at the end of
/// the episode. Syncs are suspended as in Chaos, so a crash can land between a
/// write and its sync and every restart runs the durability check; the scope
/// is taken here, so the fuzz entry and the controls cannot differ in it.
/// The episode runs `input` as Chaos pins it ([`pin_input`]) under the fault
/// profile Chaos admits for it ([`admit_profile`]) and the tracing oracle of
/// Chaos ([`runner::traced`]), and releases unpaced when its congestion draws
/// unclog bursts, as the Chaos entry does ([`clog::with_burst_release`]).
fn run_with<P: Simplex>(mut input: FuzzInput, steps: usize, plans: Option<TornCrash>) -> String {
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    pin_input(&mut input);
    let (admitted, budget) = admit_profile::<P>(&mut input, steps);
    let burst = input.congestion.unclog_burst();
    runner::traced(input, move |input| {
        clog::with_burst_release(burst, move || {
            fault_profile::run(admitted, budget, move || {
                run_armed::<P>(input, steps, plans)
            })
        })
    })
}

/// [`run_with`] once the fault profile is armed: the arming of Chaos's
/// `run_armed` on a [`Cluster`]. The clogs, slow links and the pair holds of
/// a gray failure or a rollback attach before the cluster registers any
/// channel, so they reach every receiver and link at the start and at every
/// restart; the fault profile's static cut, the slow spells and the
/// congestion plan apply once the cluster is linked; every incarnation's
/// receivers sit behind the channel cut's gate; and the storage fault plan's
/// controller wraps the engine storage of its victim, whose storage the plan
/// reads and changes on the victim's own host ([`Crashes::storage`]).
fn run_armed<P: Simplex>(input: FuzzInput, steps: usize, plans: Option<TornCrash>) -> String {
    log::clear();

    let faulted = !input.storage_io.is_mild();
    let mut deadline = runner::runtime_deadline(steps, input.window_scale());
    if faulted {
        deadline += STORAGE_IO_EXTRA;
    }
    if let Some(plan) = rollback::armed() {
        deadline += rollback_extra(&plan);
    }
    let rng = FuzzRng::new(input.runtime_tape().to_vec());
    let executor = deterministic::Runner::new(
        deterministic::Config::new()
            .with_rng(rng)
            .with_timeout(Some(deadline))
            .with_catch_panics(faulted),
    );
    let _sizes = input
        .sizes_enable
        .then(|| commonware_consensus_fuzz_core::sizes::arm(input.runtime_tape()));
    // The engines, restarted ones included, take a stall timeout drawn per
    // input for their stable terms, above every engine's certification timeout.
    let _stall = commonware_consensus_fuzz_core::simplex::arm_stall_timeout(
        input.runtime_tape(),
        input.max_honest_certification_timeout(),
    );
    crate::record_run_modes(&input, P::effective_term_length(input.term_length));
    let crash_plans = FuzzRng::new(
        input
            .runtime_tape()
            .iter()
            .map(|byte| byte ^ TEAR_TAG)
            .collect(),
    );

    #[cfg(test)]
    log::push(format!("paced={}", clog::paced()));
    executor.orchestrate_recorded(|world| async move {
        let (cluster, schemes, channels) = Cluster::<P>::start_with_hook(
            world,
            input.configuration.n,
            crash_plans,
            |context, participants| {
                clog::attach(context, participants);
                gray_failure::attach::<PublicKeyOf<P>>();
                rollback::attach::<PublicKeyOf<P>>();
                slow::attach(&slow::SIMPLEX_CLASSES);
            },
        )
        .await;
        let participants = cluster.participants().to_vec();
        // The fault profile's static cut, over the links the cluster installed.
        if let Some(partition) = input.partition.set_partition() {
            apply_partition(
                cluster.oracle(),
                &participants,
                Some(partition),
                &default_link(),
            )
            .await;
            fault_log::record(fault_log::Event::Cut {
                at: fault_log::now(cluster.harness()),
                partition: *partition,
            });
        }
        slow::spells(cluster.harness(), cluster.oracle(), &participants);
        congestion::apply(
            cluster.oracle(),
            &participants,
            &input.congestion,
            input.configuration,
        )
        .await;
        print_fuzz_input::<P>(Mode::Chaos, &input);
        // The scope lives until the episode ends, so every engine of the
        // victim, restarts included, is built with the controller.
        let (mut storage, _scope) = StorageFaults::arm(&input, &participants);
        let term_length = P::effective_term_length(input.term_length);
        let _per_node_handoff = crate::arm_per_node_handoff(&input, &participants, term_length);
        // Every validator is honest: a cut's scope counts no Byzantine one.
        let cut = input.channel_cut.for_p2p_only();
        let gate = Arc::new(ChannelCutGate::new(&cut, &participants, 0));
        // Arm the replacement plans before any engine writes.
        let mut hosts = Hosts::new(cluster, plans, gate.clone());
        let relay = Arc::new(relay::Relay::new());

        let mut managed: Vec<ChaosValidator<P>> = Vec::with_capacity(participants.len());
        for (index, (scheme, channels)) in schemes.into_iter().zip(channels).enumerate() {
            let validator = participants[index].clone();
            // A reporter outlives every crash of its validator, so it lives on
            // the simulator host: a crashed host's context panics when sampled.
            // It audits with its validator's elector, of its own lookahead.
            let lookahead = input.node_config(index, term_length).optimistic_views;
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
                    elector: P::elector(term_length, lookahead),
                },
            );
            managed.push(build(
                hosts.cluster.node(index),
                hosts.cluster.oracle(),
                &participants,
                scheme,
                index,
                reporter,
                channels,
                &gate,
                &relay,
                &input,
            ));
        }
        #[cfg(test)]
        if runner::seams::take(|plant| plant == runner::seams::Plant::ForbiddenEvent).is_some() {
            crate::trace_oracle::plant::emit_chaos_site(hosts.cluster.node(0));
        }
        if cut.is_active() {
            gate.activate();
        }

        let mut context = hosts.cluster.harness().child("chaos");
        let mut oracle = hosts.cluster.oracle().clone();
        let state = runner::episode::<P, _>(
            &mut context,
            &mut oracle,
            &participants,
            &mut managed,
            &relay,
            &input,
            steps,
            &mut hosts,
            Some(&gate),
            &mut storage,
        )
        .await;
        #[cfg(test)]
        log::push(format!("channel_cut dropped={}", gate.dropped()));
        #[cfg(test)]
        log::push(format!(
            "hosts up={:?}",
            (0..participants.len())
                .map(|index| hosts.cluster.is_up(index))
                .collect::<Vec<_>>()
        ));
        state
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos::runner::seams;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_codec::{EncodeSize, Error as CodecError, Read, Write};
    use commonware_consensus_fuzz_core::{PAGE_CACHE_SIZE, PAGE_SIZE, storage_io::StorageIoPlan};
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

    /// A live control of the tracing oracle on hosts: once the validators are
    /// built, a task on validator 0's host emits an event at a site the
    /// oracle forbids in a chaos episode.
    #[test]
    fn a_forbidden_event_fails_an_episode_on_hosts() {
        let message = planted_failure(7, None, seams::Plant::ForbiddenEvent);
        assert!(message.starts_with("TRACING-ORACLE violated:"), "{message}");
    }

    /// The tracing oracle only watches an episode on hosts: the armed episode
    /// ends in the same auditor state and records the same run digests
    /// twice, and the same ones as the episode run with no collector.
    #[test]
    fn the_tracing_oracle_leaves_an_episode_on_hosts_unchanged() {
        use commonware_consensus_fuzz_core::run_digest;
        let _episode = crate::chaos::episode_held();
        let armed = || run_digest::capture(|| run_with::<P>(input(7), PLANTED_STEPS, None));
        let first = armed();
        let second = armed();
        // The input arms no fault profile and no unclog burst, so the oracle
        // is all `run_with` adds to `run_armed` on the pinned input under the
        // suspended syncs.
        let plain = run_digest::capture(|| {
            let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
            let mut input = input(7);
            pin_input(&mut input);
            run_armed::<P>(input, PLANTED_STEPS, None)
        });
        let _ = log::take();
        assert_eq!(first, second, "an armed episode replays");
        assert_eq!(
            first, plain,
            "the oracle changes no auditor state and no run digest"
        );
    }

    /// A crash input replays the same execution on hosts: the same episode
    /// twice gives the same auditor state and the same decision log, crash
    /// lines included.
    #[test]
    fn an_episode_on_hosts_replays_exactly() {
        assert_eq!(episode(7, None), episode(7, None));
    }

    /// The episode of `input` on hosts under the drawn crash plans, run
    /// twice: it passes every check and replays exactly. Returns its decision
    /// log.
    fn passes_and_replays(input: &FuzzInput) -> Vec<String> {
        let _episode = crate::chaos::episode_held();
        let run = || {
            let _ = log::take();
            let state = run_with::<P>(input.clone(), PLANTED_STEPS, None);
            (state, log::take())
        };
        let (first, first_log) = run();
        let (second, second_log) = run();
        assert_eq!(first, second, "a replay must reach the same state");
        assert_eq!(
            first_log, second_log,
            "a replay must take the same decisions"
        );
        first_log
    }

    /// The message the episode of `input` on hosts fails with while `plant`
    /// is planted.
    fn planted_input_failure(input: &FuzzInput, plant: seams::Plant) -> String {
        let _episode = crate::chaos::episode_held();
        let _planted = seams::plant(plant);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_with::<P>(input.clone(), PLANTED_STEPS, None)
        }))
        .expect_err("the planted episode must fail");
        let _ = log::take();
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("a check fails with a formatted message")
    }

    /// The knobs and lookahead every engine of `input` holds by its own
    /// settings ([`FuzzInput::node_config`]).
    fn settings_lines(input: &FuzzInput) -> Vec<String> {
        let term_length = P::effective_term_length(input.term_length);
        (0..input.configuration.n as usize)
            .map(|node| {
                let settings = input.node_config(node, term_length);
                format!(
                    "build node={node} {} lookahead={}",
                    settings.knobs, settings.optimistic_views,
                )
            })
            .collect()
    }

    /// The knobs and the heterogeneous settings reach the engines on hosts,
    /// restarted ones included: every incarnation is built with its
    /// validator's own knobs and lookahead, and the episode passes every check
    /// and replays exactly. The inputs are
    /// aggressive knobs, checked for safety only, liveness-safe knobs that
    /// slow the cluster, and liveness-safe heterogeneous settings that give
    /// one honest engine a lookahead above the run's own and split the
    /// timers, each different from the chaos settings on some engine.
    #[test]
    fn knobs_and_hetero_settings_reach_the_hosts() {
        use commonware_consensus::types::{TermLength, ViewDelta};
        use commonware_consensus_fuzz_core::{
            hetero::{HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS},
            knobs::{Knob, KnobPlan, Pick},
        };
        let aggressive = KnobPlan::DEFAULT
            .with(Knob::LeaderTimeout, Pick::Aggressive(0))
            .with(Knob::CertificationGap, Pick::Aggressive(0));
        let slow = KnobPlan::DEFAULT
            .with(Knob::ViewRetention, Pick::Safe(0))
            .with(Knob::FetchRetryDelay, Pick::Safe(2));
        let mut inputs = Vec::new();
        for knobs in [aggressive, slow] {
            let mut knobbed = input(7);
            knobbed.knobs = knobs;
            inputs.push(knobbed);
        }
        let mut outlier = input(7);
        outlier.term_length = TermLength::new(commonware_utils::NZU32!(3));
        outlier.optimistic_views = ViewDelta::zero();
        outlier.hetero = HeteroPlan::new(HeteroMode::LivenessSafe, LOOKAHEAD, Pattern::Outlier, 0);
        assert!(
            outlier.max_honest_optimistic_views(outlier.term_length) > outlier.optimistic_views
        );
        inputs.push(outlier);
        let mut timers = input(7);
        timers.hetero = HeteroPlan::new(HeteroMode::LivenessSafe, TIMERS, Pattern::SplitHalf, 0);
        inputs.push(timers);
        let chaos = settings_lines(&input(7));
        for input in inputs {
            let expected = settings_lines(&input);
            assert_ne!(
                expected, chaos,
                "the settings differ from the chaos settings"
            );
            let log = passes_and_replays(&input);
            let built = runner::tests::lines(&log, "build node=");
            assert!(
                built.len() > expected.len(),
                "an episode restarts a validator: {log:?}"
            );
            for line in built {
                let node: usize = line["build node=".len()..]
                    .split_once(' ')
                    .and_then(|(node, _)| node.parse().ok())
                    .expect("a build line names its node");
                assert_eq!(*line, expected[node], "{log:?}");
            }
        }
    }

    /// A channel cut reaches the hosts: every incarnation's receivers sit
    /// behind its gate. A persistent cut of the certificate channel and the
    /// resolver on one validator, checked for safety only, drops messages to
    /// it, and a temporary cut of the resolver on every validator heals before
    /// the terminal liveness gate; both pass every check and replay exactly.
    /// Congestion reaches them too: a temporary zero rate on every validator
    /// with unclog bursts, lifted before the terminal liveness gate, and a
    /// persistent one pass every check and replay exactly, and the episode
    /// releases unpaced exactly when its plan draws bursts.
    #[test]
    fn channel_cuts_and_congestion_reach_the_hosts() {
        use commonware_consensus_fuzz_core::{
            channel_cut::{ChannelCutMode, ChannelCutPlan, ChannelMask, Direction, Scope},
            congestion::{self, CongestionMode, CongestionPlan},
        };
        let temporary = ChannelCutPlan {
            mode: ChannelCutMode::Temporary,
            channels: ChannelMask::RESOLVER,
            direction: Direction::Bidirectional,
            scope: Scope::All,
            peer_select: 0,
        };
        let persistent = ChannelCutPlan {
            mode: ChannelCutMode::Persistent,
            channels: ChannelMask::from_bits(
                ChannelMask::RECOVERED.bits() | ChannelMask::RESOLVER.bits(),
            ),
            scope: Scope::SingleHonest,
            ..temporary
        };
        for plan in [temporary, persistent] {
            let mut cut = input(7);
            cut.channel_cut = plan;
            assert_eq!(runner::checks_liveness(&cut), plan.is_liveness_safe());
            let log = passes_and_replays(&cut);
            let dropped = runner::tests::lines(&log, "channel_cut dropped=");
            assert_eq!(dropped.len(), 1, "{log:?}");
            if plan.mode == ChannelCutMode::Persistent {
                assert_ne!(dropped[0], "channel_cut dropped=0", "{plan}: {log:?}");
            }
        }
        let temporary = CongestionPlan {
            mode: CongestionMode::Temporary,
            scope: congestion::Scope::All,
            direction: congestion::Direction::Both,
            bandwidth: 0,
            backlog: None,
            peer_select: 0,
            burst: true,
        };
        let persistent = CongestionPlan {
            mode: CongestionMode::Persistent,
            burst: false,
            ..temporary
        };
        for plan in [temporary, persistent] {
            let mut congested = input(7);
            congested.congestion = plan;
            assert_eq!(runner::checks_liveness(&congested), plan.is_liveness_safe());
            let log = passes_and_replays(&congested);
            let paced = format!("paced={}", !plan.unclog_burst());
            assert_eq!(runner::tests::lines(&log, "paced="), [&paced], "{plan}");
        }
    }

    /// A fault profile reaches the hosts: the gray failure, clogs, slow
    /// links, cut and rollback it admits attach before the cluster registers
    /// any channel. Episodes under a temporary profile of each family keep the
    /// terminal liveness gate, one under the persistent profile checks safety
    /// only, and each passes every check and replays exactly.
    #[test]
    fn fault_profiles_reach_the_hosts() {
        use commonware_consensus_fuzz_core::fault_profile::{FaultProfilePlan, Profile};
        for profile in [
            Profile::GrayAndClog,
            Profile::GrayAndCut,
            Profile::TornCrashAndGray,
            Profile::RollbackAndGray,
            Profile::RollbackAndSlow,
            Profile::PersistentGrayAndClog,
        ] {
            let mut profiled = input(7);
            profiled.fault_profile = FaultProfilePlan {
                profile,
                seed_salt: 1,
            };
            assert_eq!(
                runner::checks_liveness(&profiled),
                profile != Profile::PersistentGrayAndClog,
                "{profile:?}"
            );
            passes_and_replays(&profiled);
        }
    }

    /// The input of the storage episodes on hosts: [`input`] with the
    /// default storage sizes, so a voter journal section holds sixteen views
    /// and its blob grows past one page, and `plan`.
    fn storage_input(plan: Option<StorageIoPlan>) -> FuzzInput {
        let mut input = input(7);
        input.sizes_enable = false;
        if let Some(plan) = plan {
            input.storage_io = plan;
        }
        input
    }

    /// The first `(step, validator)` of a lifecycle action of the unfaulted
    /// storage episode on hosts that `accept` takes, searched from the last
    /// action when `last`.
    fn storage_action(accept: impl Fn(&str) -> bool, last: bool) -> (usize, usize) {
        let log = passes_and_replays(&storage_input(None));
        let mut actions = runner::tests::lifecycle(&log)
            .into_iter()
            .filter(|(_, name, _)| accept(name));
        let action = if last { actions.last() } else { actions.next() };
        action
            .map(|(step, _, node)| (step, node))
            .expect("the unfaulted episode crashes and restarts a validator")
    }

    /// A storage fault plan reaches the hosts and reads and changes its
    /// victim's storage on the victim's own host. A write failure of
    /// validator 1 stops only it, and the episode restarts its host on its
    /// durable storage. A restart plan reads the journal of the crashed
    /// victim's host as ground truth, injects failures into the restarted
    /// incarnation's opens, reads and scans, crashes it and reads back every
    /// held record. A flip of a closed journal blob of the victim's host at
    /// its last crash replays no new record, and the victim stays down, its
    /// host crashed again after the visit to its storage. Each episode passes
    /// every check and replays exactly.
    #[test]
    fn storage_fault_plans_reach_the_hosts() {
        use commonware_consensus_fuzz_core::storage_io::{Ops, RESTART_OPS, StorageIoMode};
        let stop = runner::tests::storage_plan(StorageIoMode::IoError, Ops::WRITE, 1, 1);
        let log = passes_and_replays(&storage_input(Some(stop)));
        let stops = runner::tests::lines(&log, "storage_io stop ");
        assert!(
            stops.len() == 1
                && stops[0].starts_with(&format!("storage_io stop node=1 ops={} ", Ops::WRITE))
                && !stops[0].ends_with("accepted=0"),
            "{log:?}"
        );

        let (step, victim) = storage_action(|name| name != "Kill", false);
        let restart =
            runner::tests::storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, victim, step);
        let log = passes_and_replays(&storage_input(Some(restart)));
        let readbacks = runner::tests::lines(&log, "storage_io readback ");
        assert!(
            readbacks.len() == 1
                && readbacks[0].starts_with(&format!("storage_io readback node={victim} held="))
                && !readbacks[0].contains("held=0 "),
            "{log:?}"
        );

        let (step, victim) = storage_action(|name| name != "Start", true);
        let flip = runner::tests::storage_plan(StorageIoMode::Bitflip, Ops::NONE, victim, step);
        let log = passes_and_replays(&storage_input(Some(flip)));
        let flips = runner::tests::lines(&log, "storage_io flip ");
        assert!(
            flips.len() == 1
                && flips[0].starts_with(&format!("storage_io flip node={victim} blob=")),
            "{log:?}"
        );
        let mut up = [true; 4];
        up[victim] = false;
        assert_eq!(
            runner::tests::lines(&log, "hosts up="),
            [&format!("hosts up={up:?}")],
            "the flipped victim's host stays down: {log:?}"
        );
    }

    /// The controls of the storage checks on hosts: a record of the ground
    /// truth that returns changed, and a voter journal removed from the
    /// victim's host after the faulty incarnation's crash, each fail the
    /// restart plan's read-back; a flip whose read before it counts as empty
    /// fails the flip check.
    #[test]
    fn storage_checks_fail_planted_faults_on_hosts() {
        use super::super::storage::{FLIP_DIVERGED, READBACK_DIVERGED};
        use commonware_consensus_fuzz_core::storage_io::{Ops, RESTART_OPS, StorageIoMode};
        let (step, victim) = storage_action(|name| name != "Kill", false);
        let restart = storage_input(Some(runner::tests::storage_plan(
            StorageIoMode::IoErrorOnRestart,
            RESTART_OPS,
            victim,
            step,
        )));
        for plant in [
            seams::Plant::ReadbackChangesRecord,
            seams::Plant::ReadbackLosesJournal,
        ] {
            let message = planted_input_failure(&restart, plant);
            assert!(
                message.starts_with(READBACK_DIVERGED),
                "{plant:?}: {message}"
            );
        }
        let (step, victim) = storage_action(|name| name != "Start", true);
        let flip = storage_input(Some(runner::tests::storage_plan(
            StorageIoMode::Bitflip,
            Ops::NONE,
            victim,
            step,
        )));
        let message = planted_input_failure(&flip, seams::Plant::FlipAddsRecord);
        assert!(message.starts_with(FLIP_DIVERGED), "{message}");
    }

    /// The fuzz entry runs the empty input and a few short random inputs,
    /// decoded as the target decodes them ([`crate::inputs::ChaosInput`]),
    /// without a panic.
    #[test]
    fn short_inputs_run_on_hosts() {
        let mut rng = commonware_utils::test_rng();
        let mut inputs = vec![Vec::new()];
        for len in [4usize, 16, 64] {
            inputs.push((0..len).map(|_| rng.random()).collect::<Vec<u8>>());
        }
        for bytes in inputs {
            let input = crate::inputs::ChaosInput::arbitrary(&mut Unstructured::new(&bytes))
                .expect("a short input decodes");
            crate::fuzz_chaos_hosts::<P>(input.into_fuzz_input());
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
