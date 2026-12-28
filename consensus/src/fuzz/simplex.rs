//! Deterministic simulations of Simplex with a mutating Byzantine participant.

mod bounds;
mod connected;
mod disrupter;
mod invariants;
#[cfg(test)]
mod planted;
mod schemes;
mod strategy;
mod types;
mod utils;

use self::{
    disrupter::Disrupter,
    strategy::{AnyScope, FutureScope, SmallScope, StrategyChoice},
    utils::{Action, Partition, link_peers, register},
};
use crate::{
    Handoff, IndexSubscription, Monitor, Viewable,
    simplex::{
        Engine, Floor, ForwardPolicy, SkipBudget, SkipPolicy, config,
        mocks::{application, relay, reporter},
        types::{Certificate, Vote},
    },
    twins,
    types::{Delta, Epoch, TermLength, View, ViewDelta},
};
use arbitrary::Arbitrary;
use commonware_codec::{Decode, DecodeExt};
use commonware_cryptography::{
    Sha256,
    certificate::{Verifier as _, mocks::Fixture},
    ed25519::PublicKey as Ed25519PublicKey,
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Recipients,
    simulated::{Config as NetworkConfig, Link, Network, Oracle, SplitOrigin, SplitTarget},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, IoBuf, Runner, Spawner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    FuzzRng, NZDuration, NZU16, NZU32, NZU64, NZUsize, NonZeroDuration, SystemTimeExt as _,
    probability,
};
pub(super) use connected::ConnectedPlan;
use futures::future::{join_all, pending};
use schemes::{
    Simplex, SimplexBls12381MinPk, SimplexBls12381MinSig, SimplexBls12381MultisigMinPk,
    SimplexBls12381MultisigMinSig, SimplexEd25519, SimplexFaest, SimplexFnDsa, SimplexMlDsa,
    SimplexSecp256r1, SimplexSlhDsa, SimplexWotsC,
};
use std::{
    collections::HashMap,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    panic,
    pin::pin,
    sync::Arc,
    time::Duration,
};

const EPOCH: u64 = 333;

const VIEWS_PER_SECTION: NonZeroU64 = NZU64!(16);
const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
const FAULT_INJECTION_RATIO: u64 = 5;
const MIN_NUMBER_OF_FAULTS: u64 = 2;
const MIN_REQUIRED_CONTAINERS: u64 = 5;
const MAX_REQUIRED_CONTAINERS: u64 = 50;
const MAX_SLEEP_DURATION: Duration = Duration::from_secs(15);
const SLOT_CHECK_INTERVAL: Duration = Duration::from_millis(100);
const MIN_PRE_GST_DURATION: Duration = Duration::from_secs(30);
const MAX_PRE_GST_DURATION: Duration = Duration::from_secs(120);
/// Shortest time every correct validator has to finalize the required containers after GST.
const POST_GST_LIVENESS_WINDOW: Duration = Duration::from_secs(180);
const NAMESPACE: &[u8] = b"consensus_fuzz";
const MAX_RAW_BYTES: usize = 32_768;

/// Honest handoff decisions: wait for parent certification, relay early but hold the vote,
/// or vote early.
const HANDOFF_DECISIONS: [Handoff<()>; 3] = [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

/// A synchronous link: every link of a connected network without faults, and every link after
/// GST.
const FAST_LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::from_millis(1),
    success_rate: probability!(1.0),
};

/// Simulated time a connected run that can finalize keeps its pre-GST links: two seconds per
/// required container, within `[MIN_PRE_GST_DURATION, MAX_PRE_GST_DURATION]`. The shortest
/// bound outlasts every engine timeout twice, so a pre-GST stall spans several timeouts.
const fn pre_gst_heal_after(required_containers: u64) -> Duration {
    let secs = required_containers.saturating_mul(2);
    let min = MIN_PRE_GST_DURATION.as_secs();
    let max = MAX_PRE_GST_DURATION.as_secs();
    if secs < min {
        MIN_PRE_GST_DURATION
    } else if secs > max {
        MAX_PRE_GST_DURATION
    } else {
        Duration::from_secs(secs)
    }
}

/// Simulated time every correct validator has to finalize the required containers after GST:
/// one second per required container, at least `POST_GST_LIVENESS_WINDOW`. A view whose leader
/// is faulty can wait out the one-second leader timeout, so long runs get a longer window.
const fn post_gst_liveness_window(required_containers: u64) -> Duration {
    let min = POST_GST_LIVENESS_WINDOW.as_secs();
    if required_containers > min {
        Duration::from_secs(required_containers)
    } else {
        POST_GST_LIVENESS_WINDOW
    }
}

/// Network configuration for fuzz testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Configuration {
    /// Total number of nodes.
    n: u32,
    /// Number of faulty (Byzantine) nodes.
    faults: u32,
    /// Number of correct (honest) nodes.
    correct: u32,
}

impl Configuration {
    const fn new(n: u32, faults: u32, correct: u32) -> Self {
        Self { n, faults, correct }
    }

    /// Returns true if this configuration can make progress (liveness).
    fn can_finalize(&self) -> bool {
        self.faults <= bounds::max_faults(self.n)
    }
}

/// 4 nodes, 1 faulty, 3 correct (standard BFT config)
const N4F1C3: Configuration = Configuration::new(4, 1, 3);
/// 4 nodes, 3 faulty, 1 correct (adversarial majority, no liveness)
const N4F3C1: Configuration = Configuration::new(4, 3, 1);

async fn setup_degraded_network<E: Clock>(
    oracle: &mut Oracle<Ed25519PublicKey, E>,
    participants: &[Ed25519PublicKey],
) {
    let Some(victim) = participants.last() else {
        return;
    };
    let victim_idx = participants.len() - 1;
    let degraded = Link {
        latency: Duration::from_millis(50),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.6),
    };
    for (peer_idx, peer) in participants.iter().enumerate() {
        if peer_idx == victim_idx {
            continue;
        }
        for (from, to) in [(victim, peer), (peer, victim)] {
            oracle
                .update_link(from.clone(), to.clone(), degraded.clone())
                .await
                .unwrap();
        }
    }
}

/// A generated configuration and entropy for a Simplex simulation.
#[derive(Debug, Clone)]
pub struct FuzzInput {
    raw_bytes: Vec<u8>,
    required_containers: u64,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    heterogeneous_optimism: bool,
    handoff: Handoff<()>,
    degraded_network: bool,
    configuration: Configuration,
    partition: Partition,
    strategy: StrategyChoice,
}

impl Arbitrary<'_> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        // Bias towards Connected partition
        let partition = match u.int_in_range(0..=99)? {
            0..=79 => Partition::Connected,                    // 80%
            80..=84 => Partition::Isolated,                    // 5%
            85..=89 => Partition::TwoPartitionsWithByzantine,  // 5%
            90..=94 => Partition::ManyPartitionsWithByzantine, // 5%
            _ => Partition::Ring,                              // 5%
        };

        let configuration = match u.int_in_range(1..=100)? {
            1..=95 => N4F1C3, // 95%
            _ => N4F3C1,      // 5%
        };

        // Bias degraded networking - 1%
        let degraded_network = partition == Partition::Connected
            && configuration == N4F1C3
            && u.int_in_range(0..=99)? == 1;

        let required_containers =
            u.int_in_range(MIN_REQUIRED_CONTAINERS..=MAX_REQUIRED_CONTAINERS)?;
        let term_length = TermLength::new(NZU32!(u.int_in_range(1..=5)?));
        let optimistic_views =
            ViewDelta::new(u.int_in_range(0..=max_optimistic_views(term_length))?);
        let heterogeneous_optimism = u.arbitrary()?;
        let handoff = *u.choose(&HANDOFF_DECISIONS)?;

        // SmallScope mutations with round-based injections - 80%,
        // AnyScope mutations - 10%,
        // FutureScope mutations with round-based injections - 10%
        let fault_rounds_bound = u.int_in_range(1..=required_containers)?;
        let max_faults = fault_rounds_bound / FAULT_INJECTION_RATIO;
        let min_faults = MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
        let fault_rounds = u.int_in_range(0..=max_faults)?.max(min_faults);
        let strategy = match u.int_in_range(0..=9)? {
            0 => StrategyChoice::Any,
            1 => StrategyChoice::Future {
                fault_rounds,
                fault_rounds_bound,
            },
            _ => StrategyChoice::Small {
                fault_rounds,
                fault_rounds_bound,
            },
        };

        // Collect bytes for RNG
        let remaining = u.len().min(MAX_RAW_BYTES);
        let raw_bytes = u.bytes(remaining)?.to_vec();

        Ok(Self {
            raw_bytes,
            partition,
            configuration,
            degraded_network,
            required_containers,
            term_length,
            optimistic_views,
            heterogeneous_optimism,
            handoff,
            strategy,
        })
    }
}

/// Derive a per-validator optimistic-view budget from the fuzzed base value.
///
/// Mismatched values across validators are safe (see
/// [`crate::simplex::elector::Terms::stable`]), so a
/// heterogeneous run varies them deterministically per validator. A
/// homogeneous run gives every validator the base value, covering uniform
/// deployments (including optimism disabled everywhere).
const fn validator_optimistic_views(input: &FuzzInput, validator: usize) -> ViewDelta {
    if !input.heterogeneous_optimism {
        return input.optimistic_views;
    }
    ViewDelta::new(
        (input.optimistic_views.get() + validator as u64)
            % (max_optimistic_views(input.term_length) + 1),
    )
}

/// Largest fuzzed optimistic-view value: the domain `[0, term_length + 2]`
/// covers 0 (optimistic validation disabled), the term-length boundary, and
/// values beyond the term length, which production accepts but caps.
const fn max_optimistic_views(term_length: TermLength) -> u64 {
    term_length.get() + 2
}

type NetworkChannels = (
    (
        commonware_p2p::simulated::Sender<Ed25519PublicKey, deterministic::Context>,
        commonware_p2p::simulated::Receiver<Ed25519PublicKey>,
    ),
    (
        commonware_p2p::simulated::Sender<Ed25519PublicKey, deterministic::Context>,
        commonware_p2p::simulated::Receiver<Ed25519PublicKey>,
    ),
    (
        commonware_p2p::simulated::Sender<Ed25519PublicKey, deterministic::Context>,
        commonware_p2p::simulated::Receiver<Ed25519PublicKey>,
    ),
);

/// Common setup for fuzz tests: network, participants, links.
async fn setup_network<P: Simplex>(
    context: &mut deterministic::Context,
    input: &FuzzInput,
) -> (
    Oracle<Ed25519PublicKey, deterministic::Context>,
    Vec<Ed25519PublicKey>,
    Vec<P::Scheme>,
    HashMap<Ed25519PublicKey, NetworkChannels>,
) {
    let Fixture {
        participants,
        schemes,
        ..
    } = P::fixture(context, NAMESPACE, input.configuration.n);
    let (network, mut oracle) = Network::new_with_peers(
        context.child("network"),
        NetworkConfig {
            max_size: 1024 * 1024,
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: false,
            tracked_peer_sets: NZUsize!(1),
        },
        participants.clone(),
    )
    .await;
    network.start();

    let registrations = register(&mut oracle, &participants).await;

    link_peers(
        &mut oracle,
        &participants,
        Action::Link(FAST_LINK),
        input.partition.filter(),
    )
    .await;

    if input.partition == Partition::Connected
        && input.configuration == N4F1C3
        && input.degraded_network
    {
        setup_degraded_network(&mut oracle, &participants).await;
    }

    (oracle, participants, schemes, registrations)
}

/// Start a Disrupter with the given strategy and network channels.
fn start_disrupter<P: Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    strategy: &StrategyChoice,
    vote_network: (
        impl commonware_p2p::Sender<Name = Ed25519PublicKey>,
        impl commonware_p2p::Receiver<Name = Ed25519PublicKey>,
    ),
    certificate_network: (
        impl commonware_p2p::Sender<Name = Ed25519PublicKey>,
        impl commonware_p2p::Receiver<Name = Ed25519PublicKey>,
    ),
    resolver_network: (
        impl commonware_p2p::Sender<Name = Ed25519PublicKey>,
        impl commonware_p2p::Receiver<Name = Ed25519PublicKey>,
    ),
) {
    match *strategy {
        StrategyChoice::Small {
            fault_rounds,
            fault_rounds_bound,
        } => {
            let disrupter = Disrupter::new(
                context,
                scheme,
                SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
            );
            disrupter.start(vote_network, certificate_network, resolver_network);
        }
        StrategyChoice::Any => {
            let disrupter = Disrupter::new(context, scheme, AnyScope);
            disrupter.start(vote_network, certificate_network, resolver_network);
        }
        StrategyChoice::Future {
            fault_rounds,
            fault_rounds_bound,
        } => {
            let disrupter = Disrupter::new(
                context,
                scheme,
                FutureScope {
                    fault_rounds,
                    fault_rounds_bound,
                },
            );
            disrupter.start(vote_network, certificate_network, resolver_network);
        }
    }
}

/// Spawn a Disrupter for a Byzantine node.
fn spawn_disrupter<P: Simplex>(
    context: deterministic::Context,
    scheme: P::Scheme,
    input: &FuzzInput,
    channels: NetworkChannels,
) {
    let (vote_network, certificate_network, resolver_network) = channels;
    start_disrupter::<P>(
        context.child("disrupter"),
        scheme,
        &input.strategy,
        vote_network,
        certificate_network,
        resolver_network,
    );
}

/// Spawn an honest validator with application, reporter, and engine.
#[allow(clippy::too_many_arguments)]
fn spawn_honest_validator<
    P,
    PendingSender,
    PendingReceiver,
    RecoveredSender,
    RecoveredReceiver,
    ResolverSender,
    ResolverReceiver,
>(
    context: deterministic::Context,
    oracle: &Oracle<Ed25519PublicKey, deterministic::Context>,
    participants: &[Ed25519PublicKey],
    term_length: TermLength,
    optimistic_views: ViewDelta,
    handoff: Handoff<()>,
    scheme: P::Scheme,
    validator: Ed25519PublicKey,
    relay: Arc<relay::Relay<Sha256Digest, Ed25519PublicKey>>,
    leader_timeout: NonZeroDuration,
    certification_timeout: Duration,
    pending: (PendingSender, PendingReceiver),
    recovered: (RecoveredSender, RecoveredReceiver),
    resolver: (ResolverSender, ResolverReceiver),
) -> reporter::Reporter<deterministic::Context, P::Scheme, P::Elector, Sha256Digest>
where
    P: Simplex,
    PendingSender: commonware_p2p::Sender<Name = Ed25519PublicKey>,
    PendingReceiver: commonware_p2p::Receiver<Name = Ed25519PublicKey>,
    RecoveredSender: commonware_p2p::Sender<Name = Ed25519PublicKey>,
    RecoveredReceiver: commonware_p2p::Receiver<Name = Ed25519PublicKey>,
    ResolverSender: commonware_p2p::Sender<Name = Ed25519PublicKey>,
    ResolverReceiver: commonware_p2p::Receiver<Name = Ed25519PublicKey>,
{
    let elector = P::elector(term_length, optimistic_views);
    let reporter_cfg = reporter::Config {
        participants: participants.try_into().expect("public keys are unique"),
        scheme: scheme.clone(),
        elector: elector.clone(),
    };
    let reporter = reporter::Reporter::new(context.child("reporter"), reporter_cfg);

    let app_cfg = application::Config::<Sha256, _> {
        relay,
        me: validator.clone(),
        propose_latency: (10.0, 5.0),
        verify_latency: (10.0, 5.0),
        certify_latency: (10.0, 5.0),
        should_certify: application::Certifier::Always,
    };
    let (mut actor, application) =
        application::Application::new(context.child("application"), app_cfg);
    actor.set_handoff(handoff);
    actor.start();

    let blocker = oracle.control(validator.clone());
    let engine_cfg = config::Config {
        blocker,
        scheme,
        elector,
        automaton: application.clone(),
        relay: application,
        reporter: reporter.clone(),
        partition: validator.to_string(),
        mailbox_size: NZUsize!(1024),
        epoch: Epoch::new(EPOCH),
        floor: Floor::Genesis(application::genesis::<Sha256>(Epoch::new(EPOCH))),
        leader_timeout,
        certification_timeout,
        timeout_retry: NZDuration!(Duration::from_secs(10)),
        fetch_timeout: NZDuration!(Duration::from_secs(1)),
        fetch_retry_delay: Duration::from_millis(100),
        view_retention: Delta::new(10),
        skip: SkipPolicy::Enabled {
            timeout: Duration::from_secs(11),
            budget: SkipBudget::Participants,
        },
        views_per_section: VIEWS_PER_SECTION,
        replay_buffer: NZUsize!(1024 * 1024),
        write_buffer: NZUsize!(1024 * 1024),
        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        strategy: Sequential,
        forward: ForwardPolicy::Disabled,
        track_historical_votes: false,
    };
    let engine = Engine::new(context.child("engine"), engine_cfg);
    engine.start(pending, recovered, resolver);

    reporter
}

fn run<P: Simplex>(input: FuzzInput) -> Outcome {
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    let executor = deterministic::Runner::new(cfg);
    executor.start(|mut context| async move {
        let (mut oracle, participants, schemes, mut registrations) =
            setup_network::<P>(&mut context, &input).await;
        #[cfg(test)]
        planted::cut(&mut oracle, &participants, &input).await;

        let relay = Arc::new(relay::Relay::<Sha256Digest, _>::new());
        let mut reporters = Vec::new();
        let config = input.configuration;

        // Spawn Byzantine nodes (Disrupters only)
        for i in 0..config.faults as usize {
            let validator = participants[i].clone();
            let channels = registrations.remove(&validator).unwrap();
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            spawn_disrupter::<P>(ctx, schemes[i].clone(), &input, channels);
        }

        // Spawn honest validators
        for i in (config.faults as usize)..(config.n as usize) {
            let validator = participants[i].clone();
            let (pending, recovered, resolver) = registrations.remove(&validator).unwrap();
            let ctx = context
                .child("validator")
                .with_attribute("public_key", &validator);
            let reporter = spawn_honest_validator::<P, _, _, _, _, _, _>(
                ctx,
                &oracle,
                &participants,
                input.term_length,
                validator_optimistic_views(&input, i),
                input.handoff,
                schemes[i].clone(),
                validator.clone(),
                relay.clone(),
                NZDuration!(Duration::from_secs(1)),
                Duration::from_secs(2),
                pending,
                recovered,
                resolver,
            );
            reporters.push((validator, reporter));
        }

        // Wait for finalization or timeout
        let outcome = if input.partition == Partition::Connected && config.can_finalize() {
            let signers = schemes[config.faults as usize..].to_vec();
            await_finalizers::<P>(
                &context,
                &mut oracle,
                &participants,
                &mut reporters,
                &input,
                Mode::Standard,
                signers,
            )
            .await
        } else {
            context.sleep(MAX_SLEEP_DURATION).await;
            Ok(Outcome::Elapsed)
        };

        let states = invariants::extract(
            reporters
                .into_iter()
                .map(|(_, reporter)| reporter)
                .collect(),
            config.n as usize,
        );
        invariants::check::<P>(config, input.term_length, states);
        outcome.unwrap_or_else(|liveness| panic!("{liveness}"))
    })
}

/// A correct validator's identity and the reporter of its engine.
type HonestReporter<P> = (
    Ed25519PublicKey,
    reporter::Reporter<
        deterministic::Context,
        <P as Simplex>::Scheme,
        <P as Simplex>::Elector,
        Sha256Digest,
    >,
);

/// Waits, under partial synchrony, until every correct validator finalizes the required
/// containers. The pre-GST links stay until `pre_gst_heal_after` passes; then every directed
/// link becomes `FAST_LINK` (GST), and the validators must finish within
/// `post_gst_liveness_window`, or this returns the liveness failure. The caller checks the
/// safety invariants before it panics with it, so a stall that a safety violation causes is
/// reported as that violation. A correct validator that spends its last one-time slot ends the
/// run in either phase: an exhausted signer stops voting, so the run can stall with no
/// liveness bug.
async fn await_finalizers<P: Simplex>(
    context: &deterministic::Context,
    oracle: &mut Oracle<Ed25519PublicKey, deterministic::Context>,
    participants: &[Ed25519PublicKey],
    reporters: &mut [HonestReporter<P>],
    input: &FuzzInput,
    mode: Mode,
    signers: Vec<P::Scheme>,
) -> Result<Outcome, String> {
    let mut finalizers = Vec::new();
    for (validator, reporter) in reporters.iter_mut() {
        let required_containers = input.required_containers;
        let (mut latest, mut monitor): (View, IndexSubscription<View>) = reporter.subscribe().await;
        finalizers.push(
            context
                .child("finalizer")
                .with_attribute("public_key", &*validator)
                .spawn(move |_| async move {
                    while latest.get() < required_containers {
                        latest = monitor.recv().await.expect("event missing");
                    }
                }),
        );
    }
    let mut finalized = pin!(join_all(finalizers));
    let mut exhausted = pin!(async {
        if signers.iter().all(|signer| P::slots_left(signer).is_none()) {
            return pending().await;
        }
        while signers
            .iter()
            .all(|signer| P::slots_left(signer) != Some(0))
        {
            context.sleep(SLOT_CHECK_INTERVAL).await;
        }
    });

    let pre_gst = pre_gst_heal_after(input.required_containers);
    select! {
        _ = &mut finalized => return Ok(Outcome::Finalized),
        _ = &mut exhausted => return Ok(Outcome::SlotsExhausted),
        _ = context.sleep(pre_gst) => {},
    }

    #[cfg(test)]
    let link = planted::heal_link();
    #[cfg(not(test))]
    let link = FAST_LINK;
    link_peers(oracle, participants, Action::Update(link), None).await;

    let window = post_gst_liveness_window(input.required_containers);
    select! {
        _ = &mut finalized => Ok(Outcome::Finalized),
        _ = &mut exhausted => Ok(Outcome::SlotsExhausted),
        _ = context.sleep(window) => {
            // A signer can spend its last slot after the last slot check.
            if signers.iter().any(|signer| P::slots_left(signer) == Some(0)) {
                return Ok(Outcome::SlotsExhausted);
            }
            let progress: Vec<_> = reporters
                .iter()
                .map(|(validator, reporter)| {
                    let index = participants
                        .iter()
                        .position(|participant| participant == validator)
                        .expect("a correct validator participates");
                    let finalized = reporter.finalizations.lock().keys().max().map(|view| view.get());
                    let notarized = reporter.notarizations.lock().keys().max().map(|view| view.get());
                    let nullified = reporter.nullifications.lock().keys().max().map(|view| view.get());
                    format!(
                        "validator {index}: finalized={finalized:?} notarized={notarized:?} \
                         nullified={nullified:?}"
                    )
                })
                .collect();
            Err(format!(
                "Invariant violation: liveness failure after GST heal: mode={mode:?} \
                 pre_gst={pre_gst:?} window={window:?} now={:?} \
                 required_containers={} term_length={:?} optimistic_views={:?} \
                 heterogeneous_optimism={} handoff={:?} degraded_network={} strategy={:?} \
                 progress=[{}]",
                context.current().epoch(),
                input.required_containers,
                input.term_length,
                input.optimistic_views,
                input.heterogeneous_optimism,
                input.handoff,
                input.degraded_network,
                input.strategy,
                progress.join("; "),
            ))
        },
    }
}

fn run_with_twin_mutator<P: Simplex>(input: FuzzInput) -> Outcome {
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    let executor = deterministic::Runner::new(cfg);
    executor.start(|mut context| async move {
        let (mut oracle, participants, schemes, mut registrations) =
            setup_network::<P>(&mut context, &input).await;
        let participants: Arc<[_]> = participants.into();

        link_peers(
            &mut oracle,
            participants.as_ref(),
            Action::Update(Link {
                latency: Duration::from_millis(500),
                jitter: Duration::from_millis(500),
                success_rate: probability!(1.0),
            }),
            input.partition.filter(),
        )
        .await;
        #[cfg(test)]
        planted::cut(&mut oracle, participants.as_ref(), &input).await;

        let relay = Arc::new(relay::Relay::<Sha256Digest, _>::new());
        let mut reporters = Vec::new();
        let config = input.configuration;
        let term_length = input.term_length;

        // Spawn Byzantine twins: primary (legitimate engine) + secondary (Disrupter)
        for (idx, validator) in participants.iter().enumerate().take(config.faults as usize) {
            let context = context
                .child("twin")
                .with_attribute("public_key", validator);
            let scheme = schemes[idx].clone();
            let (vote_network, certificate_network, resolver_network) = registrations
                .remove(validator)
                .expect("validator should be registered");

            let make_vote_forwarder = || {
                let participants = participants.clone();
                move |origin: SplitOrigin, recipients: &Recipients<_>, message: &IoBuf| {
                    let Ok(msg) = Vote::<P::Scheme, Sha256Digest>::decode(message.clone()) else {
                        return Some(recipients.clone());
                    };
                    let (primary, secondary) =
                        twins::view_partitions(msg.view(), term_length, participants.as_ref());
                    match origin {
                        SplitOrigin::Primary => Some(Recipients::Some(primary)),
                        SplitOrigin::Secondary => Some(Recipients::Some(secondary)),
                    }
                }
            };
            let make_certificate_forwarder = || {
                let codec = schemes[idx].certificate_codec_config();
                let participants = participants.clone();
                move |origin: SplitOrigin, recipients: &Recipients<_>, message: &IoBuf| {
                    let Ok(msg) =
                        Certificate::<P::Scheme, Sha256Digest>::decode_cfg(message.clone(), &codec)
                    else {
                        return Some(recipients.clone());
                    };
                    let (primary, secondary) =
                        twins::view_partitions(msg.view(), term_length, participants.as_ref());
                    match origin {
                        SplitOrigin::Primary => Some(Recipients::Some(primary)),
                        SplitOrigin::Secondary => Some(Recipients::Some(secondary)),
                    }
                }
            };
            let make_vote_router = || {
                let participants = participants.clone();
                move |(sender, message): &(_, IoBuf)| {
                    let Ok(msg) = Vote::<P::Scheme, Sha256Digest>::decode(message.clone()) else {
                        return SplitTarget::None;
                    };
                    twins::view_route(msg.view(), term_length, sender, participants.as_ref())
                }
            };
            let make_certificate_router = || {
                let codec = schemes[idx].certificate_codec_config();
                let participants = participants.clone();
                move |(sender, message): &(_, IoBuf)| {
                    let Ok(msg) =
                        Certificate::<P::Scheme, Sha256Digest>::decode_cfg(message.clone(), &codec)
                    else {
                        return SplitTarget::None;
                    };
                    twins::view_route(msg.view(), term_length, sender, participants.as_ref())
                }
            };
            let (vote_sender, vote_receiver) = vote_network;
            let (certificate_sender, certificate_receiver) = certificate_network;
            let (resolver_sender, resolver_receiver) = resolver_network;

            let (vote_sender_primary, vote_sender_secondary) =
                vote_sender.split_with(make_vote_forwarder());
            let (vote_receiver_primary, vote_receiver_secondary) =
                vote_receiver.split_with(context.child("pending_split"), make_vote_router());
            let (certificate_sender_primary, certificate_sender_secondary) =
                certificate_sender.split_with(make_certificate_forwarder());
            let (certificate_receiver_primary, certificate_receiver_secondary) =
                certificate_receiver
                    .split_with(context.child("recovered_split"), make_certificate_router());
            let (resolver_sender_primary, resolver_sender_secondary) = resolver_sender
                .split_with(|_origin, recipients, _message| Some(recipients.clone()));
            let (resolver_receiver_primary, resolver_receiver_secondary) = resolver_receiver
                .split_with(context.child("resolver_split"), |_| SplitTarget::Both);

            // Primary: legitimate engine
            let primary_context = context.child("primary");
            let primary_elector =
                P::elector(input.term_length, validator_optimistic_views(&input, idx));
            let reporter_cfg = reporter::Config {
                participants: participants
                    .as_ref()
                    .try_into()
                    .expect("public keys are unique"),
                scheme: scheme.clone(),
                elector: primary_elector.clone(),
            };
            let reporter = reporter::Reporter::new(primary_context.child("reporter"), reporter_cfg);

            let app_cfg = application::Config::<Sha256, _> {
                relay: relay.clone(),
                me: validator.clone(),
                propose_latency: (10.0, 5.0),
                verify_latency: (10.0, 5.0),
                certify_latency: (10.0, 5.0),
                should_certify: application::Certifier::Always,
            };
            let (mut actor, application) =
                application::Application::new(primary_context.child("application"), app_cfg);
            actor.set_handoff(input.handoff);
            actor.start();

            let blocker = oracle.control(validator.clone());
            let engine_cfg = config::Config {
                blocker,
                scheme: scheme.clone(),
                elector: primary_elector,
                automaton: application.clone(),
                relay: application,
                reporter,
                partition: format!("twin_{idx}_primary"),
                mailbox_size: NZUsize!(1024),
                epoch: Epoch::new(EPOCH),
                floor: Floor::Genesis(application::genesis::<Sha256>(Epoch::new(EPOCH))),
                leader_timeout: NZDuration!(Duration::from_secs(1)),
                certification_timeout: Duration::from_millis(1_500),
                timeout_retry: NZDuration!(Duration::from_secs(10)),
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                fetch_retry_delay: Duration::from_millis(100),
                view_retention: Delta::new(10),
                skip: SkipPolicy::Enabled {
                    timeout: Duration::from_secs(11),
                    budget: SkipBudget::Participants,
                },
                views_per_section: VIEWS_PER_SECTION,
                replay_buffer: NZUsize!(1024 * 1024),
                write_buffer: NZUsize!(1024 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                strategy: Sequential,
                forward: ForwardPolicy::Disabled,
                track_historical_votes: false,
            };
            let engine = Engine::new(primary_context.child("engine"), engine_cfg);
            engine.start(
                (vote_sender_primary, vote_receiver_primary),
                (certificate_sender_primary, certificate_receiver_primary),
                (resolver_sender_primary, resolver_receiver_primary),
            );

            // Secondary: Disrupter
            start_disrupter::<P>(
                context.child("secondary"),
                scheme,
                &input.strategy,
                (vote_sender_secondary, vote_receiver_secondary),
                (certificate_sender_secondary, certificate_receiver_secondary),
                (resolver_sender_secondary, resolver_receiver_secondary),
            );
        }

        // Spawn honest validators
        for (idx, validator) in participants.iter().enumerate().skip(config.faults as usize) {
            let ctx = context
                .child("honest")
                .with_attribute("public_key", validator);
            let (pending, recovered, resolver) = registrations
                .remove(validator)
                .expect("validator should be registered");
            let reporter = spawn_honest_validator::<P, _, _, _, _, _, _>(
                ctx,
                &oracle,
                participants.as_ref(),
                input.term_length,
                validator_optimistic_views(&input, idx),
                input.handoff,
                schemes[idx].clone(),
                validator.clone(),
                relay.clone(),
                NZDuration!(Duration::from_secs(1)),
                Duration::from_millis(1_500),
                pending,
                recovered,
                resolver,
            );
            reporters.push((validator.clone(), reporter));
        }

        // Wait for finalization or timeout
        let outcome = if input.partition == Partition::Connected && config.can_finalize() {
            let signers = schemes[config.faults as usize..].to_vec();
            await_finalizers::<P>(
                &context,
                &mut oracle,
                participants.as_ref(),
                &mut reporters,
                &input,
                Mode::Twin,
                signers,
            )
            .await
        } else {
            context.sleep(MAX_SLEEP_DURATION).await;
            Ok(Outcome::Elapsed)
        };

        let states = invariants::extract(
            reporters
                .into_iter()
                .map(|(_, reporter)| reporter)
                .collect(),
            config.n as usize,
        );
        invariants::check::<P>(config, input.term_length, states);
        outcome.unwrap_or_else(|liveness| panic!("{liveness}"))
    })
}

/// Largest number of finalized containers an FN-DSA fuzz run waits for: FN-DSA signing
/// dominates a run, so its runs are shorter than the other schemes'.
pub const FN_DSA_MAX_REQUIRED_CONTAINERS: u64 = 15;

/// Largest number of finalized containers an SLH-DSA fuzz run waits for: SLH-DSA signing
/// dominates a run even more than FN-DSA signing.
pub const SLH_DSA_MAX_REQUIRED_CONTAINERS: u64 = MIN_REQUIRED_CONTAINERS;

/// Largest number of finalized containers a FAEST fuzz run waits for: in a sanitizer fuzz build,
/// FAEST signing and verification make a run cost about as much as an SLH-DSA run of the same
/// length.
pub const FAEST_MAX_REQUIRED_CONTAINERS: u64 = MIN_REQUIRED_CONTAINERS;

impl FuzzInput {
    /// Maps the drawn number of required containers into `MIN_REQUIRED_CONTAINERS..=max`, and
    /// the fault window of the strategy into the new count, as drawing them with `max` would.
    /// An input drawn with a bound of at most `max` is unchanged.
    ///
    /// # Panics
    ///
    /// Panics if `max` is below the smallest number of required containers.
    pub fn with_max_containers(mut self, max: u64) -> Self {
        assert!(max >= MIN_REQUIRED_CONTAINERS, "too few containers: {max}");
        if self.required_containers > max {
            self.required_containers = MIN_REQUIRED_CONTAINERS
                + (self.required_containers - MIN_REQUIRED_CONTAINERS)
                    % (max - MIN_REQUIRED_CONTAINERS + 1);
        }
        let required_containers = self.required_containers.max(1);
        match &mut self.strategy {
            StrategyChoice::Small {
                fault_rounds,
                fault_rounds_bound,
            }
            | StrategyChoice::Future {
                fault_rounds,
                fault_rounds_bound,
            } if *fault_rounds_bound > required_containers => {
                *fault_rounds_bound = 1 + (*fault_rounds_bound - 1) % required_containers;
                let max_faults = *fault_rounds_bound / FAULT_INJECTION_RATIO;
                let min_faults = MIN_NUMBER_OF_FAULTS.min(*fault_rounds_bound);
                *fault_rounds = (*fault_rounds % (max_faults + 1)).max(min_faults);
            }
            _ => {}
        }
        self
    }
}

/// How a simulation ended. Every outcome has passed the safety invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every correct validator finalized the required number of containers.
    Finalized,
    /// The network could not finalize, so the simulation ran for a fixed duration.
    Elapsed,
    /// A correct validator spent every one-time slot of a stateful scheme before finalizing the
    /// required number of containers. An exhausted signer stops voting, so the run ends here
    /// rather than waiting for a finalization that may never come. Expected, not a liveness
    /// failure.
    SlotsExhausted,
}

/// The topology used for the simulation's Byzantine participants.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// Each Byzantine participant mutates and sends messages from a single node.
    Standard,
    /// Some Byzantine participants have a twin running the same validator identity.
    Twin,
}

/// The signature scheme used by the simulated validators.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Scheme {
    /// Ed25519 signatures.
    Ed25519,
    /// Secp256r1 signatures.
    Secp256r1,
    /// BLS12-381 multisignatures with small public keys.
    MultisigMinPk,
    /// BLS12-381 multisignatures with small signatures.
    MultisigMinSig,
    /// BLS12-381 threshold signatures with small public keys.
    ThresholdMinPk,
    /// BLS12-381 threshold signatures with small signatures.
    ThresholdMinSig,
    /// ML-DSA-44 signatures.
    MlDsa,
    /// FN-DSA-512 signatures.
    FnDsa,
    /// WOTS+C one-time signatures on a registered epoch tree.
    WotsC,
    /// SLH-DSA-BLAKE3-128f signatures.
    SlhDsa,
    /// FAEST-EM-128f signatures.
    Faest,
}

impl Scheme {
    #[cfg(test)]
    const ALL: [Self; 11] = [
        Self::Ed25519,
        Self::Secp256r1,
        Self::MultisigMinPk,
        Self::MultisigMinSig,
        Self::ThresholdMinPk,
        Self::ThresholdMinSig,
        Self::MlDsa,
        Self::FnDsa,
        Self::WotsC,
        Self::SlhDsa,
        Self::Faest,
    ];

    /// Runs a Simplex simulation with this scheme, asserts its invariants, and returns how it
    /// ended.
    pub fn run(self, input: FuzzInput, mode: Mode) -> Outcome {
        match self {
            Self::Ed25519 => run_simulation::<SimplexEd25519>(input, mode),
            Self::Secp256r1 => run_simulation::<SimplexSecp256r1>(input, mode),
            Self::MultisigMinPk => run_simulation::<SimplexBls12381MultisigMinPk>(input, mode),
            Self::MultisigMinSig => run_simulation::<SimplexBls12381MultisigMinSig>(input, mode),
            Self::ThresholdMinPk => run_simulation::<SimplexBls12381MinPk>(input, mode),
            Self::ThresholdMinSig => run_simulation::<SimplexBls12381MinSig>(input, mode),
            Self::MlDsa => run_simulation::<SimplexMlDsa>(input, mode),
            Self::FnDsa => run_simulation::<SimplexFnDsa>(input, mode),
            Self::WotsC => run_simulation::<SimplexWotsC>(input, mode),
            Self::SlhDsa => run_simulation::<SimplexSlhDsa>(input, mode),
            Self::Faest => run_simulation::<SimplexFaest>(input, mode),
        }
    }
}

fn run_simulation<P: Simplex>(input: FuzzInput, mode: Mode) -> Outcome {
    let raw_bytes = input.raw_bytes.clone();
    let run_result = panic::catch_unwind(panic::AssertUnwindSafe(|| match mode {
        Mode::Standard => run::<P>(input),
        Mode::Twin => run_with_twin_mutator::<P>(input),
    }));

    match run_result {
        Ok(outcome) => outcome,
        Err(payload) => {
            println!("Panicked with raw_bytes: {:?}", raw_bytes);
            panic::resume_unwind(payload);
        }
    }
}
