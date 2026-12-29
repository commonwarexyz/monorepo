//! Ghost cluster: two clusters of correct engines with the same keys.
//!
//! Two clusters of four production engines run in one deterministic runtime,
//! each on its own simulated network, block relay and storage partitions.
//! Every vote that the engine of one identity (the ghost) sends in cluster 2 is
//! also sent, byte for byte and to the same recipients, from that identity on
//! the network of cluster 1. Nothing else crosses: no certificate, resolver
//! message or block, and nothing from cluster 1 to cluster 2. The harness
//! sends, changes and forges no message of its own.
//!
//! To cluster 1 the ghost identity is one identity of four that signs more than
//! one vote per view, so the run is checked with the Standard-mode invariants on
//! the other three engines of cluster 1, with the ghost as the one Byzantine
//! identity, plus three checks of the harness itself: the ghost world stays
//! fault-free, every copy is a vote of the ghost, and only the ghost is blocked.
//!
//! The [`GhostPlan`] joins the worlds: which identity is the ghost, whether
//! cluster 1 also runs its own engine for it (full) or not (silent), whether a
//! copy is sent at once (free) or held until cluster 1 reaches its view (held),
//! how long cluster 2 starts before cluster 1, and how many views early a held
//! copy is released.

use crate::{
    Gst, Heal, NO_PROGRESS, NO_PROGRESS_AFTER_GST, POST_HEAL_SAFETY_TAIL, check_state_bounds,
    connected_window, gst_of, invariants, post_gst_window, race_finalizers, reach_gst,
    reporter_view, runtime_config, safety_tail, should_bound_standard_liveness, spawn_finalizers,
    spawn_tail_finalizers, watched_stall_state, whole_run_engines, with_fault_summary,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::DecodeExt;
use commonware_consensus::{
    Viewable,
    simplex::{
        mocks::reporter,
        types::{Activity, Vote},
    },
    types::{Attributable, Epoch},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, EPOCH, FUZZ_LOG_ENV, FuzzInput, N4F0C4, N4F1C3, NAMESPACE,
    PublicKeyOf, block_relay, clog, continuation, default_link,
    framing::{FramedInput, catalog},
    knobs::reject_override,
    progress::{
        self, FaultPhaseOutcome, HealMode, Phase, PipelineOutcome, PostGstPlan, ThreePhaseDriver,
        Watch,
    },
    reach,
    run_digest::RecordedRunner as _,
    setup_network_with_keys, simplex,
    simplex_audit::{ActivityRecorder, summaries},
    spawn_filtered_validator_with_reporter_in,
    utils::{Action, BaselineTopology, Partition, link_peers, register_plain},
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::{
    CheckedSender, LimitedSender, Recipients, Sender,
    simulated::{Config as NetworkConfig, Network},
};
#[cfg(test)]
use commonware_runtime::Runner;
use commonware_runtime::{Clock, Handle, IoBuf, IoBufs, Spawner, Supervisor as _, deterministic};
use commonware_utils::{FuzzRng, NZUsize, sync::Mutex};
use rand::{Rng as _, TryCryptoRng, TryRng};
use std::{
    collections::{BTreeSet, HashSet},
    convert::Infallible,
    fmt::Debug,
    panic,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

/// Fewest containers every honest engine of cluster 1 must finalize in a
/// connected run without degraded links.
pub const GHOST_MIN_CONTAINERS: u64 = 8;
/// Start leads of cluster 2, in milliseconds, selected by plan bits 5..4.
pub const LEAD_MS: [u64; 4] = [0, 10, 20, 40];
/// Runtime time between two rounds of the held-copy pump.
const PUMP_INTERVAL: Duration = Duration::from_millis(5);
/// Leader timeout of every engine, as in Standard mode.
const LEADER_TIMEOUT: Duration = Duration::from_secs(1);
/// Certification timeout of every engine, as in Standard mode.
const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// How the two worlds are joined.
///
/// Every byte gives a valid plan; bit 7 is ignored, so `b` and `b | 0x80` give
/// the same plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GhostPlan {
    /// Participant index (0 to 3) of the identity whose cluster-2 votes are
    /// copied into cluster 1 (bits 1..0).
    pub ghost: usize,
    /// Cluster 1 runs no engine for the ghost identity (bit 2).
    pub silent: bool,
    /// Copies are sent at once; when clear they are held until cluster 1
    /// reaches their view (bit 3).
    pub free: bool,
    /// Runtime milliseconds cluster 2 starts before cluster 1:
    /// `LEAD_MS[(byte >> 4) & 3]` (bits 5..4).
    pub lead_ms: u64,
    /// A held copy is released this many views before cluster 1 reaches its
    /// view, 0 or 1 (bit 6).
    pub ahead: u64,
}

impl GhostPlan {
    /// The plan of one plan byte, with the bit layout of the field docs.
    pub const fn from_byte(byte: u8) -> Self {
        Self {
            ghost: (byte & 3) as usize,
            silent: byte & 4 != 0,
            free: byte & 8 != 0,
            lead_ms: LEAD_MS[((byte >> 4) & 3) as usize],
            ahead: ((byte >> 6) & 1) as u64,
        }
    }
}

/// Input of `exp_simplex_cert_mock_ghost_cluster`: the framed input of
/// [`catalog::Ghost`] (8 bytes, then the runtime tape).
///
/// The plan is the plan of its `GhostExt` byte, and the base run the shared
/// input of its other extensions, which have no Byzantine strategy and no
/// withheld block. The empty input gives `GhostPlan::from_byte(0)` and the mild
/// base.
#[derive(Clone, Debug)]
pub struct GhostInput {
    /// How the two worlds are joined.
    pub plan: GhostPlan,
    /// The run fields before [`effective`] coerces them.
    pub base: FuzzInput,
    /// Seed of the deterministic runtime: the runtime tape of the framed
    /// input, the bytes after its extensions.
    pub tape: Vec<u8>,
}

impl GhostInput {
    /// The input of a framed ghost input.
    pub fn from_framed(framed: FramedInput<catalog::Ghost>) -> Self {
        let plan = GhostPlan::from_byte(framed.extensions.3.byte);
        let base = framed.into_fuzz_input();
        Self {
            plan,
            tape: base.runtime_tape().to_vec(),
            base,
        }
    }
}

impl Arbitrary<'_> for GhostInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        FramedInput::<catalog::Ghost>::arbitrary(u).map(Self::from_framed)
    }
}

/// The run fields of `input`, coerced for two clusters with one ghost:
/// `configuration` is `N4F1C3` (set with [`FuzzInput::set_configuration`], so
/// a base decoded for five or six nodes keeps its degraded victim among the
/// honest participants and the first four nodes of a static partition),
/// `certify` is `CertifyChoice::Always`, `block_filter` is
/// `BlockFilterChoice::None`, an adaptive partition becomes `Connected` (a
/// static one too in the silent variant), and `required_containers` is at
/// least [`GHOST_MIN_CONTAINERS`]. Every other field keeps its decoded value.
pub fn effective(input: &GhostInput) -> FuzzInput {
    let mut base = input.base.clone();
    base.set_configuration(N4F1C3);
    base.certify = CertifyChoice::Always;
    base.block_filter = BlockFilterChoice::None;
    base.partition = match base.partition {
        Partition::Adaptive(_) => Partition::Connected,
        Partition::Static(_) if input.plan.silent => Partition::Connected,
        partition => partition,
    };
    base.required_containers = base.required_containers.max(GHOST_MIN_CONTAINERS);
    base
}

/// What one run showed. Every count is over the whole run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostEvidence {
    /// The plan of the run.
    pub plan: GhostPlan,
    /// Notarize votes of the ghost copied into cluster 1 (sent or held).
    pub copied_notarize: u64,
    /// Nullify votes of the ghost copied into cluster 1 (sent or held).
    pub copied_nullify: u64,
    /// Finalize votes of the ghost copied into cluster 1 (sent or held).
    pub copied_finalize: u64,
    /// `ConflictingNotarize` reports of honest engines of cluster 1 against the
    /// ghost.
    pub conflicting_notarize: u64,
    /// `ConflictingFinalize` reports of honest engines of cluster 1 against the
    /// ghost.
    pub conflicting_finalize: u64,
    /// `NullifyFinalize` reports of honest engines of cluster 1 against the
    /// ghost.
    pub nullify_finalize: u64,
    /// Views in which an honest engine of cluster 1 reported a fault of the
    /// ghost.
    pub conflict_views: u64,
    /// Distinct `(view, payload)` finalize votes of the ghost that an honest
    /// engine of cluster 1 recorded, for a payload cluster 1 never notarized or
    /// finalized in that view and cluster 2 did.
    pub other_world_finalize: u64,
    /// Highest view any honest engine of cluster 1 finalized (0 when none).
    pub finalized_cluster1: u64,
    /// Highest view any engine of cluster 2 finalized (0 when none).
    pub finalized_cluster2: u64,
    /// Participant indices that blocked the ghost on network 1, ascending.
    pub ghost_blockers: Vec<usize>,
    /// Blocked pairs on network 1 whose target is the ghost.
    pub blocks_on_ghost: u64,
    /// Blocked pairs on network 1 whose target is another identity.
    pub blocks_on_others: u64,
    /// Blocked pairs on network 2.
    pub blocks_in_ghost_world: u64,
}

/// What one reporter of cluster 2 counted against its peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorldReport {
    /// Fault reports, over every identity and view.
    pub faults: usize,
    /// Invalid votes.
    pub invalid_votes: usize,
    /// Invalid certificates.
    pub invalid_certificates: usize,
}

/// The ghost world is fault-free, first part: no reporter of cluster 2 holds a fault report, an invalid
/// vote or an invalid certificate.
///
/// # Panics
///
/// With a message starting `ghost world not fault-free:` when any entry of `reports` counts
/// one.
pub fn check_ghost_world_reports(reports: &[WorldReport]) {
    for (index, report) in reports.iter().enumerate() {
        assert!(
            *report == WorldReport::default(),
            "ghost world not fault-free: engine {index} of the ghost world reported {report:?}"
        );
    }
}

/// Runs `checks`, which judge the ghost world, and turns a failure into one that
/// starts `ghost world not fault-free:`.
fn check_world(checks: impl FnOnce()) {
    if let Err(payload) = panic::catch_unwind(panic::AssertUnwindSafe(checks)) {
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("non-string panic");
        panic!(
            "ghost world not fault-free: the ghost world fails the fault-free checks: {message}"
        );
    }
}

/// Every copy is a vote of the ghost: a copied buffer is a vote whose signer is participant `ghost`.
///
/// Returns the decoded vote.
///
/// # Panics
///
/// With a message starting `copy is not a ghost vote:` when `buf` does not decode as a
/// vote or its signer is another participant.
pub fn check_copy<P: simplex::Simplex>(buf: &IoBuf, ghost: usize) -> Vote<P::Scheme, Sha256Digest> {
    let vote = Vote::<P::Scheme, Sha256Digest>::decode(buf.clone()).unwrap_or_else(|err| {
        panic!("copy is not a ghost vote: a copied buffer is not a vote: {err:?}")
    });
    let signer = match &vote {
        Vote::Notarize(vote) => vote.signer(),
        Vote::Nullify(vote) => vote.signer(),
        Vote::Finalize(vote) => vote.signer(),
    };
    assert!(
        signer.get() as usize == ghost,
        "copy is not a ghost vote: a copied vote of view {} is signed by participant {signer}, not by the ghost {ghost}",
        vote.view(),
    );
    vote
}

/// Only the ghost is blocked: on network 1 every blocked pair `(blocker, blocked)` has `ghost` as
/// its target, and network 2 has no blocked pair.
///
/// # Panics
///
/// With a message starting `unexpected block:` otherwise.
pub fn check_blocks<K: PartialEq + Debug>(network1: &[(K, K)], network2: &[(K, K)], ghost: &K) {
    for (blocker, blocked) in network1 {
        assert!(
            blocked == ghost,
            "unexpected block: {blocker:?} blocked {blocked:?}, not the ghost {ghost:?}, on network 1"
        );
    }
    assert!(
        network2.is_empty(),
        "unexpected block: blocks on network 2: {network2:?}"
    );
}

type CopyLog = Arc<Mutex<Vec<IoBuf>>>;

/// A copy that waits until cluster 1 reaches its view.
struct Held<K: commonware_utils::Array> {
    view: u64,
    to: Recipients<K>,
    buf: IoBuf,
    priority: bool,
}

type Queue<K> = Arc<Mutex<Vec<Held<K>>>>;

/// Where a copy goes: at once through the ghost's sender on network 1, or to the
/// queue of the pump.
#[derive(Clone)]
enum CopyTo<T: Sender> {
    Free(T),
    Held(Queue<T::Name>, fn(&IoBuf) -> u64),
}

/// The ghost's vote sender in cluster 2. Each send is copied, unchanged and to
/// the recipients the inner check kept, into cluster 1, then sent to cluster 2.
/// A send whose check keeps no recipient is not copied.
#[derive(Clone)]
struct Tee<S, T: Sender> {
    inner: S,
    copy: CopyTo<T>,
    log: CopyLog,
}

impl<S, T> LimitedSender for Tee<S, T>
where
    S: LimitedSender,
    T: Sender<Name = S::Name>,
{
    type Name = S::Name;
    type Checked<'a>
        = TeeChecked<'a, S::Checked<'a>, T>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let Self { inner, copy, log } = self;
        inner.check(recipients).map(|inner| TeeChecked {
            to: inner.recipients(),
            inner,
            copy,
            log,
        })
    }
}

struct TeeChecked<'a, C, T: Sender> {
    inner: C,
    copy: &'a mut CopyTo<T>,
    log: &'a CopyLog,
    to: Vec<T::Name>,
}

impl<C, T> CheckedSender for TeeChecked<'_, C, T>
where
    C: CheckedSender,
    T: Sender<Name = C::Name>,
{
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let buf: IoBuf = message.into().coalesce();
        if !self.to.is_empty() {
            self.log.lock().push(buf.clone());
            let to = Recipients::Some(self.to);
            match self.copy {
                CopyTo::Free(copy) => {
                    copy.send(to, buf.clone(), priority);
                }
                CopyTo::Held(queue, view_of) => queue.lock().push(Held {
                    view: view_of(&buf),
                    to,
                    buf: buf.clone(),
                    priority,
                }),
            }
        }
        self.inner.send(buf, priority)
    }
}

/// View of a vote buffer, 0 when it does not decode ([`check_copy`] reports it).
fn vote_view<P: simplex::Simplex>(buf: &IoBuf) -> u64 {
    Vote::<P::Scheme, Sha256Digest>::decode(buf.clone()).map_or(0, |vote| vote.view().get())
}

type Summary<P> = reporter::Reporter<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    <P as simplex::Simplex>::Elector,
    Sha256Digest,
>;

/// One more than the highest view for which a reporter of `reporters` holds a
/// notarization, a nullification or a finalization (1 when none).
fn reached<P: simplex::Simplex>(reporters: &[Summary<P>]) -> u64 {
    let mut last = 0;
    for reporter in reporters {
        let views = [
            reporter.notarizations.lock().keys().max().copied(),
            reporter.nullifications.lock().keys().max().copied(),
            reporter.finalizations.lock().keys().max().copied(),
        ];
        for view in views.into_iter().flatten() {
            last = last.max(view.get());
        }
    }
    last + 1
}

pub(crate) type Recorder<P> = ActivityRecorder<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    <P as simplex::Simplex>::Elector,
    Sha256Digest,
>;

/// The runtime RNG of a run: the [`FuzzRng`] of the tape, with a count of the
/// bytes it has served.
struct CountedRng {
    inner: FuzzRng,
    served: Arc<AtomicU64>,
}

impl TryRng for CountedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.served.fetch_add(4, Ordering::Relaxed);
        Ok(self.inner.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.served.fetch_add(8, Ordering::Relaxed);
        Ok(self.inner.next_u64())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.served.fetch_add(dest.len() as u64, Ordering::Relaxed);
        self.inner.fill_bytes(dest);
        Ok(())
    }
}

// SAFETY: not cryptographically secure, as [`FuzzRng`]; the deterministic
// runtime takes only a `CryptoRng`.
impl TryCryptoRng for CountedRng {}

/// The `u32` the runtime RNG of `tape` serves next, after `served` bytes. A
/// simulated network created now takes it as the IP of its sockets.
fn next_ip(tape: &[u8], served: &AtomicU64) -> u32 {
    let mut rng = FuzzRng::new(tape.to_vec());
    let mut skipped = vec![0u8; served.load(Ordering::Relaxed) as usize];
    rng.fill_bytes(&mut skipped);
    rng.next_u32()
}

/// Runs one input and returns its evidence and the auditor state taken before
/// the metrics read.
fn run_inner<P: simplex::Simplex>(input: GhostInput) -> (GhostEvidence, String) {
    let plan = input.plan;
    let ghost = plan.ghost;
    let tape = input.tape.clone();
    let input = effective(&input);
    let gst = gst_of(&input, false);
    let served = Arc::new(AtomicU64::new(0));
    let rng: deterministic::BoxDynRng = Box::new(CountedRng {
        inner: FuzzRng::new(tape.clone()),
        served: served.clone(),
    });
    let cfg = runtime_config(&tape, &input, gst).with_rng(rng);
    let _sizes = input
        .sizes_enable
        .then(|| commonware_consensus_fuzz_core::sizes::arm(&tape));
    deterministic::Runner::new(cfg).start_recorded(move |mut context| async move {
        let started = context.current();
        let config = input.configuration;
        let n = config.n as usize;
        let term_length = P::effective_term_length(input.term_length);
        let elector = || P::elector(term_length, input.optimistic_views);

        // Cluster 1: the cluster under test.
        let (participants, schemes) = P::setup(&mut context, NAMESPACE, config.n);
        let ip1 = next_ip(&tape, &served);
        let (oracle, participants, schemes, mut registrations) =
            setup_network_with_keys::<P>(&mut context, &input, participants, schemes).await;
        let gst = gst.map(|after| context.current() + after);
        let relay = Arc::new(block_relay::Relay::new());
        relay.set_certify_requires_block(false);

        // Cluster 2: the same keys on a reliable network of their own. Both
        // networks bind their sockets in one runtime, each at the IP of one RNG
        // draw: skip a draw that gives network 2 the IP of network 1.
        while next_ip(&tape, &served) == ip1 {
            context.next_u32();
        }
        let (network2, mut oracle2) = Network::new_with_peers(
            context.child("ghost_network"),
            NetworkConfig {
                max_size: continuation::MAX_MESSAGE,
                max_peers_per_set: NZUsize!(participants.len()),
                disconnect_on_block: false,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network2.start();
        let mut registrations2 = register_plain(&context, &mut oracle2, &participants).await;
        link_peers(
            &mut oracle2,
            &participants,
            Action::Link(default_link()),
            None,
        )
        .await;
        let relay2 = Arc::new(block_relay::Relay::new());
        relay2.set_certify_requires_block(false);

        let log: CopyLog = Arc::new(Mutex::new(Vec::new()));
        let queue: Queue<PublicKeyOf<P>> = Arc::new(Mutex::new(Vec::new()));
        let ghost_sender = registrations
            .get(&participants[ghost])
            .expect("the ghost is registered on network 1")
            .0
            .0
            .clone();
        let (copy, mut pump_sender) = if plan.free {
            (CopyTo::Free(ghost_sender), None)
        } else {
            (
                CopyTo::Held(queue.clone(), vote_view::<P> as fn(&IoBuf) -> u64),
                Some(ghost_sender),
            )
        };
        let mut copy = Some(copy);

        // Engines of cluster 2.
        let mut reporters2: Vec<Recorder<P>> = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let (pending, recovered, resolver) = registrations2
                .remove(validator)
                .expect("every participant is registered on network 2");
            let ctx = context
                .child("ghost")
                .with_attribute("ghost_key", validator);
            let partition = format!("ghost_{validator}");
            let reporter = if i == ghost {
                let tee = Tee {
                    inner: pending.0,
                    copy: copy.take().expect("one ghost"),
                    log: log.clone(),
                };
                spawn_filtered_validator_with_reporter_in::<P, _, Recorder<P>, _, _, _, _, _, _>(
                    partition,
                    ctx,
                    &oracle2,
                    &participants,
                    schemes[i].clone(),
                    validator.clone(),
                    elector(),
                    relay2.clone(),
                    LEADER_TIMEOUT,
                    CERTIFICATION_TIMEOUT,
                    input.mailbox_size,
                    input.forwarding,
                    (tee, pending.1),
                    recovered,
                    resolver,
                    input.certify,
                    input.handoff,
                    input.reporting,
                )
            } else {
                spawn_filtered_validator_with_reporter_in::<P, _, Recorder<P>, _, _, _, _, _, _>(
                    partition,
                    ctx,
                    &oracle2,
                    &participants,
                    schemes[i].clone(),
                    validator.clone(),
                    elector(),
                    relay2.clone(),
                    LEADER_TIMEOUT,
                    CERTIFICATION_TIMEOUT,
                    input.mailbox_size,
                    input.forwarding,
                    pending,
                    recovered,
                    resolver,
                    input.certify,
                    input.handoff,
                    input.reporting,
                )
            };
            reporters2.push(reporter);
        }
        if plan.lead_ms > 0 {
            context.sleep(Duration::from_millis(plan.lead_ms)).await;
        }

        // Engines of cluster 1. In the silent variant the ghost's channels stay
        // alive and unused.
        let mut parked = None;
        let mut reporters: Vec<(PublicKeyOf<P>, Recorder<P>)> = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let (pending, recovered, resolver) = registrations
                .remove(validator)
                .expect("every participant is registered on network 1");
            if i == ghost && plan.silent {
                parked = Some((pending, recovered, resolver));
                continue;
            }
            let ctx = context
                .child("validator")
                .with_attribute("public_key", validator);
            let reporter =
                spawn_filtered_validator_with_reporter_in::<P, _, Recorder<P>, _, _, _, _, _, _>(
                    validator.to_string(),
                    ctx,
                    &oracle,
                    &participants,
                    schemes[i].clone(),
                    validator.clone(),
                    elector(),
                    relay.clone(),
                    LEADER_TIMEOUT,
                    CERTIFICATION_TIMEOUT,
                    input.mailbox_size,
                    input.forwarding,
                    pending,
                    recovered,
                    resolver,
                    input.certify,
                    input.handoff,
                    input.reporting,
                );
            if i != ghost {
                reporters.push((validator.clone(), reporter));
            }
        }

        if let Some(mut sender) = pump_sender.take() {
            let honest: Vec<Summary<P>> = reporters
                .iter()
                .map(|(_, reporter)| reporter.recording().inner().clone())
                .collect();
            let queue = queue.clone();
            let ahead = plan.ahead;
            context.child("ghost_pump").spawn(move |ctx| async move {
                loop {
                    ctx.sleep(PUMP_INTERVAL).await;
                    let limit = reached::<P>(&honest) + ahead;
                    let due: Vec<_> = {
                        let mut held = queue.lock();
                        let (due, wait) = held.drain(..).partition(|h| h.view <= limit);
                        *held = wait;
                        due
                    };
                    for held in due {
                        sender.send(held.to, held.buf, held.priority);
                    }
                }
            });
        }

        let mode = if should_bound_standard_liveness(&input) {
            HealMode::Progress
        } else {
            HealMode::SafetyOnly
        };
        let finish = async |reporters: Vec<(PublicKeyOf<P>, Recorder<P>)>| {
            let recordings: Vec<_> = reporters
                .iter()
                .map(|(_, reporter)| reporter.recording().clone())
                .collect();
            let honest = summaries(&recordings);
            let world: Vec<Summary<P>> = reporters2
                .iter()
                .map(|reporter| reporter.recording().inner().clone())
                .collect();
            let ghost_key = participants[ghost].clone();

            // Every copy is a vote of the ghost; count the copies by kind.
            let mut evidence = GhostEvidence {
                plan,
                copied_notarize: 0,
                copied_nullify: 0,
                copied_finalize: 0,
                conflicting_notarize: 0,
                conflicting_finalize: 0,
                nullify_finalize: 0,
                conflict_views: 0,
                other_world_finalize: 0,
                finalized_cluster1: last_finalized::<P>(&honest),
                finalized_cluster2: last_finalized::<P>(&world),
                ghost_blockers: Vec::new(),
                blocks_on_ghost: 0,
                blocks_on_others: 0,
                blocks_in_ghost_world: 0,
            };
            for buf in log.lock().iter() {
                match check_copy::<P>(buf, ghost) {
                    Vote::Notarize(_) => evidence.copied_notarize += 1,
                    Vote::Nullify(_) => evidence.copied_nullify += 1,
                    Vote::Finalize(_) => evidence.copied_finalize += 1,
                }
            }

            // Conflict reports and other-world finalize votes at honest engines.
            let notarized = |reporters: &[Summary<P>]| {
                let mut set = HashSet::new();
                for reporter in reporters {
                    for (view, notarization) in reporter.notarizations.lock().iter() {
                        set.insert((view.get(), notarization.proposal.payload));
                    }
                    for (view, (finalization, _)) in reporter.finalizations.lock().iter() {
                        set.insert((view.get(), finalization.proposal.payload));
                    }
                }
                set
            };
            let notarized1 = notarized(&honest);
            let notarized2 = notarized(&world);
            let mut conflict_views = BTreeSet::new();
            let mut other_world = BTreeSet::new();
            for reporter in &honest {
                for (view, by_payload) in reporter.finalizes.lock().iter() {
                    for (payload, signers) in by_payload {
                        let key = (view.get(), *payload);
                        if signers.contains(&ghost_key)
                            && !notarized1.contains(&key)
                            && notarized2.contains(&key)
                        {
                            other_world.insert(key);
                        }
                    }
                }
                if let Some(by_view) = reporter.faults.lock().get(&ghost_key) {
                    conflict_views.extend(by_view.keys().map(|view| view.get()));
                    for activity in by_view.values().flatten() {
                        match activity {
                            Activity::ConflictingNotarize(_) => evidence.conflicting_notarize += 1,
                            Activity::ConflictingFinalize(_) => evidence.conflicting_finalize += 1,
                            Activity::NullifyFinalize(_) => evidence.nullify_finalize += 1,
                            _ => {}
                        }
                    }
                }
            }
            evidence.conflict_views = conflict_views.len() as u64;
            evidence.other_world_finalize = other_world.len() as u64;

            // The ghost world is fault-free.
            let reports: Vec<WorldReport> = world
                .iter()
                .map(|reporter| WorldReport {
                    faults: reporter
                        .faults
                        .lock()
                        .values()
                        .flat_map(|by_view| by_view.values())
                        .map(HashSet::len)
                        .sum(),
                    invalid_votes: *reporter.invalid_votes.lock(),
                    invalid_certificates: *reporter.invalid_certificates.lock(),
                })
                .collect();
            check_ghost_world_reports(&reports);
            let states = invariants::extract(world, n);
            check_world(|| {
                invariants::check::<P>(N4F0C4, term_length, input.optimistic_views, states);
            });

            // Only the ghost is blocked.
            let blocked1 = oracle.blocked().await.expect("network 1 answers");
            let blocked2 = oracle2.blocked().await.expect("network 2 answers");
            check_blocks(&blocked1, &blocked2, &ghost_key);
            let mut blockers = BTreeSet::new();
            for (blocker, blocked) in &blocked1 {
                if *blocked == ghost_key {
                    evidence.blocks_on_ghost += 1;
                    if let Some(index) = participants.iter().position(|p| p == blocker) {
                        blockers.insert(index);
                    }
                } else {
                    evidence.blocks_on_others += 1;
                }
            }
            evidence.ghost_blockers = blockers.into_iter().collect();
            evidence.blocks_in_ghost_world = blocked2.len() as u64;

            // The Standard-mode oracle on the honest engines of cluster 1.
            invariants::check_engines_running(&invariants::returned_engines(&recordings));
            invariants::check_no_invalid_certificates(&recordings);
            invariants::check_recorded_vote_invariants_with_byzantine(
                &HashSet::from([ghost]),
                elector(),
                Epoch::new(EPOCH),
                term_length,
                input.optimistic_views,
                input.handoff,
                &recordings,
            );
            invariants::check_history(term_length, input.handoff, &recordings);
            let states = invariants::extract(honest, n);
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            invariants::check::<P>(config, term_length, input.optimistic_views, states);

            // The Standard-mode oracle on the engines of cluster 2, all correct.
            let world_recordings: Vec<_> = reporters2
                .iter()
                .map(|reporter| reporter.recording().clone())
                .collect();
            check_world(|| {
                invariants::check_engines_running(&invariants::returned_engines(&world_recordings));
                invariants::check_no_invalid_certificates(&world_recordings);
                invariants::check_recorded_vote_invariants_with_byzantine(
                    &HashSet::new(),
                    elector(),
                    Epoch::new(EPOCH),
                    term_length,
                    input.optimistic_views,
                    input.handoff,
                    &world_recordings,
                );
                invariants::check_history(term_length, input.handoff, &world_recordings);
            });

            let auditor_state = context.auditor().state();
            check_state_bounds::<P, _>(
                &context,
                config,
                term_length,
                |_| {
                    (
                        input.optimistic_views,
                        commonware_consensus_fuzz_core::state_bounds::VIEW_RETENTION,
                    )
                },
                &whole_run_engines(
                    None::<&continuation::Runner<P>>,
                    config.faults as usize,
                    &reporters,
                    &[],
                    ActivityRecorder::recording,
                ),
            );
            drop(parked);
            (evidence, auditor_state)
        };
        let driver = GhostDriver::<P, _> {
            mode,
            started,
            gst,
            input: &input,
            participants: &participants,
            reporters,
            finish,
            at_gst: None,
            heal: None,
            finalizers: Vec::new(),
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    })
}

/// The [`ThreePhaseDriver`] of a Ghost run: the run reaches its GST
/// ([`reach_gst`]) or, connected, settles its clogs when it checks progress
/// ([`clog::settle`]); then cluster 1's honest reporters must finalize the
/// target, one above the highest view finalized at GST ([`Gst::heal`]), within
/// [`post_gst_window`] of the heal, or `required_containers` within
/// [`connected_window`] of `started`, each stretched by the slowest engine
/// ([`FuzzInput::window_scale`]). A run that checks safety only waits its
/// [`safety_tail`]. `finish` runs the end-of-run checks.
struct GhostDriver<'a, P: simplex::Simplex, F> {
    mode: HealMode,
    started: SystemTime,
    gst: Option<SystemTime>,
    input: &'a FuzzInput,
    participants: &'a [PublicKeyOf<P>],
    reporters: Vec<(PublicKeyOf<P>, Recorder<P>)>,
    finish: F,
    /// The run at its GST, before the heal.
    at_gst: Option<Gst>,
    /// The run at its heal.
    heal: Option<Heal>,
    /// The gate's finalizer tasks.
    finalizers: Vec<Handle<()>>,
}

impl<P, F, T> ThreePhaseDriver for GhostDriver<'_, P, F>
where
    P: simplex::Simplex,
    F: AsyncFnOnce(Vec<(PublicKeyOf<P>, Recorder<P>)>) -> T,
{
    type Key = PublicKeyOf<P>;
    type EndResult = T;

    fn mode(&self) -> HealMode {
        self.mode
    }

    fn baseline(&self) -> BaselineTopology {
        BaselineTopology::full_mesh(self.participants.len(), &default_link())
    }

    fn failure_prefix(&self, healed: bool) -> &'static str {
        if healed {
            NO_PROGRESS_AFTER_GST
        } else {
            NO_PROGRESS
        }
    }

    async fn run_fault_phase(&mut self, context: &deterministic::Context) -> FaultPhaseOutcome {
        match self.gst {
            Some(at) => {
                self.at_gst = Some(reach_gst(context, at, None, None, &mut self.reporters).await);
                FaultPhaseOutcome::Heal
            }
            None => {
                if self.mode == HealMode::Progress {
                    clog::settle().await;
                }
                FaultPhaseOutcome::Connected {
                    since: self.started,
                }
            }
        }
    }

    async fn plan_post_gst(
        &mut self,
        context: &deterministic::Context,
        healed_at: Option<SystemTime>,
    ) -> PostGstPlan {
        if let Some(gst) = self.at_gst.take() {
            self.heal = Some(gst.heal(context));
        }
        let required = self.input.required_containers;
        let scale = self.input.window_scale();
        let progress_window = scale.scale_window(match healed_at {
            Some(_) => post_gst_window(required),
            None => connected_window(required),
        });
        if self.mode == HealMode::SafetyOnly {
            let tail = safety_tail(
                false,
                scale,
                self.heal.as_ref(),
                self.input.block_filter,
                required,
            );
            let watches = match tail.wait {
                Some((target, withheld)) => {
                    let (finalizers, watches) = spawn_tail_finalizers(
                        context,
                        self.participants,
                        &mut self.reporters,
                        target,
                        None,
                        withheld,
                    )
                    .await;
                    self.finalizers = finalizers;
                    watches
                }
                None => Vec::new(),
            };
            return PostGstPlan::Wait {
                watches,
                progress_window,
                safety_tail: tail.cap,
            };
        }
        let target = self.heal.as_ref().map_or(required, |heal| heal.target);
        #[cfg(test)]
        let target = crate::tests::unreachable_or(target);
        let (finalizers, watches) = spawn_finalizers(
            context,
            self.participants,
            &mut self.reporters,
            target,
            None,
            self.heal.as_ref().map(|heal| heal.views.as_slice()),
        )
        .await;
        self.finalizers = finalizers;
        PostGstPlan::Wait {
            watches,
            progress_window,
            safety_tail: POST_HEAL_SAFETY_TAIL,
        }
    }

    async fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        _watches: &[Watch],
    ) -> bool {
        race_finalizers(context, phase, &mut self.finalizers).await
    }

    async fn current_progress(&mut self, node: usize) -> u64 {
        reporter_view(self.participants, &mut self.reporters, node).await
    }

    fn on_stall(
        &mut self,
        context: &deterministic::Context,
        stall: &progress::Stall<'_>,
    ) -> Option<String> {
        Some(watched_stall_state(context, self.participants, stall))
    }

    async fn check_safety(self, _context: &deterministic::Context, _outcome: PipelineOutcome) -> T {
        (self.finish)(self.reporters).await
    }
}

/// Highest view a reporter of `reporters` finalized, 0 when none.
fn last_finalized<P: simplex::Simplex>(reporters: &[Summary<P>]) -> u64 {
    reporters
        .iter()
        .filter_map(|reporter| reporter.finalizations.lock().keys().max().map(|v| v.get()))
        .max()
        .unwrap_or(0)
}

/// Runs one input and returns its evidence.
///
/// The deterministic runtime is seeded from `input.tape`. Cluster 2 (four
/// engines, partitions `ghost_<key>`) is spawned first on a
/// reliable network of its own; after `plan.lead_ms` of runtime time cluster 1
/// is spawned on the network of Standard mode (the input's static partition and
/// degraded links apply), with the engines of the three honest identities and,
/// in the full variant, the ghost's own engine. Every engine is the honest
/// validator of Standard mode with the input's settings. Each vote send of the
/// ghost in cluster 2 is copied unchanged, to the recipients its check kept,
/// into cluster 1: at once in a
/// free plan; in a held plan a pump releases, every 5 ms of runtime time, each
/// queued copy whose view is at most `plan.ahead` views past the view after the
/// highest certificate an honest reporter of cluster 1 holds.
///
/// When the coerced input is connected and has no degraded links, the run
/// waits until every honest engine of cluster 1 finalized
/// `required_containers`. With a static partition or degraded links the network
/// of cluster 1 heals at the run's GST, as long after it starts as
/// `gst_after` draws: every pair
/// gets the loss-free link, a degraded one included, and every honest engine of
/// cluster 1 must then finalize a view above the highest one any of them had
/// finalized at GST.
///
/// # Panics
///
/// When a check fails, in this order: every copy is a vote of the ghost
/// (`copy is not a ghost vote:`), the ghost world holds no fault report,
/// invalid vote or invalid certificate and passes the `N4F0C4` safety checks
/// (`ghost world not fault-free:`), only the ghost is blocked on network 1 and
/// nothing on network 2 (`unexpected block:`), then on the honest engines of
/// cluster 1:
/// no returned engine, no invalid certificate, the recorded vote invariants
/// with the ghost as the only Byzantine identity, the history checks and the
/// `N4F1C3` safety and agreement checks; then on the four engines of cluster 2
/// the same engine, certificate, vote and history checks with no Byzantine
/// identity (`ghost world not fault-free:`); then the state bounds of the
/// honest engines of cluster 1. A connected run without degraded links that does not finalize
/// `required_containers` within its window fails with `simplex: no progress`;
/// a run with a static partition or degraded links that makes no progress after
/// its GST fails with `simplex: no progress after GST`. Both come before the
/// runtime timeout.
pub fn run_observed<P: simplex::Simplex>(input: GhostInput) -> GhostEvidence {
    run_inner::<P>(input).0
}

/// Fuzz entry of `exp_simplex_cert_mock_ghost_cluster`: [`run_observed`] with
/// the run's fault summary armed (printed on a panic, and at the end when
/// `CONSENSUS_FUZZ_LOG` is set), then, when `CONSENSUS_FUZZ_LOG` is set, one
/// line `ghost evidence: <evidence>` on standard error.
pub fn fuzz<P: simplex::Simplex>(input: GhostInput) {
    reject_override("ghost::fuzz");
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let evidence = with_fault_summary(|| run_observed::<P>(input));
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("ghost evidence: {evidence:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SimplexCertificateMock;
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        simplex::types::{Certificate, Notarization, Notarize, Proposal},
        types::{Round, View},
    };
    use commonware_consensus_fuzz_core::NAMESPACE;
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_macros::test_group;
    use commonware_parallel::Sequential;
    use commonware_utils::iter::NonEmpty;
    use std::{collections::BTreeMap, path::PathBuf};

    type P = SimplexCertificateMock;

    /// Environment variable naming the corpus directory the reach diagnostic
    /// reads.
    const CORPUS_ENV: &str = "GHOST_CORPUS";

    use commonware_consensus_fuzz_core::MAX_RAW_BYTES;

    /// The length of the ghost input's extensions.
    const GHOST_PREFIX_LEN: usize = FramedInput::<catalog::Ghost>::PREFIX_LEN;

    fn decode(bytes: &[u8]) -> GhostInput {
        GhostInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("decodes")
    }

    fn base(bytes: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("decodes")
    }

    /// An input with an explicit plan byte, the base input of `rest`, and the
    /// base input's `raw_bytes` as the runtime tape.
    fn explicit(plan: u8, rest: &[u8]) -> GhostInput {
        let base = base(rest);
        GhostInput {
            plan: GhostPlan::from_byte(plan),
            tape: base.raw_bytes.clone(),
            base,
        }
    }

    /// The regression input: a silent ghost on a base with four honest
    /// validators, one of which cancels certification.
    fn regression_input() -> GhostInput {
        let mut input = explicit(0x9f, &[]);
        input.base.configuration = N4F0C4;
        input.base.certify = CertifyChoice::SingleCancel { target_idx: 0 };
        input
    }

    fn message(payload: Box<dyn std::any::Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    fn panic_message(run: impl FnOnce()) -> String {
        message(panic::catch_unwind(panic::AssertUnwindSafe(run)).expect_err("must panic"))
    }

    #[test]
    fn plan_bits_decode() {
        for b in 0..=u8::MAX {
            let plan = GhostPlan::from_byte(b);
            assert_eq!(plan.ghost, usize::from(b & 3));
            assert_eq!(plan.silent, b & 4 != 0);
            assert_eq!(plan.free, b & 8 != 0);
            assert_eq!(plan.lead_ms, [0, 10, 20, 40][usize::from((b >> 4) & 3)]);
            assert_eq!(plan.ahead, u64::from((b >> 6) & 1));
            assert_eq!(plan, GhostPlan::from_byte(b | 0x80));
        }
    }

    /// The plan is the plan of the `GhostExt` byte, byte 7, and the base the
    /// shared input of the other extensions: neither reads the other's bytes.
    #[test]
    fn plan_and_base_come_from_their_own_extensions() {
        let mut rng = commonware_utils::test_rng();
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new()];
        for len in 1..=64 {
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            inputs.push(bytes);
        }
        for bytes in &inputs {
            let framed = FramedInput::<catalog::Ghost>::decode(bytes);
            let input = decode(bytes);
            assert_eq!(input.plan, GhostPlan::from_byte(framed.extensions.3.byte));
            let expected = framed.into_fuzz_input();
            assert_eq!(format!("{:?}", input.base), format!("{expected:?}"));
            assert_eq!(input.tape, expected.runtime_tape());
            if bytes.len() >= GHOST_PREFIX_LEN + 8 {
                // A new plan byte keeps the base, and new base bytes keep the plan.
                let mut plan = bytes.clone();
                plan[GHOST_PREFIX_LEN - 1] ^= 0x5f;
                assert_eq!(format!("{:?}", decode(&plan).base), format!("{expected:?}"));
                let mut base = bytes.clone();
                base[..GHOST_PREFIX_LEN - 1]
                    .iter_mut()
                    .for_each(|b| *b ^= 0xff);
                assert_eq!(decode(&base).plan, input.plan);
            }
        }
    }

    /// The empty input and the all-zero inputs of 8 and 16 bytes give plan 0,
    /// the mild base and, for the empty input only, an empty tape.
    #[test]
    fn zero_inputs_have_the_zero_plan_and_the_mild_base() {
        let mild = decode(&[]);
        assert_eq!(mild.plan, GhostPlan::from_byte(0));
        assert!(mild.tape.is_empty());
        for len in [GHOST_PREFIX_LEN, GHOST_PREFIX_LEN + 8] {
            let input = decode(&vec![0u8; len]);
            assert_eq!(input.plan, GhostPlan::from_byte(0), "{len}");
            let mut base = input.base.clone();
            base.tape.clone_from(&mild.base.tape);
            base.raw_bytes.clone_from(&mild.base.raw_bytes);
            assert_eq!(format!("{base:?}"), format!("{:?}", mild.base), "{len}");
            assert_eq!(input.tape.len(), 8, "{len}");
        }
        assert_eq!(decode(&[0u8; GHOST_PREFIX_LEN + 8]).tape, [0u8; 8]);
    }

    #[test]
    fn plan_bytes_reach_every_plan_family() {
        let mut families = BTreeSet::new();
        let mut leads = BTreeSet::new();
        let mut ahead = BTreeSet::new();
        for b in 0..=u8::MAX {
            let mut bytes = [0u8; GHOST_PREFIX_LEN];
            bytes[GHOST_PREFIX_LEN - 1] = b;
            let plan = decode(&bytes).plan;
            families.insert((plan.ghost, plan.silent, plan.free));
            leads.insert(plan.lead_ms);
            ahead.insert(plan.ahead);
        }
        assert_eq!(families.len(), 16);
        assert_eq!(leads.len(), LEAD_MS.len());
        assert_eq!(ahead.len(), 2);
    }

    #[test]
    fn effective_coerces_the_regression_input() {
        let coerced = effective(&regression_input());
        assert_eq!(coerced.configuration, N4F1C3);
        assert!(matches!(coerced.certify, CertifyChoice::Always));
        assert!(matches!(coerced.block_filter, BlockFilterChoice::None));
        assert_eq!(coerced.partition, Partition::Connected);
        assert_eq!(coerced.required_containers, GHOST_MIN_CONTAINERS);
    }

    #[test]
    fn effective_keeps_static_partitions_only_in_the_full_variant() {
        let mut rng = commonware_utils::test_rng();
        let (mut kept, mut cleared) = (0, 0);
        for _ in 0..2_000 {
            let mut bytes = vec![0u8; 32];
            rng.fill_bytes(&mut bytes);
            let decoded = decode(&bytes).base;
            if !matches!(decoded.partition, Partition::Static(_)) {
                continue;
            }
            for plan in [0u8, 4] {
                let input = GhostInput {
                    plan: GhostPlan::from_byte(plan),
                    base: decoded.clone(),
                    tape: Vec::new(),
                };
                let coerced = effective(&input);
                if input.plan.silent {
                    assert_eq!(coerced.partition, Partition::Connected);
                    cleared += 1;
                } else {
                    assert_eq!(coerced.partition, decoded.partition);
                    kept += 1;
                }
            }
        }
        assert!(kept > 0 && cleared > 0);
    }

    /// A base the standard decoder reads for five or six nodes, with degraded
    /// links on node 4, or with a static partition of the six nodes: the
    /// coerced run keeps its degraded victim among the honest participants of
    /// `N4F1C3` and at most the first four nodes of the partition, and runs.
    #[test]
    fn a_five_or_six_node_base_runs_on_four_nodes() {
        for (bytes, plan) in [
            ([0, 0, 0, 0, 0x7c, 0x0c], 0),
            ([0, 0, 0, 0, 0x7c, 0x0d], 0),
            ([0, 0, 0, 0, 0x01, 0x0d], 0),
            ([0, 0, 0, 0, 0x01, 0x0d], 4),
        ] {
            let input = explicit(plan, &bytes);
            assert!([5, 6].contains(&input.base.configuration.n), "{bytes:?}");
            let coerced = effective(&input);
            assert_eq!(coerced.configuration, N4F1C3);
            assert!((1..4).contains(&coerced.degraded_victim), "{bytes:?}");
            match &coerced.partition {
                Partition::Connected => {}
                Partition::Static(partition) => {
                    assert!(!input.plan.silent);
                    assert_eq!(partition.nodes(), 4, "{bytes:?}");
                }
                partition => panic!("{bytes:?}: {partition:?}"),
            }
            fuzz::<P>(input);
        }
    }

    #[test]
    fn silent_ghost_with_a_single_cancel_input_finalizes() {
        let evidence = run_observed::<P>(regression_input());
        assert!(evidence.finalized_cluster1 >= GHOST_MIN_CONTAINERS);
    }

    #[test]
    fn static_split_finalizes_after_gst() {
        // A full plan with a 2-2 cut, {0,1} | {2,3}: no side of cluster 1 holds
        // a quorum until GST.
        let mut input = explicit(0, &[]);
        input.base.partition =
            Partition::Static(commonware_consensus_fuzz_core::utils::SetPartition::n4(5));
        crate::tests::HEALS.take();
        let evidence = run_observed::<P>(input);
        // Nothing was finalized at GST, and the run ends only after every honest
        // engine of cluster 1 finalized view 1.
        assert_eq!(crate::tests::HEALS.take(), vec![1]);
        assert!(evidence.finalized_cluster1 >= 1);
    }

    /// A connected run with degraded links heals at its GST, as a cut run does.
    #[test]
    fn degraded_links_heal_at_gst() {
        let mut input = explicit(0, &[]);
        input.base.degraded_network = true;
        assert_eq!(effective(&input).partition, Partition::Connected);
        crate::tests::HEALS.take();
        let evidence = run_observed::<P>(input);
        let heals = crate::tests::HEALS.take();
        assert_eq!(heals.len(), 1);
        assert!(
            evidence.finalized_cluster1 >= heals[0],
            "{heals:?} {evidence:?}"
        );
    }

    /// A connected run without degraded links has no GST: nothing heals, and a
    /// second run ends in the same auditor state.
    #[test]
    fn connected_run_without_degraded_links_has_no_gst() {
        let input = explicit(0, &[]);
        assert!(!input.base.degraded_network);
        crate::tests::HEALS.take();
        let (_, auditor) = run_inner::<P>(input.clone());
        assert!(crate::tests::HEALS.take().is_empty());
        let (_, again) = run_inner::<P>(input);
        assert_eq!(auditor, again);
    }

    #[test]
    fn fault_summary_counts_the_static_cut_and_its_heal() {
        let mut input = explicit(0, &[]);
        input.base.partition =
            Partition::Static(commonware_consensus_fuzz_core::utils::SetPartition::n4(5));
        let _armed = commonware_consensus_fuzz_core::fault_log::arm();
        run_observed::<P>(input);
        let summary = commonware_consensus_fuzz_core::fault_log::take().expect("armed");
        assert_eq!(
            (summary.cuts, summary.scheduled, summary.heals),
            (1, 0, 1),
            "{summary:?}"
        );
    }

    #[test_group("slow")]
    #[test]
    fn static_split_without_progress_after_gst_names_its_failure() {
        let mut input = explicit(0, &[]);
        input.base.partition =
            Partition::Static(commonware_consensus_fuzz_core::utils::SetPartition::n4(5));
        input.base.required_containers = commonware_consensus_fuzz_core::MAX_REQUIRED_CONTAINERS;
        let message = crate::tests::panic_without_progress_after_gst(|| {
            run_observed::<P>(input);
        });
        assert!(
            message.starts_with("simplex: no progress after GST within 420s: phase=post-gst;"),
            "{message}"
        );
        assert!(
            message.contains(" target=18446744073709551615 current="),
            "{message}"
        );
        assert!(!message.contains("current=0}"), "{message}");
    }

    /// A full ghost (plans 0 and 8) equivocates, and every honest engine
    /// blocks it. A silent ghost (plans 4 and 12) has no vote of its own in
    /// cluster 1, so its copies are its only votes there: they conflict with
    /// nothing, and honest engines record its finalize votes for payloads only
    /// cluster 2 certified. A full ghost's own finalize and its copy race to
    /// each honest engine, held or free, and the engine records whichever
    /// arrives first, so only the silent plans assert those other-world
    /// finalize votes.
    #[test]
    fn empty_base_shows_emergence() {
        for plan in [0u8, 8, 4, 12] {
            let evidence = run_observed::<P>(explicit(plan, &[]));
            let conflicts = evidence.conflicting_notarize
                + evidence.conflicting_finalize
                + evidence.nullify_finalize;
            if evidence.plan.silent {
                assert_eq!(conflicts, 0, "plan {plan}: {evidence:?}");
                assert!(
                    evidence.other_world_finalize > 0,
                    "plan {plan}: {evidence:?}"
                );
            } else {
                assert!(conflicts > 0, "plan {plan}: {evidence:?}");
                for honest in (0..4).filter(|i| *i != evidence.plan.ghost) {
                    assert!(
                        evidence.ghost_blockers.contains(&honest),
                        "plan {plan}: {evidence:?}"
                    );
                }
            }
            assert_eq!(evidence.blocks_in_ghost_world, 0);
            assert_eq!(evidence.blocks_on_others, 0);
        }
    }

    #[test]
    fn runs_are_deterministic() {
        for input in [explicit(0, &[]), regression_input(), decode(&[0x2a, 7])] {
            let first = run_inner::<P>(input.clone());
            let second = run_inner::<P>(input);
            assert_eq!(first, second);
        }
    }

    /// An input whose runtime RNG serves the same `u32` for the IPs of both
    /// simulated networks. Without the guard in [`run_inner`], network 2 fails
    /// to bind its first socket during setup.
    #[test]
    fn colliding_network_ips_complete() {
        fuzz::<P>(decode(&[
            0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x84, 0x08, 0x00,
        ]));
    }

    /// Plants `fault` in the second call of its check, which judges cluster 2
    /// (the first judges cluster 1), and returns the panic message.
    fn world_with(fault: invariants::Plant) -> String {
        let _plant = invariants::plant(fault, 1);
        let message = panic_message(|| {
            run_observed::<P>(explicit(0, &[]));
        });
        assert!(
            message.starts_with("ghost world not fault-free:"),
            "wrong panic: {message}"
        );
        message
    }

    #[test]
    fn the_ghost_world_engines_are_checked() {
        let message = world_with(invariants::Plant::EngineReturned);
        assert!(message.contains(invariants::ENGINE_RETURNED), "{message}");
    }

    #[test]
    fn the_ghost_world_certificates_are_checked() {
        let message = world_with(invariants::Plant::InvalidCertificate);
        assert!(
            message.contains("counted 1 invalid certificates"),
            "{message}"
        );
    }

    #[test]
    fn the_ghost_world_votes_are_checked() {
        let message = world_with(invariants::Plant::VoteWithoutEntry);
        assert!(
            message.contains("voted in view 1000000 without entry evidence"),
            "{message}"
        );
    }

    #[test]
    fn the_ghost_world_histories_are_checked() {
        let message = world_with(invariants::Plant::HistoryVoteWithoutEntry);
        assert!(
            message.contains("local notarize without entry evidence for view 1000000"),
            "{message}"
        );
    }

    #[test]
    fn planted_invalid_certificate_is_reported() {
        invariants::install_certificate_probe(true);
        let message = panic_message(|| {
            run_observed::<P>(explicit(0, &[]));
        });
        let log = invariants::take_certificate_probe().expect("the probe stays installed");
        assert!(
            message.contains("Invariant violation: honest reporter"),
            "wrong panic: {message}"
        );
        assert!(
            message.contains("counted 1 invalid certificates"),
            "wrong panic: {message}"
        );
        assert_eq!(log.len(), 1, "the planted run must stop in its first check");
        let call = &log[0];
        let planted = call.last().expect("the check judges a reporter");
        assert_eq!(planted.invalid_certificates, 1);
        assert!(
            call[..call.len() - 1]
                .iter()
                .all(|judged| judged.invalid_certificates == 0)
        );
    }

    #[test]
    fn gc3_accepts_only_blocks_of_the_ghost() {
        check_blocks(&[(1u8, 0u8), (2, 0)], &[], &0);
        let message = panic_message(|| check_blocks(&[(1u8, 2u8)], &[], &0));
        assert!(message.starts_with("unexpected block:"), "{message}");
        let message = panic_message(|| check_blocks(&[(1u8, 0u8)], &[(2, 0)], &0));
        assert!(message.starts_with("unexpected block:"), "{message}");
    }

    #[test]
    fn gc1_rejects_any_report_in_the_ghost_world() {
        check_ghost_world_reports(&[WorldReport::default(); 4]);
        for report in [
            WorldReport {
                faults: 1,
                ..Default::default()
            },
            WorldReport {
                invalid_votes: 1,
                ..Default::default()
            },
            WorldReport {
                invalid_certificates: 1,
                ..Default::default()
            },
        ] {
            let mut reports = [WorldReport::default(); 4];
            reports[2] = report;
            let message = panic_message(|| check_ghost_world_reports(&reports));
            assert!(
                message.starts_with("ghost world not fault-free:"),
                "{message}"
            );
        }
    }

    #[test]
    fn gc2_accepts_only_votes_of_the_ghost() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = <P as simplex::Simplex>::setup(&mut context, NAMESPACE, 4);
            let proposal = Proposal::new(
                Round::new(Epoch::new(EPOCH), View::new(1)),
                View::new(0),
                Sha256::hash(&[b"ghost"]),
            );
            let votes: Vec<_> = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("signs"))
                .collect();
            let ghost = 1;
            let own = IoBuf::from(Vote::Notarize(votes[ghost].clone()).encode());
            assert!(matches!(check_copy::<P>(&own, ghost), Vote::Notarize(_)));

            let other = IoBuf::from(Vote::Notarize(votes[2].clone()).encode());
            let message = panic_message(|| {
                check_copy::<P>(&other, ghost);
            });
            assert!(
                message.starts_with("copy is not a ghost vote:"),
                "{message}"
            );

            let notarization = Notarization::from_notarizes(
                &schemes[0],
                NonEmpty::try_new(votes.iter().take(3)).expect("three votes"),
                &Sequential,
            )
            .expect("assembles");
            let certificate = IoBuf::from(
                Certificate::<<P as simplex::Simplex>::Scheme, Sha256Digest>::Notarization(
                    notarization,
                )
                .encode(),
            );
            let message = panic_message(|| {
                check_copy::<P>(&certificate, ghost);
            });
            assert!(
                message.starts_with("copy is not a ghost vote:"),
                "{message}"
            );
        });
    }

    #[test]
    fn runtime_tape_starts_after_the_extensions() {
        assert!(decode(&[]).tape.is_empty());
        // Short inputs get different eight-byte tapes, with their literal tape
        // bytes in place.
        let (a, b) = (decode(&[0x01]), decode(&[0x02]));
        assert_eq!(a.tape.len(), 8);
        assert_ne!(a.tape, b.tape);
        let mut short = vec![0x9f; GHOST_PREFIX_LEN];
        short.extend([0x0b, 0x60]);
        assert_eq!(&decode(&short).tape[..2], &[0x0b, 0x60]);
        let long: Vec<u8> = (0..MAX_RAW_BYTES + 10).map(|i| i as u8).collect();
        assert_eq!(
            decode(&long).tape,
            &long[GHOST_PREFIX_LEN..GHOST_PREFIX_LEN + MAX_RAW_BYTES]
        );
    }

    #[test]
    fn runtime_tape_seeds_the_runtime() {
        let input = explicit(0, &[]);
        let other = GhostInput {
            tape: vec![0x5a; 8],
            ..input.clone()
        };
        let first = run_inner::<P>(input.clone());
        assert_eq!(first, run_inner::<P>(input));
        assert_ne!(first.1, run_inner::<P>(other).1);
    }

    /// A sender whose check keeps only the requested recipients in `keep`, and
    /// that records the recipients of every send.
    #[derive(Clone)]
    struct Limited {
        participants: Vec<PublicKeyOf<P>>,
        keep: Vec<PublicKeyOf<P>>,
        refuse_with_error: bool,
        sent: Arc<Mutex<Vec<Vec<PublicKeyOf<P>>>>>,
    }

    struct LimitedChecked {
        to: Vec<PublicKeyOf<P>>,
        sent: Arc<Mutex<Vec<Vec<PublicKeyOf<P>>>>>,
    }

    impl Limited {
        fn new(participants: &[PublicKeyOf<P>], keep: &[PublicKeyOf<P>]) -> Self {
            Self {
                participants: participants.to_vec(),
                keep: keep.to_vec(),
                refuse_with_error: false,
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn sent(&self) -> Vec<Vec<PublicKeyOf<P>>> {
            self.sent.lock().clone()
        }
    }

    impl LimitedSender for Limited {
        type Name = PublicKeyOf<P>;
        type Checked<'a> = LimitedChecked;

        fn check(
            &mut self,
            recipients: Recipients<Self::Name>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            let requested = match recipients {
                Recipients::All => self.participants.clone(),
                Recipients::AllBut(excluded) => self
                    .participants
                    .iter()
                    .filter(|peer| *peer != &excluded)
                    .cloned()
                    .collect(),
                Recipients::Some(peers) => peers,
                Recipients::One(peer) => vec![peer],
            };
            let to: Vec<_> = requested
                .into_iter()
                .filter(|peer| self.keep.contains(peer))
                .collect();
            if to.is_empty() && self.refuse_with_error {
                return Err(SystemTime::UNIX_EPOCH);
            }
            Ok(LimitedChecked {
                to,
                sent: self.sent.clone(),
            })
        }
    }

    impl CheckedSender for LimitedChecked {
        type Name = PublicKeyOf<P>;

        fn recipients(&self) -> Vec<Self::Name> {
            self.to.clone()
        }

        fn send(self, _: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
            self.sent.lock().push(self.to);
            Unreliable::new(Feedback::Ok)
        }
    }

    fn participants() -> Vec<PublicKeyOf<P>> {
        deterministic::Runner::default().start(|mut context| async move {
            <P as simplex::Simplex>::setup(&mut context, NAMESPACE, 4).0
        })
    }

    #[test]
    fn tee_copies_to_the_recipients_the_check_kept() {
        let peers = participants();
        let kept = vec![peers[1].clone(), peers[3].clone()];
        let buf = IoBuf::from(vec![7u8; 4]);

        // Free copy: both worlds send to the kept recipients.
        let inner = Limited::new(&peers, &kept);
        let copy = Limited::new(&peers, &peers);
        let log: CopyLog = Arc::new(Mutex::new(Vec::new()));
        let mut tee = Tee {
            inner: inner.clone(),
            copy: CopyTo::Free(copy.clone()),
            log: log.clone(),
        };
        tee.check(Recipients::All)
            .expect("part is kept")
            .send(buf.clone(), false);
        assert_eq!(inner.sent(), vec![kept.clone()]);
        assert_eq!(copy.sent(), vec![kept.clone()]);
        assert_eq!(log.lock().len(), 1);

        // Held copy: the queued copy carries the kept recipients.
        let inner = Limited::new(&peers, &kept);
        let queue: Queue<PublicKeyOf<P>> = Arc::new(Mutex::new(Vec::new()));
        let mut tee = Tee {
            inner: inner.clone(),
            copy: CopyTo::<Limited>::Held(queue.clone(), |_| 5),
            log: Arc::new(Mutex::new(Vec::new())),
        };
        tee.check(Recipients::Some(peers.clone()))
            .expect("part is kept")
            .send(buf.clone(), true);
        assert_eq!(inner.sent(), vec![kept.clone()]);
        let held = queue.lock();
        assert_eq!(held.len(), 1);
        assert!(matches!(&held[0].to, Recipients::Some(to) if *to == kept));
        assert_eq!(held[0].view, 5);
        assert!(held[0].priority);
    }

    #[test]
    fn tee_makes_no_copy_when_the_check_keeps_no_recipient() {
        let peers = participants();
        let buf = IoBuf::from(vec![7u8; 4]);
        for refuse_with_error in [true, false] {
            let inner = Limited {
                refuse_with_error,
                ..Limited::new(&peers, &[])
            };
            let copy = Limited::new(&peers, &peers);
            let queue: Queue<PublicKeyOf<P>> = Arc::new(Mutex::new(Vec::new()));
            let log: CopyLog = Arc::new(Mutex::new(Vec::new()));
            let mut free = Tee {
                inner: inner.clone(),
                copy: CopyTo::Free(copy.clone()),
                log: log.clone(),
            };
            let mut held = Tee {
                inner: inner.clone(),
                copy: CopyTo::<Limited>::Held(queue.clone(), |_| 1),
                log: log.clone(),
            };
            for tee in [&mut free, &mut held] {
                match tee.check(Recipients::All) {
                    Ok(checked) => {
                        assert!(!refuse_with_error);
                        checked.send(buf.clone(), false);
                    }
                    Err(_) => assert!(refuse_with_error),
                }
            }
            assert!(copy.sent().is_empty());
            assert!(queue.lock().is_empty());
            assert!(log.lock().is_empty());
        }
    }

    /// Reach of the plan fields and of the base run over the corpus named by
    /// `GHOST_CORPUS`, by input length. Prints one table; asserts nothing.
    #[test]
    #[ignore = "diagnostic: needs GHOST_CORPUS"]
    fn corpus_reach() {
        let dir = PathBuf::from(std::env::var(CORPUS_ENV).expect("GHOST_CORPUS is set"));
        let mut rows: BTreeMap<usize, Vec<GhostInput>> = BTreeMap::new();
        for entry in std::fs::read_dir(&dir).expect("corpus directory") {
            let bytes = std::fs::read(entry.expect("entry").path()).expect("file");
            rows.entry(bytes.len()).or_default().push(decode(&bytes));
        }
        println!(
            "len files | ghost(0..3) silent free lead(0,10,20,40) ahead | partitions(C,S,A) configs containers terms"
        );
        for (len, inputs) in rows {
            let mut ghosts = [0usize; 4];
            let mut leads = [0usize; 4];
            let (mut silent, mut free, mut ahead) = (0, 0, 0);
            let mut partitions = [0usize; 3];
            let mut configs = BTreeSet::new();
            let mut containers = BTreeSet::new();
            let mut terms = BTreeSet::new();
            for input in &inputs {
                ghosts[input.plan.ghost] += 1;
                leads[LEAD_MS
                    .iter()
                    .position(|l| *l == input.plan.lead_ms)
                    .unwrap()] += 1;
                silent += usize::from(input.plan.silent);
                free += usize::from(input.plan.free);
                ahead += input.plan.ahead as usize;
                partitions[match input.base.partition {
                    Partition::Connected => 0,
                    Partition::Static(_) => 1,
                    Partition::Adaptive(_) => 2,
                }] += 1;
                configs.insert(format!("{:?}", input.base.configuration));
                containers.insert(effective(input).required_containers);
                terms.insert(input.base.term_length.get());
            }
            println!(
                "{len} {} | {ghosts:?} {silent} {free} {leads:?} {ahead} | {partitions:?} {} {containers:?} {terms:?}",
                inputs.len(),
                configs.len(),
            );
        }
    }

    /// The framed ghost extensions give the mild plan, a connected network and
    /// no degraded links on the empty and all-zero inputs.
    #[test]
    fn the_ghost_extensions_are_mild_on_zero_inputs() {
        use commonware_consensus_fuzz_core::{
            extensions::{BaseExt, GhostExt, GhostNetExt, StandardN4, TermExt},
            framing::FramedInput,
        };

        type Framed = FramedInput<(BaseExt<StandardN4>, TermExt, GhostNetExt, GhostExt)>;
        let prefix = Framed::PREFIX_LEN;
        for raw in [Vec::new(), vec![0; prefix], vec![0; prefix + 8]] {
            let framed = Framed::decode(&raw);
            assert_eq!(
                GhostPlan::from_byte(framed.extensions.3.byte),
                GhostPlan::from_byte(0)
            );
            let input = framed.into_fuzz_input();
            assert!(input.partition.is_connected() && !input.degraded_network);
        }
    }
}
