//! The rollback driver: a proposal that only its leader and one peer saw,
//! superseded by the other three identities.
//!
//! Four correct identities run the restart cluster over the database adapter
//! the input selects, pruning as the input says. A plan drawn from the tape
//! names a target leader term, whose leader `L` the harness looks up as the
//! engines elect it, one peer `P`, and the two others `O1` and `O2`:
//!
//! 1. **Stage.** From `L`'s first start, a message `L` sends whose view lies in
//!    the target term reaches `P` alone ([`Filter`]). A peer verifies a
//!    proposal only from the leader's own notarize vote, so `L`'s proposal
//!    reaches `L` and `P`, below the quorum. If the plan confines `P`, `P`'s
//!    notarize and finalize votes of the target term reach `L` alone; its
//!    nullify votes go as addressed, so `O1` and `O2` collect the votes that
//!    nullify the term themselves rather than only through `P`'s certificate.
//! 2. **Supersede.** `P`, `O1` and `O2` nullify the target term and finalize
//!    past it. If the plan crashes `L`, the driver waits for `L`'s notarize
//!    vote of the target view, then the stage delay, and crashes `L`; after
//!    the downtime it restarts `L` on its storage under the same filter.
//!    Otherwise `L` runs on, apart from `O1` and `O2` only for the views of
//!    the target term.
//! 3. **Measurement.** Phase 1 ends once `L` has restarted (if crashing) and
//!    any node applies a height past the target term, or a bounded fault-phase
//!    cap expires. Phase 2 waits for all four identities and enforces post-GST
//!    liveness (I16): over all four when pruning is disabled or `L` did not
//!    crash, and over the surviving 3-node quorum (`P`, `O1`, `O2`) when
//!    pruning is enabled and `L` crashed, `L` then waited for but not watched.
//!    The restart cluster's checks still run over all four: I1-I4, I9, I13,
//!    and I14.
//!
//! The filter only narrows recipients, by the view each message names, and
//! never delays a message: Glue keeps its links up and partitions on channels
//! (SPEC section 11), so the held stale messages of the consensus rollback
//! targets are out of scope here. `L`'s crash aborts its engine inside the
//! runtime, so no write tears; syncs still wait, so the crash can land in one.
//! `L`'s restart is the run's only one, which keeps at most one identity down.
//!
//! The report says whether the rollback staged and whether it was superseded
//! ([`Sighting`]). A run whose rollback did not stage is vacuous and is not a
//! failure on its own.

use super::{
    Digest, NUM_IDENTITIES, PublicKey, Scheme,
    backend::{
        Any, Backend, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
    },
    input::{DatabaseKind, PruneControls, StatefulRollbackDbFuzzInput},
    invariants::{self, EngineObservations},
    knobs::ClusterSettings,
    liveness::{self, HealMode, HealNetwork, Phase, TargetPolicy},
    marshal::{Marshal, Standard},
    network::{
        Addressing, Routing, backfill_routing, broadcast_routing, certificate_routing,
        simplex_resolver_routing,
    },
    reach,
    run_digest::RecordedRunner as _,
    runner::{self, CorrectEngine, NodeConfig, Reportable, RunReport},
    stack::{EngineChannels, PipelineConfig, RawChannels, round_robin},
    storage_io::StorageIoPlan,
    trace_oracle, yielding_sync,
};
use commonware_codec::DecodeExt as _;
use commonware_consensus::{
    Viewable as _,
    simplex::{elector, types::Vote},
    types::{Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_cryptography::certificate::Verifier;
use commonware_macros::select;
use commonware_p2p::{Recipients, Sender as SenderTrait, simulated::SplitOrigin};
#[cfg(test)]
use commonware_runtime::Runner as _;
use commonware_runtime::{
    Clock as _, IoBuf, deterministic, telemetry::traces::collector::TraceStorage,
};
use commonware_utils::{
    FuzzRng, TryCollect as _,
    channel::oneshot,
    ordered::{Quorum as _, Set},
    sync::Mutex,
};
use rand::RngExt as _;
use std::{collections::BTreeSet, fmt, sync::Arc, time::Duration};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-rollback-db";

/// Mixed into every byte of the tape the plan is drawn from, so that the plan
/// and the runtime's seed do not read the same bytes alike.
pub const ROLLBACK_TAG: u8 = 0xa4;

/// The highest term offset: the target term is the `term_offset`-th term that
/// begins at [`FIRST_TARGET_VIEW`] or later.
pub const MAX_TERM_OFFSET: u8 = 4;

/// The earliest view a target term may begin at, as in the consensus rollback
/// targets: `L` then proposes on a chain that already holds heights.
pub const FIRST_TARGET_VIEW: u64 = 3;

/// The delays, in milliseconds, from `L`'s notarize vote of the target view to
/// its crash. The small steps fall around the link latency, so the crash lands
/// before or after `P` has the proposal. Every delay stays below the default
/// leader timeout, so under the default timers the crash comes before the
/// others nullify the view. Engine settings whose leader timeout is 150 ms put
/// the 150 ms and 200 ms delays at or past it, and the aggressive 20 ms leader
/// timeout every delay from 20 ms; the crash can then follow the
/// nullification.
pub const STAGE_DELAYS_MS: [u64; 8] = [0, 5, 10, 20, 50, 100, 150, 200];

/// Unit of the time a crashed `L` stays down.
pub const DOWN_STEP: Duration = Duration::from_millis(250);

/// A crashed `L` stays down at most this many [`DOWN_STEP`]s.
pub const MAX_DOWN_STEPS: u8 = 7;

/// How long the driver waits for `L`'s notarize vote of the target view
/// before it crashes `L` anyway.
const STAGE_DEADLINE: Duration = Duration::from_secs(10);

/// One rollback of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackPlan {
    /// Which term holds the target view, 1 to [`MAX_TERM_OFFSET`] (see
    /// [`target_view`]).
    pub term_offset: u8,
    /// Which of the three identities other than `L`, in index order, is `P`:
    /// 0 to 2.
    pub peer: u8,
    /// Confine `P`'s notarize and finalize votes of the target term to `L`.
    pub confine_peer: bool,
    /// Crash `L` and restart it on its storage; otherwise `L` runs on.
    pub crash: bool,
    /// From `L`'s notarize vote of the target view to its crash: one of
    /// [`STAGE_DELAYS_MS`].
    pub stage_delay: Duration,
    /// How long a crashed `L` stays down: 0 to [`MAX_DOWN_STEPS`] times
    /// [`DOWN_STEP`].
    pub down: Duration,
}

impl RollbackPlan {
    /// Draws the plan from `tape`, each byte XOR [`ROLLBACK_TAG`]. Every field
    /// is in its documented range, also for the empty input's empty tape.
    pub fn draw(tape: &[u8]) -> Self {
        let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ ROLLBACK_TAG).collect());
        let term_offset = stream.random_range(1..=MAX_TERM_OFFSET);
        let peer = stream.random_range(0..3u8);
        let confine_peer = stream.random_range(0..2u8) == 1;
        let crash = stream.random_range(0..2u8) == 0;
        let stage_delay =
            Duration::from_millis(STAGE_DELAYS_MS[stream.random_range(0..STAGE_DELAYS_MS.len())]);
        let down = DOWN_STEP * u32::from(stream.random_range(0..=MAX_DOWN_STEPS));
        Self {
            term_offset,
            peer,
            confine_peer,
            crash,
            stage_delay,
            down,
        }
    }
}

impl fmt::Display for RollbackPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{term_offset={} peer={} confine_peer={} leader={} stage_delay_ms={} down_ms={}}}",
            self.term_offset,
            self.peer,
            self.confine_peer,
            if self.crash { "crash" } else { "runs" },
            self.stage_delay.as_millis(),
            self.down.as_millis(),
        )
    }
}

/// The roles of a rollback, as participant indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    /// `L`: the leader of the target view.
    pub leader: usize,
    /// `P`: the one identity that receives `L`'s proposal.
    pub peer: usize,
    /// `O1` and `O2`, in index order.
    pub others: [usize; 2],
}

impl Roles {
    /// The roles for the leader `leader` and the plan's choice of peer.
    ///
    /// # Panics
    ///
    /// Panics unless `leader` is an identity of the run.
    pub fn new(leader: usize, peer: u8) -> Self {
        let identities = NUM_IDENTITIES as usize;
        assert!(leader < identities, "the leader is a participant");
        let candidates: Vec<usize> = (0..identities).filter(|node| *node != leader).collect();
        let peer = candidates[usize::from(peer) % candidates.len()];
        let others: Vec<usize> = candidates
            .into_iter()
            .filter(|node| *node != peer)
            .collect();
        Self {
            leader,
            peer,
            others: [others[0], others[1]],
        }
    }
}

/// The leader of each view of a run whose engines use the round-robin elector
/// with `term_length`, as an index of `participants`. The elector is built
/// here as each engine builds its own, in the epoch the engines run; a leader
/// depends only on the term length, so a node's own lookahead and term stall
/// timeout do not move it.
pub(super) fn leaders(
    participants: &[PublicKey],
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> impl Fn(View) -> usize + use<> {
    let set: Set<PublicKey> = participants
        .iter()
        .cloned()
        .try_collect()
        .expect("public keys are unique");
    let elector =
        elector::Config::<Scheme>::build(round_robin(term_length, optimistic_views), &set);
    let participants = participants.to_vec();
    move |view| {
        let leader =
            elector::Elector::<Scheme>::elect(&elector, Round::new(Epoch::zero(), view), ());
        let key = set.key(leader).expect("the leader is a participant");
        participants
            .iter()
            .position(|participant| participant == key)
            .expect("the leader is a participant")
    }
}

/// The target view of `plan`: the first view of the `plan.term_offset`-th term
/// that begins at [`FIRST_TARGET_VIEW`] or later.
pub fn target_view(plan: &RollbackPlan, term_length: TermLength) -> View {
    let earliest = View::new(FIRST_TARGET_VIEW);
    let mut start = earliest.term_start(term_length);
    if start < earliest {
        start = View::new(start.get() + term_length.get());
    }
    View::new(start.get() + u64::from(plan.term_offset.max(1) - 1) * term_length.get())
}

/// What one node of each role saw of `L`'s proposal for the target view, read
/// at the measurement point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sighting {
    /// `L` sent its notarize vote for a proposal of the target view.
    pub proposed: bool,
    /// `P`'s application accepted that proposal.
    pub peer_accepted: bool,
    /// `O1`'s or `O2`'s application judged that proposal.
    pub others_judged: bool,
    /// Some node applied a height in a view of the target term.
    pub applied_in_term: bool,
    /// `O1` or `O2` applied a height in a view after the target term.
    pub passed: bool,
}

impl Sighting {
    /// `L`'s proposal reached `P` and no further.
    pub const fn staged(&self) -> bool {
        self.proposed && self.peer_accepted && !self.others_judged && !self.applied_in_term
    }

    /// The rollback staged, and the others finalized past its term.
    pub const fn superseded(&self) -> bool {
        self.staged() && self.passed
    }
}

/// A node's place in the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// `L`: every message of the target term reaches `P` alone.
    Leader,
    /// A confined `P`: its notarize and finalize votes of the target term
    /// reach `L` alone.
    Peer,
}

/// A channel the filter classifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channel {
    Vote,
    Certificate,
    Resolver,
    Backfill,
    Broadcast,
}

/// What the filters saw, shared with the driver.
#[derive(Default)]
struct Seen {
    /// The block `L`'s first notarize vote of the target view names.
    proposal: Option<Digest>,
    /// Woken by that vote.
    voted: Option<oneshot::Sender<()>>,
    /// Messages of the target term whose addressed recipients the filters
    /// narrowed.
    withheld: usize,
}

/// The rollback partition of one run: whom `L`, and a confined `P`, may send
/// a message of the target term to.
#[derive(Clone)]
pub(super) struct Partition {
    leader: PublicKey,
    peer: PublicKey,
    /// The target view, the first of the target term.
    first: View,
    /// The last view of the target term.
    last: View,
    seen: Arc<Mutex<Seen>>,
}

impl Partition {
    /// The partition of the target term that starts at `first`, among
    /// `participants` in `roles`, and a receiver woken when `L` sends its
    /// notarize vote of `first`.
    fn new(
        participants: &[PublicKey],
        roles: Roles,
        first: View,
        term_length: TermLength,
    ) -> (Self, oneshot::Receiver<()>) {
        let (voted, receiver) = oneshot::channel();
        let partition = Self {
            leader: participants[roles.leader].clone(),
            peer: participants[roles.peer].clone(),
            first,
            last: View::new(first.get() + term_length.get() - 1),
            seen: Arc::new(Mutex::new(Seen {
                voted: Some(voted),
                ..Seen::default()
            })),
        };
        (partition, receiver)
    }

    /// Whether `view` lies in the target term.
    const fn holds(&self, view: View) -> bool {
        view.get() >= self.first.get() && view.get() <= self.last.get()
    }

    /// The filter of the node `index` in `roles`, if `plan` filters it.
    fn filter(&self, index: usize, roles: Roles, plan: &RollbackPlan) -> Option<Filter> {
        let role = if index == roles.leader {
            Role::Leader
        } else if index == roles.peer && plan.confine_peer {
            Role::Peer
        } else {
            return None;
        };
        Some(Filter {
            partition: self.clone(),
            role,
        })
    }

    /// The block of `L`'s notarize vote of the target view, if it sent one.
    fn proposal(&self) -> Option<Digest> {
        self.seen.lock().proposal
    }

    /// The messages the filters narrowed.
    fn withheld(&self) -> usize {
        self.seen.lock().withheld
    }

    /// What the nodes of each role saw, from their observations.
    fn sighting(&self, observations: &[EngineObservations], roles: Roles) -> Sighting {
        let proposal = self.proposal();
        let judged = |node: usize| proposal.and_then(|digest| observations[node].judged(&digest));
        let applied = |node: usize, after: bool| {
            observations[node].applied_views().into_iter().any(|view| {
                if after {
                    view > self.last
                } else {
                    self.holds(view)
                }
            })
        };
        Sighting {
            proposed: proposal.is_some(),
            peer_accepted: judged(roles.peer) == Some(true),
            others_judged: roles.others.iter().any(|node| judged(*node).is_some()),
            applied_in_term: (0..observations.len()).any(|node| applied(node, false)),
            passed: roles.others.iter().any(|node| applied(*node, true)),
        }
    }
}

/// The partition as one node applies it to what it sends, at every start.
#[derive(Clone)]
pub(super) struct Filter {
    partition: Partition,
    role: Role,
}

/// The view a routing decision names, if any.
const fn view_of(routing: Routing) -> Option<View> {
    match routing {
        Routing::Partition(view) => Some(view),
        Routing::Viewless | Routing::Undecodable => None,
    }
}

/// Whether a message addressed to `intended` reaches someone other than `to`.
fn reaches_beyond(intended: &Recipients<PublicKey>, to: &PublicKey) -> bool {
    match intended {
        Recipients::All => true,
        Recipients::AllBut(_) => true,
        Recipients::Some(peers) => peers.iter().any(|peer| peer != to),
        Recipients::One(peer) => peer != to,
    }
}

impl Filter {
    /// Hand a node's channels to its engine, with what it sends on the
    /// view-addressable channels filtered. Every channel's sender is filtered
    /// by the same forwarder, so an engine is built for one more set of
    /// channel types, not five.
    pub(super) fn wire<M: Marshal>(
        &self,
        raw: RawChannels,
        scheme: &Scheme,
    ) -> EngineChannels<
        impl SenderTrait<Name = PublicKey> + use<M>,
        impl SenderTrait<Name = PublicKey> + use<M>,
        impl SenderTrait<Name = PublicKey> + use<M>,
        impl SenderTrait<Name = PublicKey> + use<M>,
        impl SenderTrait<Name = PublicKey> + use<M>,
    > {
        let forwarder = |channel| self.forwarder::<M>(channel, scheme.clone());
        let (vote, _) = raw.vote.0.split_with(forwarder(Channel::Vote));
        let (certificate, _) = raw
            .certificate
            .0
            .split_with(forwarder(Channel::Certificate));
        let (resolver, _) = raw
            .simplex_resolver
            .0
            .split_with(forwarder(Channel::Resolver));
        let (backfill, _) = raw.backfill.0.split_with(forwarder(Channel::Backfill));
        let (broadcast, _) = raw.broadcast.0.split_with(forwarder(Channel::Broadcast));
        EngineChannels {
            vote: (vote, raw.vote.1),
            certificate: (certificate, raw.certificate.1),
            simplex_resolver: (resolver, raw.simplex_resolver.1),
            backfill: (backfill, raw.backfill.1),
            broadcast: (broadcast, raw.broadcast.1),
            database: raw.database,
            probe: Some(raw.probe),
        }
    }

    /// The forwarder of `channel`, which decodes certificates under
    /// `scheme`'s configuration.
    fn forwarder<M: Marshal>(
        &self,
        channel: Channel,
        scheme: Scheme,
    ) -> impl Fn(SplitOrigin, &Recipients<PublicKey>, &IoBuf) -> Option<Recipients<PublicKey>>
    + Send
    + Sync
    + Clone
    + 'static
    + use<M> {
        let filter = self.clone();
        move |_, intended, message| Some(filter.route::<M>(channel, intended, message, &scheme))
    }

    /// The recipients of `message`, which the engine addressed to `intended`
    /// on `channel`.
    fn route<M: Marshal>(
        &self,
        channel: Channel,
        intended: &Recipients<PublicKey>,
        message: &IoBuf,
        scheme: &Scheme,
    ) -> Recipients<PublicKey> {
        let view = match (self.role, channel) {
            (Role::Leader, Channel::Vote) => self.leader_vote::<M>(message),
            (Role::Leader, Channel::Certificate) => {
                view_of(certificate_routing::<Scheme, M::Payload>(
                    message,
                    &scheme.certificate_codec_config(),
                ))
            }
            (Role::Leader, Channel::Resolver) => {
                view_of(simplex_resolver_routing::<Scheme, M::Payload>(
                    message,
                    &scheme.certificate_codec_config(),
                ))
            }
            (Role::Leader, Channel::Backfill) => view_of(backfill_routing(message)),
            (Role::Leader, Channel::Broadcast) => view_of(broadcast_routing::<M>(message)),
            (Role::Peer, Channel::Vote) => peer_vote::<M>(message),
            (Role::Peer, _) => None,
        };
        let partition = &self.partition;
        if !view.is_some_and(|view| partition.holds(view)) {
            return intended.clone();
        }
        let to = match self.role {
            Role::Leader => &partition.peer,
            Role::Peer => &partition.leader,
        };
        if reaches_beyond(intended, to) {
            partition.seen.lock().withheld += 1;
        }
        Addressing::Narrowed.recipients(intended, vec![to.clone()])
    }

    /// The view of a vote `L` sends. The first notarize vote of the target
    /// view names `L`'s proposal, which is recorded and wakes the driver.
    fn leader_vote<M: Marshal>(&self, message: &IoBuf) -> Option<View> {
        let vote = Vote::<Scheme, M::Payload>::decode(message.clone()).ok()?;
        if let Vote::Notarize(notarize) = &vote
            && notarize.view() == self.partition.first
        {
            let mut seen = self.partition.seen.lock();
            if seen.proposal.is_none() {
                seen.proposal = Some(M::payload_block(&notarize.proposal.payload));
                if let Some(voted) = seen.voted.take() {
                    let _ = voted.send(());
                }
            }
        }
        Some(vote.view())
    }
}

/// The view of a confined `P`'s vote if the vote carries a proposal: a
/// notarize or finalize vote. A nullify vote names no proposal and goes as
/// addressed.
fn peer_vote<M: Marshal>(message: &IoBuf) -> Option<View> {
    match Vote::<Scheme, M::Payload>::decode(message.clone()).ok()? {
        vote @ (Vote::Notarize(_) | Vote::Finalize(_)) => Some(vote.view()),
        Vote::Nullify(_) => None,
    }
}

/// What a rollback run measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackReport {
    /// What the restart cluster's checks compared.
    pub run: RunReport,
    /// The run's plan.
    pub plan: RollbackPlan,
    /// The target view.
    pub target: View,
    /// The roles.
    pub roles: Roles,
    /// What the nodes saw of `L`'s proposal.
    pub sighting: Sighting,
    /// Messages of the target term whose addressed recipients the filters
    /// narrowed.
    pub withheld: usize,
}

impl RollbackReport {
    /// The rollback did not stage ([`Sighting::staged`]).
    pub const fn vacuous(&self) -> bool {
        !self.sighting.staged()
    }
}

impl fmt::Display for RollbackReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} rollback={} view={} leader={} peer={} staged={} superseded={} withheld={}",
            self.run,
            self.plan,
            self.target,
            self.roles.leader,
            self.roles.peer,
            self.sighting.staged(),
            self.sighting.superseded(),
            self.withheld,
        )
    }
}

impl Reportable for RollbackReport {
    fn measured(&self) -> bool {
        self.run.measured()
    }
}

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_rollback_db(input: StatefulRollbackDbFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!(
        "{input:?} {} {} rollback={}",
        input.pipeline(),
        ClusterSettings::draw(&raw_bytes),
        RollbackPlan::draw(&raw_bytes)
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_rollback_db(input));
}

/// Run one rollback over the selected database backend and return what it
/// measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_rollback_db(input: StatefulRollbackDbFuzzInput) -> RollbackReport {
    match input.database {
        DatabaseKind::Any => execute::<Any>(input),
        DatabaseKind::Current => execute::<Current>(input),
        DatabaseKind::ImmutableStandard => execute::<ImmutableStandard>(input),
        DatabaseKind::ImmutableCompact => execute::<ImmutableCompact>(input),
        DatabaseKind::KeylessStandard => execute::<KeylessStandard>(input),
        DatabaseKind::KeylessCompact => execute::<KeylessCompact>(input),
    }
}

/// The nodes Phase 2 waits for, every one, and the restarted leader `L` when
/// it crashed. Marked restarted ([`liveness::Heal::mark_restarted`]), `L`
/// waits for one fresh height in a safety-only tail, and on a pruned
/// `HealMode::Progress` run it is waited for but not watched, since it can
/// legally fall behind the marshal prune floor while down: the surviving
/// quorum (`P`, `O1`, `O2`) alone is held to I16.
fn heal_watch(roles: Roles, crash: bool) -> (Vec<usize>, BTreeSet<usize>) {
    let restarted = if crash {
        BTreeSet::from([roles.leader])
    } else {
        BTreeSet::new()
    };
    ((0..NUM_IDENTITIES as usize).collect(), restarted)
}

/// Records what a run of `input` over the backend labelled `backend` decides
/// before its runtime starts: its pipeline `pipeline`, its rollback plan
/// `plan` and its heal mode `mode`. Only `L` restarts, when the plan crashes
/// it, and pruning leaves the run's progress check ([`heal_watch`]).
fn record_modes(
    backend: &'static str,
    input: &StatefulRollbackDbFuzzInput,
    pipeline: PipelineConfig,
    plan: &RollbackPlan,
    mode: HealMode,
) {
    let restarts = usize::from(plan.crash);
    reach::Plan {
        driver: reach::labels::glue::DRIVER_ROLLBACK,
        backend,
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::of(input.prune.is_some(), false, restarts),
        restarts,
        torn: false,
        storage: StorageIoPlan::OFF,
        mode,
    }
    .record();
}

/// Records what [`run_stateful_rollback_db`] decides for `input` before its
/// runtime starts, as [`execute`] records it. Nothing starts.
pub(super) fn record_planned(input: &StatefulRollbackDbFuzzInput) {
    let plan = RollbackPlan::draw(&input.raw_bytes);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = liveness::apply_settings(HealMode::Progress, &settings);
    record_modes(
        reach::database(input.database),
        input,
        input.pipeline(),
        &plan,
        mode,
    );
}

fn execute<B: Backend>(input: StatefulRollbackDbFuzzInput) -> RollbackReport {
    let plan = RollbackPlan::draw(&input.raw_bytes);
    let pipeline = input.pipeline();
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = liveness::apply_settings(HealMode::Progress, &settings);
    record_modes(reach::backend::<B>(), &input, pipeline, &plan, mode);
    let window = liveness::phase_window(
        mode,
        settings.window_scale(),
        liveness::rollback_post_gst_window(input.term_length, input.required_heights),
    );
    let crash_phase = if plan.crash {
        STAGE_DEADLINE + plan.stage_delay + plan.down + runner::MAX_RESTART_WAIT
    } else {
        Duration::ZERO
    };
    let latest_gst =
        crash_phase + liveness::ROLLBACK_FAULT_PHASE_TIMEOUT + liveness::PHASE_BOUND_MARGIN;
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(input.raw_bytes.clone()))
        .with_timeout(Some(liveness::runtime_timeout(latest_gst, window)));
    // `L`'s engine may crash, so its syncs wait and the crash can land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&input.raw_bytes);
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start_recorded(|context| {
            run::<B>(
                context, input, plan, pipeline, settings, mode, window, trace,
            )
        })
    })
}

#[allow(clippy::too_many_arguments)]
async fn run<B: Backend>(
    mut context: deterministic::Context,
    input: StatefulRollbackDbFuzzInput,
    plan: RollbackPlan,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    mode: HealMode,
    window: Duration,
    trace: TraceStorage,
) -> RollbackReport {
    let cluster = runner::setup::<B, Standard>(&mut context).await;
    let term_length = input.term_length;
    let settings = runner::note_settings(settings.nodes(pipeline, term_length));
    let prune = input.prune.map(PruneControls::config);

    let target = target_view(&plan, term_length);
    let roles = Roles::new(
        leaders(
            &cluster.participants,
            term_length,
            pipeline.optimistic_views,
        )(target),
        plan.peer,
    );
    let (partition, voted) = Partition::new(&cluster.participants, roles, target, term_length);

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();
    let mut nodes = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        let mut config = NodeConfig::round_robin(term_length, prune, pipeline, settings[index]);
        config.rollback = partition.filter(index, roles, &plan);
        nodes.push(
            CorrectEngine::<B, Standard, _>::start(&context, &cluster, index, config, node.clone())
                .await,
        );
    }

    // Phases 0 and 1: target term, optional leader crash/restart, and exit
    // past `partition.last` so the view-scoped rollback filter is inert at GST.
    if plan.crash {
        select! {
            _ = voted => {},
            _ = context.sleep(STAGE_DEADLINE) => {},
        }
        context.sleep(plan.stage_delay).await;
        // R12: `L`'s restart is the run's only one, so no other
        // identity is down while `L` is.
        assert!(
            observations.iter().all(|node| node.restarts() == 0),
            "R12 violated: an identity restarted before the rollback's leader"
        );
        runner::check_engines_running(&mut nodes, None);
        runner::restart_observed_with(&context, &cluster, &mut nodes[roles.leader], plan.down)
            .await;
    }
    runner::wait_for_progress(&context, liveness::ROLLBACK_FAULT_PHASE_TIMEOUT, || {
        observations
            .iter()
            .any(|obs| obs.max_applied_view() > partition.last)
    })
    .await;

    // Phase 2: heal barrier, fresh post-heal baselines, and bounded recovery.
    // Only heights past the target term count toward `required_heights`, so no
    // run ends before its rollback has played out.
    let (watched, restarted) = heal_watch(roles, plan.crash);
    let mut heal = liveness::end_fault_phase(
        &context,
        HealNetwork {
            oracle: &cluster.oracle,
            participants: &cluster.participants,
            link: &runner::LINK,
        },
        &watched,
        &observations,
        mode,
        TargetPolicy::AdvanceGlobalMax { required: 1 },
    )
    .await;
    heal.mark_restarted(&restarted, mode, input.prune.is_some());
    let phase = Phase {
        failure: liveness::NO_PROGRESS_AFTER_GST,
        name: "rollback-post-gst",
        since: heal.at,
        window,
        mode,
    };
    let wait = liveness::wait_post_gst(
        &context,
        &phase,
        &heal,
        &observations,
        usize::from(input.required_heights),
        partition.last,
        || format!(" {pipeline} rollback={plan}"),
    )
    .await;
    #[cfg(test)]
    tests::record_wait(&context, &heal, &observations, mode);

    trace_oracle::check(&trace);
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    runner::check_engines_running(&mut nodes, None);
    let counts = runner::check_invariants(&nodes, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    let run = runner::build_report::<B, Standard>(TARGET, pipeline, outcome, liveness, counts);
    #[cfg(test)]
    tests::record_elections(
        &cluster.participants,
        &observations,
        term_length,
        pipeline.optimistic_views,
    );
    RollbackReport {
        run,
        plan,
        target,
        roles,
        sighting: partition.sighting(&observations, roles),
        withheld: partition.withheld(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{NAMESPACE, knobs};
    use commonware_codec::Encode as _;
    use commonware_consensus::simplex::types::{
        Certificate, Finalize, Notarize, Nullification, Nullify, Proposal,
    };
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_macros::test_group;
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU32, channel::oneshot::error::TryRecvError, non_empty};
    use std::{cell::RefCell, collections::BTreeSet};

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn terms(length: u32) -> TermLength {
        TermLength::new(NZU32!(length))
    }

    /// Prune every height, retaining nothing beyond the acknowledgement
    /// window.
    const AGGRESSIVE_PRUNE: PruneControls = PruneControls {
        maintenance_interval: 1,
        retained_marshal_blocks: 0,
        retained_qmdb_blocks: 0,
    };

    fn input(
        database: DatabaseKind,
        required_heights: u8,
        term_length: u32,
        prune: Option<PruneControls>,
        seed: u8,
    ) -> StatefulRollbackDbFuzzInput {
        StatefulRollbackDbFuzzInput {
            database,
            required_heights,
            term_length: terms(term_length),
            prune,
            raw_bytes: tape(seed),
        }
    }

    /// A run on the `any` backend with aggressive pruning and the one-byte
    /// tape `[0]`, whose plan crashes `L`.
    fn pruned_crash() -> StatefulRollbackDbFuzzInput {
        StatefulRollbackDbFuzzInput {
            database: DatabaseKind::Any,
            required_heights: 1,
            term_length: terms(1),
            prune: Some(AGGRESSIVE_PRUNE),
            raw_bytes: vec![0],
        }
    }

    /// The leaders the engines named, checked against the lookup.
    #[derive(Default)]
    struct Elections {
        /// Delivered blocks whose leader was compared.
        checked: usize,
        /// Views whose named leader differs from the lookup's: the view, the
        /// named leader, and the looked-up one.
        mismatched: Vec<(View, usize, usize)>,
        /// The leaders the delivered blocks named.
        named: BTreeSet<usize>,
    }

    thread_local! {
        static ELECTIONS: RefCell<Option<Elections>> = const { RefCell::new(None) };
    }

    /// Compare the leader every block delivered to every node names with the
    /// lookup's leader of its view. Genesis names no elected leader.
    pub(super) fn record_elections(
        participants: &[PublicKey],
        observations: &[EngineObservations],
        term_length: TermLength,
        optimistic_views: ViewDelta,
    ) {
        let lookup = leaders(participants, term_length, optimistic_views);
        let mut elections = Elections::default();
        for node in observations {
            for (view, key) in node.leaders() {
                if view == View::zero() {
                    continue;
                }
                let named = participants
                    .iter()
                    .position(|participant| *participant == key)
                    .expect("the named leader is a participant");
                let looked_up = lookup(view);
                elections.checked += 1;
                elections.named.insert(named);
                if named != looked_up {
                    elections.mismatched.push((view, named, looked_up));
                }
            }
        }
        ELECTIONS.with(|cell| *cell.borrow_mut() = Some(elections));
    }

    /// What the post-GST wait asked of one node and saw of it: the node, its
    /// baseline at GST, the height its waiter needed
    /// ([`liveness::Watch::min_height`]) and the highest height it had
    /// applied when the wait ended.
    #[derive(Clone, Copy, Debug)]
    struct Waited {
        node: usize,
        baseline: u64,
        min_height: Option<u64>,
        applied: u64,
    }

    /// The post-GST wait of a run: how long after GST it ended, and every
    /// node it waited for.
    #[derive(Clone, Debug)]
    struct Wait {
        waited: Duration,
        nodes: Vec<Waited>,
    }

    thread_local! {
        static WAIT: RefCell<Option<Wait>> = const { RefCell::new(None) };
    }

    /// Records the post-GST wait that just ended.
    pub(super) fn record_wait(
        context: &deterministic::Context,
        heal: &liveness::Heal,
        observations: &[EngineObservations],
        mode: HealMode,
    ) {
        let wait = Wait {
            waited: commonware_runtime::Clock::current(context)
                .duration_since(heal.at)
                .unwrap_or(Duration::ZERO),
            nodes: heal
                .watches
                .iter()
                .map(|watch| Waited {
                    node: watch.node,
                    baseline: watch.baseline,
                    min_height: watch.min_height(mode),
                    applied: observations[watch.node].max_applied(),
                })
                .collect(),
        };
        WAIT.with(|cell| *cell.borrow_mut() = Some(wait));
    }

    /// The empty input runs the mildest rollback: the `any` backend, one
    /// height, single-view terms, no pruning and an empty tape, whose plan's
    /// fields are in their documented ranges.
    #[test]
    fn the_empty_input_decodes_to_the_mild_baseline() {
        let input = StatefulRollbackDbFuzzInput::decode(&[]);
        assert_eq!(input.database, DatabaseKind::Any);
        assert_eq!(input.required_heights, 1);
        assert_eq!(input.term_length, terms(1));
        assert_eq!(input.prune, None);
        assert!(input.raw_bytes.is_empty());
        let plan = RollbackPlan::draw(&input.raw_bytes);
        assert!((1..=MAX_TERM_OFFSET).contains(&plan.term_offset));
        assert!(plan.peer < 3);
        assert!(STAGE_DELAYS_MS.contains(&(plan.stage_delay.as_millis() as u64)));
        assert!(plan.down <= DOWN_STEP * u32::from(MAX_DOWN_STEPS));
        assert_eq!(plan.down.as_millis() % DOWN_STEP.as_millis(), 0);
    }

    #[test]
    fn draws_reach_every_value_of_every_dimension() {
        let plans: Vec<RollbackPlan> = (0..=255u8)
            .map(|seed| RollbackPlan::draw(&tape(seed)))
            .collect();
        let values =
            |field: fn(&RollbackPlan) -> u64| plans.iter().map(field).collect::<BTreeSet<u64>>();
        assert_eq!(
            values(|plan| u64::from(plan.term_offset)),
            (1..=u64::from(MAX_TERM_OFFSET)).collect()
        );
        assert_eq!(values(|plan| u64::from(plan.peer)), (0..3).collect());
        assert_eq!(
            values(|plan| u64::from(plan.confine_peer)),
            (0..2).collect()
        );
        assert_eq!(values(|plan| u64::from(plan.crash)), (0..2).collect());
        assert_eq!(
            values(|plan| plan.stage_delay.as_millis() as u64),
            STAGE_DELAYS_MS.into_iter().collect()
        );
        assert_eq!(
            values(|plan| plan.down.as_millis() as u64),
            (0..=u64::from(MAX_DOWN_STEPS))
                .map(|steps| steps * DOWN_STEP.as_millis() as u64)
                .collect()
        );
    }

    #[test]
    fn every_stage_delay_is_below_the_default_leader_timeout() {
        for delay in STAGE_DELAYS_MS {
            assert!(Duration::from_millis(delay) < crate::stateful::stack::LEADER_TIMEOUT);
        }
    }

    /// The plan reads the tape through the tag: the same bytes read without
    /// it draw another plan almost always.
    #[test]
    fn the_tag_changes_the_plan() {
        let differ = (0..=255u8)
            .filter(|seed| {
                let tape = tape(*seed);
                let untagged: Vec<u8> = tape.iter().map(|byte| byte ^ ROLLBACK_TAG).collect();
                RollbackPlan::draw(&tape) != RollbackPlan::draw(&untagged)
            })
            .count();
        assert!(differ > 240, "{differ} of 256 plans differ");
    }

    #[test]
    fn roles_cover_the_four_identities_once() {
        for leader in 0..NUM_IDENTITIES as usize {
            let mut peers = BTreeSet::new();
            for peer in 0..3u8 {
                let roles = Roles::new(leader, peer);
                let mut all = vec![roles.leader, roles.peer, roles.others[0], roles.others[1]];
                all.sort_unstable();
                assert_eq!(all, vec![0, 1, 2, 3]);
                assert_eq!(roles.leader, leader);
                assert!(roles.others[0] < roles.others[1]);
                peers.insert(roles.peer);
            }
            assert_eq!(peers.len(), 3, "each choice names another peer");
        }
    }

    #[test]
    fn targets_start_a_term_at_view_three_or_later() {
        for length in 1..=4u32 {
            let term_length = terms(length);
            let mut previous: Option<View> = None;
            for term_offset in 1..=MAX_TERM_OFFSET {
                let plan = RollbackPlan {
                    term_offset,
                    ..RollbackPlan::draw(&[0])
                };
                let view = target_view(&plan, term_length);
                assert!(view.get() >= FIRST_TARGET_VIEW, "{view}");
                assert_eq!(view.term_start(term_length), view);
                if let Some(previous) = previous {
                    assert_eq!(view.get(), previous.get() + u64::from(length));
                } else {
                    assert!(view.get() < FIRST_TARGET_VIEW + u64::from(length));
                }
                previous = Some(view);
            }
        }
    }

    #[test]
    fn sightings_judge_the_stage() {
        let staged = Sighting {
            proposed: true,
            peer_accepted: true,
            others_judged: false,
            applied_in_term: false,
            passed: false,
        };
        assert!(staged.staged() && !staged.superseded());
        assert!(
            Sighting {
                passed: true,
                ..staged
            }
            .superseded()
        );
        for broken in [
            Sighting {
                proposed: false,
                ..staged
            },
            Sighting {
                peer_accepted: false,
                ..staged
            },
            Sighting {
                others_judged: true,
                ..staged
            },
            Sighting {
                applied_in_term: true,
                ..staged
            },
        ] {
            assert!(!broken.staged(), "{broken:?}");
            assert!(
                !Sighting {
                    passed: true,
                    ..broken
                }
                .superseded(),
                "{broken:?}"
            );
        }
    }

    /// Recipients in a comparable form: a tag and the named identities.
    fn shape(recipients: &Recipients<PublicKey>) -> (u8, Vec<PublicKey>) {
        match recipients {
            Recipients::All => (0, Vec::new()),
            Recipients::AllBut(excluded) => (3, vec![excluded.clone()]),
            Recipients::Some(peers) => (1, peers.clone()),
            Recipients::One(peer) => (2, vec![peer.clone()]),
        }
    }

    /// `vote`, encoded as it travels.
    fn encoded(vote: Vote<Scheme, Digest>) -> IoBuf {
        IoBuf::from(vote.encode())
    }

    /// The filters narrow a message of the target term to its one allowed
    /// recipient, among those addressed, and leave everything else as
    /// addressed: `L`'s votes and certificates, a confined `P`'s notarize and
    /// finalize votes but not its nullify votes.
    #[test]
    fn the_filters_narrow_only_the_target_term() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<
                false,
                true,
                true,
                _,
            >(&mut context, NAMESPACE, NUM_IDENTITIES);
            let participants: Vec<PublicKey> = fixture.participants.clone();
            let roles = Roles::new(2, 1);
            let (leader, peer, other) = (
                participants[roles.leader].clone(),
                participants[roles.peer].clone(),
                participants[roles.others[0]].clone(),
            );
            let first = View::new(5);
            let (partition, mut voted) = Partition::new(&participants, roles, first, terms(2));
            let confined = RollbackPlan {
                confine_peer: true,
                ..RollbackPlan::draw(&[0])
            };
            let unconfined = RollbackPlan {
                confine_peer: false,
                ..confined
            };
            let as_leader = partition
                .filter(roles.leader, roles, &unconfined)
                .expect("L is filtered");
            let as_peer = partition
                .filter(roles.peer, roles, &confined)
                .expect("a confined P is filtered");
            assert!(partition.filter(roles.peer, roles, &unconfined).is_none());
            for other in roles.others {
                assert!(partition.filter(other, roles, &confined).is_none());
            }

            let payload = Sha256::hash(&[b"proposal"]);
            let proposal = |view: u64| {
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(view)),
                    View::new(view - 1),
                    payload,
                )
            };
            let notarize = |signer: usize, view: u64| {
                encoded(Vote::Notarize(
                    Notarize::sign(&fixture.schemes[signer], proposal(view)).expect("signs"),
                ))
            };
            let finalize = |signer: usize, view: u64| {
                encoded(Vote::Finalize(
                    Finalize::sign(&fixture.schemes[signer], proposal(view)).expect("signs"),
                ))
            };
            let nullify = |signer: usize, view: u64| {
                encoded(Vote::Nullify(
                    Nullify::sign::<Digest>(
                        &fixture.schemes[signer],
                        Round::new(Epoch::zero(), View::new(view)),
                    )
                    .expect("signs"),
                ))
            };
            let route = |filter: &Filter,
                         channel,
                         intended: Recipients<PublicKey>,
                         message: &IoBuf| {
                shape(&filter.route::<Standard>(channel, &intended, message, &fixture.schemes[0]))
            };
            let all = shape(&Recipients::All);
            let only = |key: &PublicKey| (1, vec![key.clone()]);

            // `L`: before the target term, as addressed; its first notarize
            // vote of the target view names the proposal and wakes the
            // driver; every vote of the term reaches `P` alone; after the
            // term, as addressed.
            let l = roles.leader;
            assert_eq!(
                route(&as_leader, Channel::Vote, Recipients::All, &notarize(l, 4)),
                all
            );
            assert!(matches!(voted.try_recv(), Err(TryRecvError::Empty)));
            assert_eq!(
                route(&as_leader, Channel::Vote, Recipients::All, &notarize(l, 5)),
                only(&peer)
            );
            assert_eq!(partition.proposal(), Some(payload));
            assert!(voted.try_recv().is_ok());
            assert_eq!(
                route(&as_leader, Channel::Vote, Recipients::All, &nullify(l, 6)),
                only(&peer)
            );
            assert_eq!(
                route(&as_leader, Channel::Vote, Recipients::All, &notarize(l, 7)),
                all
            );
            assert_eq!(partition.withheld(), 2);

            // Narrowing never adds a recipient, and a message addressed to
            // `P` alone withholds nothing.
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Vote,
                    Recipients::One(other.clone()),
                    &nullify(l, 5)
                ),
                (1, Vec::new())
            );
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Vote,
                    Recipients::One(peer.clone()),
                    &nullify(l, 5)
                ),
                (2, vec![peer.clone()])
            );
            assert_eq!(partition.withheld(), 3);

            // A send to some identities keeps only `P` among them, and
            // withholds only when it named another.
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Vote,
                    Recipients::Some(vec![peer.clone(), other.clone()]),
                    &nullify(l, 5)
                ),
                only(&peer)
            );
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Vote,
                    Recipients::Some(vec![peer.clone()]),
                    &nullify(l, 5)
                ),
                only(&peer)
            );
            assert_eq!(partition.withheld(), 4);

            // A certificate takes its view from the message too: of the term,
            // it reaches `P` alone; after it, as addressed.
            let nullification = |view: u64| {
                let round = Round::new(Epoch::zero(), View::new(view));
                let votes: Vec<_> = (0..3)
                    .map(|signer| {
                        Nullify::sign::<Digest>(&fixture.schemes[signer], round).expect("signs")
                    })
                    .collect();
                let certificate = Nullification::from_nullifies(
                    &fixture.schemes[0],
                    non_empty![@&votes],
                    &Sequential,
                )
                .expect("a quorum");
                IoBuf::from(Certificate::<Scheme, Digest>::Nullification(certificate).encode())
            };
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Certificate,
                    Recipients::All,
                    &nullification(6)
                ),
                only(&peer)
            );
            assert_eq!(
                route(
                    &as_leader,
                    Channel::Certificate,
                    Recipients::All,
                    &nullification(7)
                ),
                all
            );
            assert_eq!(partition.withheld(), 5);

            // A message whose view cannot be determined goes as addressed, on
            // every channel.
            let junk = IoBuf::from(vec![0xff; 3]);
            for channel in [
                Channel::Vote,
                Channel::Certificate,
                Channel::Resolver,
                Channel::Backfill,
                Channel::Broadcast,
            ] {
                assert_eq!(route(&as_leader, channel, Recipients::All, &junk), all);
                assert_eq!(route(&as_peer, channel, Recipients::All, &junk), all);
            }

            // A confined `P`: its notarize and finalize votes of the term
            // reach `L` alone; its nullify votes, its votes outside the term,
            // and its other channels go as addressed.
            let p = roles.peer;
            assert_eq!(
                route(&as_peer, Channel::Vote, Recipients::All, &notarize(p, 5)),
                only(&leader)
            );
            assert_eq!(
                route(&as_peer, Channel::Vote, Recipients::All, &finalize(p, 6)),
                only(&leader)
            );
            assert_eq!(
                route(&as_peer, Channel::Vote, Recipients::All, &nullify(p, 5)),
                all
            );
            assert_eq!(
                route(&as_peer, Channel::Vote, Recipients::All, &notarize(p, 7)),
                all
            );
            assert_eq!(
                route(
                    &as_peer,
                    Channel::Certificate,
                    Recipients::All,
                    &nullification(6)
                ),
                all
            );
            assert_eq!(partition.withheld(), 7);

            // Only `L`'s vote names the proposal: a confined `P`'s notarize
            // vote of the target view, routed first, names none and wakes no
            // one.
            let (fresh, mut fresh_voted) = Partition::new(&participants, roles, first, terms(2));
            let fresh_peer = fresh
                .filter(roles.peer, roles, &confined)
                .expect("a confined P is filtered");
            assert_eq!(
                route(&fresh_peer, Channel::Vote, Recipients::All, &notarize(p, 5)),
                only(&leader)
            );
            assert_eq!(fresh.proposal(), None);
            assert!(matches!(fresh_voted.try_recv(), Err(TryRecvError::Empty)));
        });
    }

    /// Every node is waited for. A crashed leader waits for a fresh height in
    /// every safety-only tail, also on a pruned run; under
    /// `HealMode::Progress` on a pruned run it is waited for but not watched,
    /// leaving `P`, `O1` and `O2` held to I16.
    #[test]
    fn a_crashed_leader_waits_in_the_safety_tail() {
        use crate::stateful::liveness::{Heal, LivenessSkip, Watch};
        use std::time::SystemTime;
        let roles = Roles {
            leader: 2,
            peer: 0,
            others: [1, 3],
        };
        for crash in [false, true] {
            let (watched, restarted) = heal_watch(roles, crash);
            assert_eq!(watched, vec![0, 1, 2, 3], "{crash}");
            let expected = if crash {
                BTreeSet::from([2])
            } else {
                BTreeSet::new()
            };
            assert_eq!(restarted, expected, "{crash}");
            for prune in [false, true] {
                for mode in [
                    HealMode::SafetyOnly(LivenessSkip::AggressiveKnobs),
                    HealMode::Progress,
                ] {
                    let mut heal = Heal {
                        at: SystemTime::UNIX_EPOCH,
                        watches: watched
                            .iter()
                            .map(|&node| Watch {
                                node,
                                baseline: 1,
                                target: 2,
                                fresh_in_safety_tail: false,
                                unwatched: None,
                            })
                            .collect(),
                        target: 2,
                    };
                    heal.mark_restarted(&restarted, mode, prune);
                    for watch in &heal.watches {
                        let leader = crash && watch.node == roles.leader;
                        assert_eq!(
                            watch.fresh_in_safety_tail, leader,
                            "{crash} {prune} {mode:?} {}",
                            watch.node
                        );
                        let unwatched = (leader && prune && mode == HealMode::Progress)
                            .then_some(LivenessSkip::PruneEnabled);
                        assert_eq!(
                            watch.unwatched, unwatched,
                            "{crash} {prune} {mode:?} {}",
                            watch.node
                        );
                    }
                }
            }
        }
    }

    /// Under an aggressive engine setting a crashing run checks safety only,
    /// and its post-GST wait asks the restarted `L` for one height above its
    /// baseline: the wait ends only once `L` applies it or once
    /// `SAFETY_TAIL_WINDOW` passes, on a pruned and on an unpruned run.
    #[test]
    fn a_crashed_leader_is_waited_for_in_the_safety_tail() {
        use crate::stateful::{
            knobs::{EngineKnobs, GlueKnob, HeteroPlan, Pick},
            liveness::{LivenessOutcome, LivenessSkip},
        };
        let knobs = EngineKnobs::DEFAULT.with(GlueKnob::ViewRetention, Pick::Aggressive(1));
        let _knobs = knobs::force(ClusterSettings::new(knobs, HeteroPlan::DEFAULT));
        for prune in [Some(AGGRESSIVE_PRUNE), None] {
            let report = run_stateful_rollback_db(StatefulRollbackDbFuzzInput {
                prune,
                ..pruned_crash()
            });
            println!("{report}");
            assert!(report.plan.crash, "{report}");
            assert_eq!(
                report.run.liveness,
                LivenessOutcome::Skipped(LivenessSkip::AggressiveKnobs),
                "{report}"
            );
            let wait = WAIT
                .with(|cell| cell.borrow_mut().take())
                .expect("the run reaches its post-GST wait");
            println!("{wait:?}");
            let leader = wait
                .nodes
                .iter()
                .find(|node| node.node == report.roles.leader)
                .expect("the wait waits for the crashed leader");
            let min_height = leader
                .min_height
                .expect("the crashed leader waits for a fresh height");
            assert!(min_height <= leader.baseline + 1, "{leader:?}");
            assert!(
                leader.applied >= min_height || wait.waited >= liveness::SAFETY_TAIL_WINDOW,
                "the wait ended before the crashed leader applied a fresh height: {wait:?}"
            );
        }
    }

    /// I6: a replayed input measures identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_rollback_db(input(DatabaseKind::Current, 3, 2, None, 7));
        let second = run_stateful_rollback_db(input(DatabaseKind::Current, 3, 2, None, 7));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// A live control of I17 on the rollback driver: the correct application
    /// declines the first candidate it processes, whose commitment matches.
    #[test]
    fn a_declined_candidate_fails_the_trace_oracle() {
        use crate::stateful::trace_oracle::plant::{self, Candidate};
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::arm(Candidate::Declined);
        let message =
            runner::failure(|| run_stateful_rollback_db(input(DatabaseKind::Any, 3, 2, None, 7)));
        assert!(
            message.starts_with(&plant::violation("application rejected block")),
            "{message}"
        );
    }

    /// The decoder records what a run records, oracle labels aside, on a
    /// pruned run whose plan crashes `L`.
    #[test]
    fn the_decoder_records_what_a_crashing_run_records() {
        let input = pruned_crash();
        assert!(RollbackPlan::draw(&input.raw_bytes).crash);
        let decoded = reach::plan_labels(|| record_planned(&input));
        let executed = reach::plan_labels(|| {
            run_stateful_rollback_db(input);
        });
        assert!(decoded.contains_key(reach::labels::glue::RESTARTS_ACTIVE));
        assert_eq!(decoded, executed);
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(DatabaseKind::KeylessCompact, 1, 1, None, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("database: KeylessCompact"));
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }

    /// Live I16 controls on the rollback target: unpruned runs watch all four
    /// nodes and fail with `I16 violated:` when one node is isolated at GST;
    /// pruned crashing runs wait for `L` without watching it, holding only the
    /// surviving 3-node quorum (`P`, `O1`, `O2`) to I16, so isolating `L` at
    /// GST still passes while isolating `P` fails with `I16 violated:`.
    #[test_group("slow")]
    #[test]
    fn rollback_checks_i16_and_detects_post_gst_stall() {
        use crate::stateful::{
            backend::plant::{self, Reported},
            liveness::{LivenessOutcome, LivenessSkip},
        };

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let unpruned = input(DatabaseKind::Any, 2, 2, None, 7);
        let healthy = run_stateful_rollback_db(unpruned.clone());
        assert!(healthy.measured(), "{healthy}");
        assert!(
            matches!(
                healthy.run.liveness,
                LivenessOutcome::Checked {
                    watched: 4,
                    excluded: None,
                    ..
                }
            ),
            "{healthy}"
        );

        let message = {
            let _planted = plant::report(Reported::StallAfterGst(0));
            runner::failure(|| run_stateful_rollback_db(unpruned))
        };
        assert!(message.starts_with("I16 violated:"), "{message}");

        // Pruned + crashing (`pruned_crash()` draws `plan.crash == true` and
        // `prune == Some(AGGRESSIVE_PRUNE)`): only `P`, `O1`, `O2` are watched,
        // and `L` is waited for.
        let pruned_crash = pruned_crash();
        let baseline = run_stateful_rollback_db(pruned_crash.clone());
        assert!(baseline.plan.crash, "{baseline}");
        assert!(
            matches!(
                baseline.run.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::PruneEnabled),
                    ..
                }
            ),
            "{baseline}"
        );

        let leader_stalled = {
            let _planted = plant::report(Reported::StallAfterGst(baseline.roles.leader));
            run_stateful_rollback_db(pruned_crash.clone())
        };
        assert!(
            matches!(
                leader_stalled.run.liveness,
                LivenessOutcome::Checked {
                    watched: 3,
                    excluded: Some(LivenessSkip::PruneEnabled),
                    ..
                }
            ),
            "{leader_stalled}"
        );

        let peer_message = {
            let _planted = plant::report(Reported::StallAfterGst(baseline.roles.peer));
            runner::failure(|| run_stateful_rollback_db(pruned_crash))
        };
        assert!(peer_message.starts_with("I16 violated:"), "{peer_message}");
    }
}
