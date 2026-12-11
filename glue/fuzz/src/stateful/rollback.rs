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
//! 3. **Measurement.** The run ends when every node has applied the required
//!    heights in views after the target term, or at the timeout, and the
//!    restart cluster's checks run over all four: I1-I4, I9, I13, and I14 for
//!    every adapter but the compact ones. No progress is asserted.
//!
//! The filter only narrows recipients, by the view each message names, and
//! never delays a message: Glue keeps its links up and partitions on channels
//! (SPEC section 11), so the held stale messages of the consensus rollback
//! targets are out of scope here. `L`'s crash aborts its engine inside the
//! runtime, so no write tears; syncs still wait, so the crash can land in one.
//! `L`'s restart is the run's only one, which keeps at most one identity down.
//!
//! The report says whether the rollback staged and whether it was superseded
//! ([`Sighting`]). A run whose rollback did not stage is vacuous; that, and a
//! run that staged but was not superseded before the timeout, is reported and
//! is not a failure.

use super::{
    Digest, NUM_IDENTITIES, PublicKey, RUN_TIMEOUT, Scheme,
    backend::{
        Any, Backend, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
    },
    input::{DatabaseKind, PruneControls, StatefulRollbackDbFuzzInput},
    invariants::EngineObservations,
    marshal::{Marshal, Standard},
    network::{
        Addressing, Routing, backfill_routing, broadcast_routing, certificate_routing,
        simplex_resolver_routing,
    },
    runner::{self, CorrectEngine, NodeConfig, Outcome, Reportable, RunReport},
    stack::{EngineChannels, RawChannels, round_robin},
    yielding_sync,
};
use commonware_codec::DecodeExt as _;
use commonware_consensus::{
    Viewable as _,
    simplex::{elector, types::Vote},
    types::{Epoch, Round, TermLength, View},
};
use commonware_cryptography::certificate::Verifier;
use commonware_macros::select;
use commonware_p2p::{Recipients, Sender as SenderTrait, simulated::SplitOrigin};
use commonware_runtime::{Clock as _, IoBuf, Runner as _, deterministic};
use commonware_utils::{
    FuzzRng, TryCollect as _,
    channel::oneshot,
    ordered::{Quorum as _, Set},
    sync::Mutex,
};
use futures::future::join_all;
use rand::RngExt as _;
use std::{fmt, sync::Arc, time::Duration};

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
/// before or after `P` has the proposal; every delay stays below the leader
/// timeout, so the crash comes before the others nullify the view.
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
    /// is in its documented range. The empty input's tape, one zero byte,
    /// crashes `L` at the longest stage delay with `P` unconfined (see the
    /// tests).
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
/// here as each engine builds its own, in the epoch the engines run.
pub(super) fn leaders(
    participants: &[PublicKey],
    term_length: TermLength,
) -> impl Fn(View) -> usize + use<> {
    let set: Set<PublicKey> = participants
        .iter()
        .cloned()
        .try_collect()
        .expect("public keys are unique");
    let elector = elector::Config::<Scheme>::build(round_robin(term_length), &set);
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
        impl SenderTrait<PublicKey = PublicKey> + use<M>,
        impl SenderTrait<PublicKey = PublicKey> + use<M>,
        impl SenderTrait<PublicKey = PublicKey> + use<M>,
        impl SenderTrait<PublicKey = PublicKey> + use<M>,
        impl SenderTrait<PublicKey = PublicKey> + use<M>,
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
    let controls = format!("{input:?} rollback={}", RollbackPlan::draw(&raw_bytes));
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

fn execute<B: Backend>(input: StatefulRollbackDbFuzzInput) -> RollbackReport {
    let plan = RollbackPlan::draw(&input.raw_bytes);
    let config = deterministic::Config::new().with_rng(FuzzRng::new(input.raw_bytes.clone()));
    // `L`'s engine may crash, so its syncs wait and the crash can land in one.
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    deterministic::Runner::new(config).start(|context| run::<B>(context, input, plan))
}

async fn run<B: Backend>(
    mut context: deterministic::Context,
    input: StatefulRollbackDbFuzzInput,
    plan: RollbackPlan,
) -> RollbackReport {
    let cluster = runner::setup::<B, Standard>(&mut context).await;
    let term_length = input.term_length;
    let elector = round_robin(term_length);
    let prune = input.prune.map(PruneControls::config);

    let target = target_view(&plan, term_length);
    let roles = Roles::new(
        leaders(&cluster.participants, term_length)(target),
        plan.peer,
    );
    let (partition, voted) = Partition::new(&cluster.participants, roles, target, term_length);

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();
    let mut nodes = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        let mut config = NodeConfig::new(elector.clone(), prune);
        config.rollback = partition.filter(index, roles, &plan);
        nodes.push(
            CorrectEngine::<B, Standard, _>::start(&context, &cluster, index, config, node.clone())
                .await,
        );
    }

    // Only heights past the target term count, so no run ends before its
    // rollback has played out.
    let waiters = runner::waiters(
        &context,
        &nodes,
        usize::from(input.required_heights),
        partition.last,
    );
    let outcome = {
        let run = async {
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
                nodes[roles.leader]
                    .restart(&context, &cluster, plan.down)
                    .await;
            }
            join_all(waiters).await;
        };
        select! {
            _ = context.sleep(RUN_TIMEOUT) => Outcome::Timeout,
            _ = run => Outcome::Suffix,
        }
    };

    let run = runner::measure(
        TARGET,
        outcome,
        &nodes,
        &observations,
        &cluster.genesis,
        prune,
    );
    #[cfg(test)]
    tests::record_elections(&cluster.participants, &observations, term_length);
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
    use crate::stateful::NAMESPACE;
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_codec::Encode as _;
    use commonware_consensus::simplex::types::{
        Certificate, Finalize, Notarize, Nullification, Nullify, Proposal,
    };
    use commonware_cryptography::{Hasher as _, Sha256};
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

    /// The input libFuzzer's empty input decodes to.
    fn empty() -> StatefulRollbackDbFuzzInput {
        StatefulRollbackDbFuzzInput::arbitrary(&mut Unstructured::new(&[]))
            .expect("the empty input decodes")
    }

    /// Runs `input`, which must measure, stage its rollback, see it
    /// superseded, and restart the leader exactly when the plan crashes it.
    fn rolled_back(input: StatefulRollbackDbFuzzInput) -> RollbackReport {
        let report = run_stateful_rollback_db(input);
        println!("{report}");
        assert!(report.measured(), "run measured nothing: {report}");
        assert!(
            report.sighting.superseded(),
            "rollback not superseded: {report}"
        );
        assert!(report.withheld > 0, "the filter withheld nothing: {report}");
        assert_eq!(
            report.run.counts.restarts,
            usize::from(report.plan.crash),
            "{report}"
        );
        assert_eq!(report.run.counts.correct_nodes, NUM_IDENTITIES as usize);
        report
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
    ) {
        let lookup = leaders(participants, term_length);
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

    #[test]
    fn the_empty_input_crashes_the_leader_late() {
        let input = empty();
        assert_eq!(input.database, DatabaseKind::Any);
        assert_eq!(input.required_heights, 1);
        assert_eq!(input.term_length, terms(1));
        assert_eq!(input.prune, Some(AGGRESSIVE_PRUNE));
        assert_eq!(input.raw_bytes, vec![0]);
        assert_eq!(
            RollbackPlan::draw(&input.raw_bytes),
            RollbackPlan {
                term_offset: MAX_TERM_OFFSET,
                peer: 0,
                confine_peer: false,
                crash: true,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[STAGE_DELAYS_MS.len() - 1]),
                down: Duration::ZERO,
            }
        );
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
    fn every_stage_delay_is_below_the_leader_timeout() {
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

    /// The lookup names the leader every engine elected, at every view a
    /// block was finalized in, for every term length, and every identity
    /// leads in some run.
    #[test]
    fn the_lookup_matches_the_engines() {
        let mut named = BTreeSet::new();
        for (length, seed) in [(1, 0u8), (2, 1), (3, 2), (4, 3)] {
            let report = run_stateful_rollback_db(input(DatabaseKind::Any, 6, length, None, seed));
            let elections = ELECTIONS
                .with(|cell| cell.borrow_mut().take())
                .expect("the run recorded its elections");
            assert!(elections.checked > 0, "{report}");
            assert!(
                elections.mismatched.is_empty(),
                "term length {length}: {:?}",
                elections.mismatched
            );
            named.extend(elections.named);
        }
        assert_eq!(named, (0..NUM_IDENTITIES as usize).collect());
    }

    /// One rollback over every adapter class, crashed and running leaders,
    /// confined and unconfined peers, and every term length.
    #[test]
    fn every_backend_rolls_back() {
        let seeds = [40u8, 24, 26, 9, 52, 39];
        let (mut crashed, mut confined) = (BTreeSet::new(), BTreeSet::new());
        for ((index, database), seed) in DatabaseKind::ALL.into_iter().enumerate().zip(seeds) {
            let report = rolled_back(input(
                database,
                3,
                1 + index as u32 % 4,
                Some(AGGRESSIVE_PRUNE),
                seed,
            ));
            match database {
                DatabaseKind::ImmutableCompact | DatabaseKind::KeylessCompact => {
                    assert_eq!(report.run.counts.fold_checks, None);
                }
                _ => assert!(
                    report
                        .run
                        .counts
                        .fold_checks
                        .is_some_and(|checks| checks > 0)
                ),
            }
            crashed.insert(report.plan.crash);
            confined.insert(report.plan.confine_peer);
        }
        assert_eq!(
            crashed.len(),
            2,
            "the seeds must crash and keep running a leader"
        );
        assert_eq!(
            confined.len(),
            2,
            "the seeds must confine and leave free a peer"
        );
    }

    /// I6: a replayed input measures identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_rollback_db(input(DatabaseKind::Current, 3, 2, None, 7));
        let second = run_stateful_rollback_db(input(DatabaseKind::Current, 3, 2, None, 7));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// The empty input and three fixed inputs measure what they are pinned
    /// to measure, and each stages its rollback and sees it superseded.
    #[test]
    fn fixed_inputs_measure_as_pinned() {
        let inputs = [
            empty(),
            input(
                DatabaseKind::Current,
                3,
                2,
                Some(PruneControls {
                    maintenance_interval: 2,
                    retained_marshal_blocks: 3,
                    retained_qmdb_blocks: 1,
                }),
                7,
            ),
            input(
                DatabaseKind::KeylessCompact,
                4,
                3,
                Some(AGGRESSIVE_PRUNE),
                5,
            ),
            input(DatabaseKind::ImmutableStandard, 2, 4, None, 17),
        ];
        let measured: Vec<String> = inputs
            .into_iter()
            .map(|input| {
                let report = rolled_back(input);
                format!(
                    "{} {} view={} leader={} peer={} withheld={}",
                    runner::pins::cluster(&report.run),
                    report.plan,
                    report.target,
                    report.roles.leader,
                    report.roles.peer,
                    report.withheld,
                )
            })
            .collect();
        runner::pins::assert_pinned(
            &measured,
            &[
                "suffix 4 7 0 18 14 24 8 0 0 1 {term_offset=4 peer=0 confine_peer=false \
                 leader=crash stage_delay_ms=200 down_ms=0} view=6 leader=2 peer=0 withheld=3",
                "suffix 4 11 0 27 20 37 0 0 0 1 {term_offset=2 peer=1 confine_peer=true \
                 leader=crash stage_delay_ms=50 down_ms=1000} view=5 leader=3 peer=1 withheld=4",
                "suffix 4 17 0 48 34 0 0 0 0 0 {term_offset=4 peer=0 confine_peer=true \
                 leader=runs stage_delay_ms=5 down_ms=750} view=13 leader=1 peer=0 withheld=5",
                "suffix 4 17 0 38 22 54 0 0 0 1 {term_offset=1 peer=2 confine_peer=false \
                 leader=crash stage_delay_ms=10 down_ms=1750} view=5 leader=2 peer=3 withheld=2",
            ],
        );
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
}
