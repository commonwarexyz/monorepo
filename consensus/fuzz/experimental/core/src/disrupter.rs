use crate::{
    EPOCH,
    block_relay::{self, Relay as BlockRelay},
    byzantine::Counting,
    reach,
    strategy::Strategy,
    types::Message,
};
use bytes::Bytes;
use commonware_codec::{Encode, Read, ReadExt};
use commonware_consensus::{
    Viewable,
    simplex::{
        scheme::Scheme,
        types::{Certificate, Finalize, Notarize, Nullify, Proposal, Vote},
    },
    types::{Epoch, Participant, Round, TermLength, View},
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, IoBuf, Spawner, spawn_cell};
use commonware_utils::{Array, FuzzRng, ordered::Quorum};
use rand::RngExt as _;
use rand_core::CryptoRng;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::{Future as _, poll_fn},
    sync::Arc,
    task::Poll,
    time::Duration,
};

/// Label the Disrupter's sends count under.
pub const ACTOR: &str = "disrupter";

const TIMEOUT: Duration = Duration::from_millis(100);
const LATEST_PROPOSALS_MIN_LEN: u64 = 10;
const LATEST_PROPOSALS_MAX_LEN: usize = 100;

/// Most views (or votes) the plan's bookkeeping keeps when no finalization
/// prunes it.
const PLAN_STATE_MAX_LEN: usize = 256;

/// Stream tag of a run's Disrupter plan ([`arm`]).
pub const PLAN_TAG: u8 = 0x8e;

/// Label each block the Disrupter proposed ([`Plan::lead`]) that honest
/// nodes notarized or finalized counts under ([`reach`]), once per block.
pub const LED_CERTIFIED: &str = "disrupter_led_certified";

/// Label each of those blocks counts under too when it was proposed for the
/// first view of a term that a nullification skipped to past the rest of the
/// term before ([`reach`]).
pub const LED_AFTER_TERM_SKIP: &str = "disrupter_led_after_term_skip";

/// Who gets the proposals of a view the Disrupter leads ([`Plan::lead`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Receivers {
    /// Each other participant gets each proposal with probability 1/2, drawn
    /// per proposal, so some get both, some one and some neither.
    #[default]
    Random,
    /// Every other participant gets every proposal.
    Both,
}

/// Builds and publishes the blocks a leading Disrupter proposes
/// ([`Plan::lead`]) in a stack whose applications fetch blocks somewhere
/// other than the fuzz block relay.
pub trait Publisher<N: Array>: Send + Sync {
    /// The digest of the genesis block, the parent of a proposal with no
    /// certified view below it.
    fn genesis(&self) -> Sha256Digest;

    /// Builds the block `leader` proposes for `round` on `parent`, a certified
    /// block of the given view, digest and height, distinct for each `seed`;
    /// publishes it to `recipients` and returns its digest. `None` when no
    /// valid block exists there.
    fn publish(
        &self,
        round: Round,
        leader: &N,
        parent: (View, Sha256Digest, u64),
        seed: u64,
        recipients: Recipients<N>,
    ) -> Option<Sha256Digest>;
}

/// What a run's Disrupter does besides what its strategy samples. The default
/// is the Disrupter of a run without a plan: active in its strategy's faulty
/// views, sending its strategy's messages, never leading or joining a quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Every view is faulty, whatever views the strategy samples.
    pub always_active: bool,
    /// Sends the strategy's messages: mutated proposals, random votes, floods
    /// and corrupted bytes.
    pub noise: bool,
    /// After each certificate it observes, proposes for the view honest nodes
    /// enter next valid blocks on the certified parent, as an honest leader
    /// builds them, with the run's term length ([`arm`]): one
    /// proposal, or two conflicting ones. The proposal is one only in a view
    /// the Disrupter leads; elsewhere it is one more vote.
    pub lead: bool,
    /// Who gets the proposals of [`Self::lead`].
    pub receivers: Receivers,
    /// Re-signs each honest vote it observes, unchanged, and sends it to a
    /// subset of the other participants it draws, so a quorum forms at some of
    /// them and not at the others.
    pub join: bool,
}

impl Plan {
    /// The Disrupter of a run without a plan.
    pub const STRATEGY_ONLY: Self = Self {
        always_active: false,
        noise: true,
        lead: false,
        receivers: Receivers::Random,
        join: false,
    };

    /// The plan of the run whose runtime tape is `bytes`, drawn from a stream
    /// of the tape (each byte XOR [`PLAN_TAG`]): always active in 1 of 3 runs,
    /// strategy messages in 3 of 4, leading in 3 of 4, every proposal to every
    /// participant in 1 of 4, joining quorums in 1 of 2.
    pub fn draw(bytes: &[u8]) -> Self {
        let mut stream = FuzzRng::new(bytes.iter().map(|byte| byte ^ PLAN_TAG).collect());
        Self {
            always_active: stream.random_ratio(1, 3),
            noise: stream.random_ratio(3, 4),
            lead: stream.random_ratio(3, 4),
            receivers: if stream.random_ratio(1, 4) {
                Receivers::Both
            } else {
                Receivers::Random
            },
            join: stream.random_ratio(1, 2),
        }
    }
}

impl Default for Plan {
    fn default() -> Self {
        Self::STRATEGY_ONLY
    }
}

thread_local! {
    /// Whether a forced plan ([`force`]) is in place, so runners' arms keep it.
    static FORCED: Cell<bool> = const { Cell::new(false) };
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run, and so builds every Disrupter, on the thread
    // that started it.
    static PLAN: Cell<Plan> = const { Cell::new(Plan::STRATEGY_ONLY) };
    /// The term length of the run whose plan is armed, which tells a leading
    /// Disrupter the view honest nodes enter after a nullification.
    static TERM_LENGTH: Cell<TermLength> = const { Cell::new(TermLength::ONE) };
}

/// Restores the plan of a run without one when dropped, unless it is the guard
/// of an arm inside a forced plan ([`force`]).
pub struct PlanGuard {
    restores: bool,
}

impl Drop for PlanGuard {
    fn drop(&mut self) {
        if self.restores {
            PLAN.set(Plan::STRATEGY_ONLY);
            FORCED.set(false);
            TERM_LENGTH.set(TermLength::ONE);
        }
    }
}

/// Puts `plan` in place until the returned guard drops, for tests and triage:
/// the arms of the runs inside keep it instead of drawing their own.
pub fn force(plan: Plan) -> PlanGuard {
    PLAN.set(plan);
    FORCED.set(true);
    PlanGuard { restores: true }
}

/// Arms the Disrupter plan of one run over its runtime tape `bytes`
/// ([`Plan::draw`]) until the returned guard drops: every Disrupter built on
/// this thread meanwhile follows it, in terms of `term_length` views (the
/// engines' effective term length). Empty bytes keep [`Plan::STRATEGY_ONLY`],
/// and a forced plan ([`force`]) stays in place. With [`crate::FUZZ_LOG_ENV`]
/// set it prints the plan.
pub fn arm(bytes: &[u8], term_length: TermLength) -> PlanGuard {
    TERM_LENGTH.set(term_length);
    if FORCED.get() {
        return PlanGuard { restores: false };
    }
    if !bytes.is_empty() {
        let plan = Plan::draw(bytes);
        PLAN.set(plan);
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("disrupter plan: {plan:?}");
        }
    }
    PlanGuard { restores: true }
}

/// The plan the Disrupters built on this thread follow.
pub fn plan() -> Plan {
    PLAN.get()
}

/// Poll one receive operation without waiting when the channel is empty.
async fn try_receive<R: Receiver>(receiver: &mut R) -> Option<commonware_p2p::Message<R::Name>> {
    let mut receive = std::pin::pin!(receiver.recv());
    poll_fn(|context| {
        Poll::Ready(match receive.as_mut().poll(context) {
            Poll::Ready(result) => result.ok(),
            Poll::Pending => None,
        })
    })
    .await
}

/// Byzantine actor that disrupts consensus by sending malformed/mutated messages.
pub struct Disrupter<
    E: Clock + Spawner + CryptoRng,
    S: Scheme<Sha256Digest>,
    St: Strategy + 'static,
> {
    context: ContextCell<E>,
    scheme: S,
    strategy: St,
    faulty_views: Option<Vec<View>>,
    /// Epoch stamped on every proposal/nullify this disrupter emits. Defaults to
    /// the harness-wide [`EPOCH`]; callers that run honest engines in a different
    /// epoch (e.g. the marshal liveness target) pass their epoch so the byzantine
    /// messages are admitted into the same consensus instance.
    epoch: Epoch,
    last_vote_view: u64,
    last_finalized_view: u64,
    last_nullified_view: u64,
    last_notarized_view: u64,
    latest_proposals: VecDeque<Proposal<Sha256Digest>>,
    block_relay: Option<Arc<BlockRelay<S::Name>>>,
    block_relay_tag: Option<u64>,
    /// Where it publishes its blocks when it has no block relay
    /// ([`Plan::lead`]).
    publisher: Option<Arc<dyn Publisher<S::Name>>>,
    plan: Plan,
    /// The term length of the run ([`arm`]), for [`Plan::lead`].
    term_length: TermLength,
    /// The payload of each certified view it observed, for [`Plan::lead`].
    certified: BTreeMap<u64, Sha256Digest>,
    /// The nullified views it observed, for [`Plan::lead`].
    nullified: BTreeSet<u64>,
    /// The height of the block of each certified view whose parent's height
    /// it knew (genesis, view 0, has height 0), for a [`Publisher`].
    heights: BTreeMap<u64, u64>,
    /// The views it proposed for ([`Plan::lead`]).
    led: BTreeSet<u64>,
    /// The (view, payload) of each block it proposed whose certificate it
    /// has not yet observed ([`LED_CERTIFIED`]).
    proposed: BTreeSet<(u64, Sha256Digest)>,
    /// The views it led that a nullification skipped to
    /// ([`LED_AFTER_TERM_SKIP`]).
    skipped_to: BTreeSet<u64>,
    /// The (kind, view, payload) of each vote it joined ([`Plan::join`]).
    joined: BTreeSet<(u8, u64, Sha256Digest)>,
}

impl<E: Clock + Spawner + CryptoRng, S: Scheme<Sha256Digest>, St: Strategy + 'static>
    Disrupter<E, S, St>
where
    <S::Certificate as Read>::Cfg: Default,
{
    pub fn new(context: E, scheme: S, strategy: St, required_containers: u64) -> Self {
        Self::new_with_epoch(
            context,
            scheme,
            strategy,
            required_containers,
            Epoch::new(EPOCH),
        )
    }

    /// Like [`Self::new`] but stamps emitted messages with `epoch` instead of the
    /// harness-wide [`EPOCH`].
    pub fn new_with_epoch(
        context: E,
        scheme: S,
        strategy: St,
        required_containers: u64,
        epoch: Epoch,
    ) -> Self {
        Self::new_with_epoch_and_relay(context, scheme, strategy, required_containers, epoch, None)
    }

    /// Like [`Self::new_with_epoch`] but also publishes generated mock blocks
    /// through the fuzz-local block relay.
    pub(crate) fn new_with_epoch_and_relay(
        context: E,
        scheme: S,
        strategy: St,
        required_containers: u64,
        epoch: Epoch,
        block_relay: Option<Arc<BlockRelay<S::Name>>>,
    ) -> Self {
        Self::new_with_epoch_relay_and_tag(
            context,
            scheme,
            strategy,
            required_containers,
            epoch,
            block_relay,
            None,
        )
    }

    /// Like [`Self::new_with_epoch_and_relay`] but tags generated block relay
    /// broadcasts as one half of a simulated twin identity.
    pub(crate) fn new_with_epoch_relay_and_tag(
        mut context: E,
        scheme: S,
        strategy: St,
        required_containers: u64,
        epoch: Epoch,
        block_relay: Option<Arc<BlockRelay<S::Name>>>,
        block_relay_tag: Option<u64>,
    ) -> Self {
        let faulty_views = strategy.disrupter_faults(required_containers, &mut context);
        Self {
            last_vote_view: 0,
            last_finalized_view: 0,
            last_nullified_view: 0,
            last_notarized_view: 0,
            latest_proposals: VecDeque::new(),
            context: ContextCell::new(context),
            scheme,
            strategy,
            faulty_views,
            epoch,
            block_relay,
            block_relay_tag,
            publisher: None,
            plan: plan(),
            term_length: TERM_LENGTH.get(),
            certified: BTreeMap::new(),
            nullified: BTreeSet::new(),
            heights: BTreeMap::new(),
            led: BTreeSet::new(),
            proposed: BTreeSet::new(),
            skipped_to: BTreeSet::new(),
            joined: BTreeSet::new(),
        }
    }

    /// Publishes the blocks it leads with through `publisher` when it has no
    /// block relay ([`Plan::lead`]).
    pub(crate) fn with_publisher(mut self, publisher: Option<Arc<dyn Publisher<S::Name>>>) -> Self {
        self.publisher = publisher;
        self
    }

    /// Moves every sampled faulty view `by` views later, so a Disrupter started
    /// after a target-state prefix draws its faults from the views that follow
    /// the release. Zero keeps the sample; a strategy without a sample (every
    /// view faulty) is unchanged.
    pub(crate) fn shift_faulty_views(mut self, by: u64) -> Self {
        if let Some(views) = self.faulty_views.as_mut() {
            for view in views.iter_mut() {
                *view = View::new(view.get().saturating_add(by));
            }
        }
        self
    }

    /// Re-stamp a (possibly strategy-mutated) proposal with this disrupter's
    /// epoch. `strategy.rs` hardcodes [`EPOCH`] when rebuilding rounds, so its
    /// output is normalized here before signing/sending.
    fn normalize_epoch(&self, proposal: Proposal<Sha256Digest>) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(self.epoch, proposal.view()),
            proposal.parent,
            proposal.payload,
        )
    }

    fn attach_mock_block(
        &mut self,
        proposal: Proposal<Sha256Digest>,
        recipients: Recipients<S::Name>,
    ) -> Proposal<Sha256Digest> {
        let proposal = self.normalize_epoch(proposal);
        let Some(block_relay) = &self.block_relay else {
            return proposal;
        };
        if self.strategy.preserves_proposal_payload() {
            return proposal;
        }
        let block_relay = block_relay.clone();
        let Some(sender) = self.me() else {
            return proposal;
        };
        let Some((proposal, contents)) =
            block_relay::genesis_backed_mock_block(&proposal, self.context.random::<u64>())
        else {
            return proposal;
        };
        self.publish(
            &block_relay,
            &sender,
            recipients,
            proposal.payload,
            contents,
        );
        proposal
    }

    /// This participant's key.
    fn me(&self) -> Option<S::Name> {
        let me = self.scheme.me().map(|m| m.index())?;
        self.scheme.participants().key(me).cloned()
    }

    /// Every other participant's key.
    fn others(&self) -> Vec<S::Name> {
        let me = self.scheme.me().map(|m| m.index());
        self.scheme
            .participants()
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(Participant::from_usize(*index)) != me)
            .map(|(_, key)| key.clone())
            .collect()
    }

    /// The participants of `others` that a fair coin picks, one coin each.
    fn some_of(&mut self, others: &[S::Name]) -> Vec<S::Name> {
        others
            .iter()
            .filter(|_| self.context.random_bool(0.5))
            .cloned()
            .collect()
    }

    /// Publishes a block's `contents` under `payload` to `recipients` through
    /// the block relay, tagged as this twin half when it is one.
    fn publish(
        &self,
        block_relay: &BlockRelay<S::Name>,
        sender: &S::Name,
        recipients: Recipients<S::Name>,
        payload: Sha256Digest,
        contents: Bytes,
    ) {
        match self.block_relay_tag {
            Some(tag) => {
                block_relay.broadcast_with_tag(sender, tag, recipients, (payload, contents))
            }
            None => block_relay.broadcast(sender, recipients, (payload, contents)),
        }
    }

    /// The payload of the genesis block: the publisher's, else the block
    /// relay's.
    fn genesis_payload(&self) -> Sha256Digest {
        self.publisher.as_ref().map_or_else(
            || block_relay::genesis_payload(self.epoch),
            |publisher| publisher.genesis(),
        )
    }

    /// The height of the block of `view`, a certified view or genesis.
    fn height_of(&self, view: u64) -> Option<u64> {
        if view == 0 {
            return Some(0);
        }
        self.heights.get(&view).copied()
    }

    /// Records the height of the block a certificate for `view` carries,
    /// whose parent is the block of `parent`.
    fn record_height(&mut self, view: u64, parent: u64) {
        if let Some(height) = self.height_of(parent) {
            self.heights.insert(view, height.saturating_add(1));
        }
    }

    /// The parent a proposal for `view` names, as honest nodes accept it:
    /// inside a term, the view before it if certified; at a term start, the
    /// highest view below it with a certificate this participant observed
    /// (or genesis) when every term between them has a nullification covering
    /// the rest of it from there.
    fn certified_parent(&self, view: u64) -> Option<(u64, Sha256Digest)> {
        let parent = view.checked_sub(1)?;
        if !View::new(view).is_term_start(self.term_length) {
            return self
                .certified
                .get(&parent)
                .map(|payload| (parent, *payload));
        }
        let (parent, payload) = match self.certified.range(..view).next_back() {
            Some((parent, payload)) => (*parent, *payload),
            None => (0, self.genesis_payload()),
        };
        // Nothing below a finalized view counts.
        if parent < self.last_finalized_view {
            return None;
        }
        let mut cursor = View::new(parent).next();
        while cursor.get() < view {
            let covering = cursor.covering_range(self.term_length);
            let covered = self
                .nullified
                .range(covering.start().get()..=covering.end().get())
                .next()
                .is_some();
            if !covered {
                return None;
            }
            cursor = cursor.next_term_start(self.term_length);
        }
        Some((parent, payload))
    }

    /// Forgets the plan's bookkeeping below `view`, which is finalized, and
    /// keeps each record at most [`PLAN_STATE_MAX_LEN`] long.
    fn prune_plan_state(&mut self, finalized: Option<u64>) {
        if let Some(view) = finalized {
            self.certified = self.certified.split_off(&view);
            self.nullified = self.nullified.split_off(&view);
            self.heights = self.heights.split_off(&view);
            self.led = self.led.split_off(&view);
            self.skipped_to = self.skipped_to.split_off(&view);
            self.proposed.retain(|(proposed, _)| *proposed >= view);
            self.joined.retain(|(_, voted, _)| *voted >= view);
        }
        while self.certified.len() > PLAN_STATE_MAX_LEN {
            self.certified.pop_first();
        }
        while self.nullified.len() > PLAN_STATE_MAX_LEN {
            self.nullified.pop_first();
        }
        while self.heights.len() > PLAN_STATE_MAX_LEN {
            self.heights.pop_first();
        }
        while self.led.len() > PLAN_STATE_MAX_LEN {
            self.led.pop_first();
        }
        while self.proposed.len() > PLAN_STATE_MAX_LEN {
            self.proposed.pop_first();
        }
        while self.skipped_to.len() > PLAN_STATE_MAX_LEN {
            self.skipped_to.pop_first();
        }
        while self.joined.len() > PLAN_STATE_MAX_LEN {
            self.joined.pop_first();
        }
    }

    /// Counts a certified block it proposed ([`LED_CERTIFIED`],
    /// [`LED_AFTER_TERM_SKIP`]), once per block.
    fn record_led(&mut self, view: u64, payload: Sha256Digest) {
        if self.proposed.remove(&(view, payload)) {
            reach::record(LED_CERTIFIED);
            if self.skipped_to.contains(&view) {
                reach::record(LED_AFTER_TERM_SKIP);
            }
        }
    }

    /// The view honest nodes enter on a certificate for `view`: the next one,
    /// or on a nullification (`nullified`) the first view of the next term.
    fn entered_view(&self, view: u64, nullified: bool) -> u64 {
        if nullified {
            View::new(view).next_term_start(self.term_length).get()
        } else {
            view.saturating_add(1)
        }
    }

    /// Proposes for `next`, the view honest nodes enter on the certificate it
    /// just observed, valid blocks on the certified parent ([`Plan::lead`]):
    /// one proposal or, in 3 of 4 views (every view with
    /// [`Receivers::Both`]), two conflicting ones, each with its block
    /// published to its receivers or to everyone. `skipped` says a
    /// nullification skipped to `next` past the rest of its term. A view it
    /// cannot lead yet (its parent or the parent's height unknown) is tried
    /// again on a later certificate; one it led is not.
    fn lead_at(&mut self, sender: &mut impl Sender<Name = S::Name>, next: u64, skipped: bool) {
        if !self.plan.lead || !self.is_faulty_view(next) || self.led.contains(&next) {
            return;
        }
        let block_relay = self.block_relay.clone();
        let publisher = self.publisher.clone();
        if block_relay.is_none() && publisher.is_none() {
            return;
        }
        let Some(me) = self.me() else {
            return;
        };
        let Some((parent, parent_payload)) = self.certified_parent(next) else {
            return;
        };
        // A publisher builds on the parent's height, so it needs to know it.
        let Some(parent_height) = self.height_of(parent).or(publisher.is_none().then_some(0))
        else {
            return;
        };
        self.led.insert(next);
        if skipped {
            self.skipped_to.insert(next);
        }
        let round = Round::new(self.epoch, View::new(next));
        let others = self.others();
        let both = self.plan.receivers == Receivers::Both;
        let proposals = if both || self.context.random_ratio(3, 4) {
            2
        } else {
            1
        };
        for _ in 0..proposals {
            let receivers = if both {
                others.clone()
            } else {
                self.some_of(&others)
            };
            if receivers.is_empty() {
                continue;
            }
            let seed = self.context.random::<u64>();
            let published = if self.context.random_bool(0.5) {
                Recipients::All
            } else {
                Recipients::Some(receivers.clone())
            };
            let payload = if let Some(block_relay) = &block_relay {
                let (payload, contents) = block_relay::mock_block(round, parent_payload, seed);
                self.publish(block_relay, &me, published, payload, contents);
                payload
            } else if let Some(publisher) = &publisher {
                let parent = (View::new(parent), parent_payload, parent_height);
                let Some(payload) = publisher.publish(round, &me, parent, seed, published) else {
                    continue;
                };
                payload
            } else {
                continue;
            };
            self.proposed.insert((next, payload));
            let proposal = Proposal::new(round, View::new(parent), payload);
            if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                let message = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                let _ = sender.send(Recipients::Some(receivers), message, true);
            }
        }
    }

    /// Re-signs `vote`, an honest vote it observed, unchanged and sends it to
    /// a subset of the other participants it draws ([`Plan::join`]), once per
    /// vote kind, view and payload.
    fn join_vote(
        &mut self,
        sender: &mut impl Sender<Name = S::Name>,
        vote: &Vote<S, Sha256Digest>,
    ) {
        let key = match vote {
            Vote::Notarize(notarize) => (0, notarize.view().get(), notarize.proposal.payload),
            Vote::Finalize(finalize) => (1, finalize.view().get(), finalize.proposal.payload),
            Vote::Nullify(nullify) => (2, nullify.view().get(), Sha256Digest::from([0; 32])),
        };
        if !self.joined.insert(key) {
            return;
        }
        let others = self.others();
        let receivers = self.some_of(&others);
        if receivers.is_empty() {
            return;
        }
        let message = match vote {
            Vote::Notarize(notarize) => Notarize::sign(&self.scheme, notarize.proposal.clone())
                .map(|vote| Vote::<S, Sha256Digest>::Notarize(vote).encode()),
            Vote::Finalize(finalize) => Finalize::sign(&self.scheme, finalize.proposal.clone())
                .map(|vote| Vote::<S, Sha256Digest>::Finalize(vote).encode()),
            Vote::Nullify(nullify) => {
                Nullify::<S>::sign::<Sha256Digest>(&self.scheme, nullify.round)
                    .map(|vote| Vote::<S, Sha256Digest>::Nullify(vote).encode())
            }
        };
        if let Some(message) = message {
            let _ = sender.send(Recipients::Some(receivers), message, true);
        }
    }

    fn message(&mut self) -> Message {
        match (self.context.random::<u8>()) % 4 {
            0 => Message::Notarize,
            1 => Message::Finalize,
            2 => Message::Nullify,
            _ => Message::Random,
        }
    }

    fn prune_latest_proposals(&mut self) {
        let active_range_size = self
            .last_notarized_view
            .max(self.last_vote_view)
            .saturating_sub(self.last_finalized_view)
            .saturating_add(1);

        let keep_count = (active_range_size.max(LATEST_PROPOSALS_MIN_LEN))
            .min(LATEST_PROPOSALS_MAX_LEN as u64) as usize;

        while self.latest_proposals.len() > keep_count {
            self.latest_proposals.pop_front();
        }
    }

    fn current_view(&self) -> u64 {
        self.last_vote_view
            .max(self.last_notarized_view)
            .max(self.last_finalized_view)
            .max(self.last_nullified_view)
    }

    fn is_faulty_view(&self, view: u64) -> bool {
        self.plan.always_active
            || self
                .faulty_views
                .as_ref()
                .is_none_or(|views| views.iter().any(|faulty| faulty.get() == view))
    }

    fn get_proposal(&mut self) -> Proposal<Sha256Digest> {
        let proposals_len = self.latest_proposals.len();
        let payload_source = self
            .strategy
            .repeated_proposal_index(self.context.as_mut(), proposals_len)
            .and_then(|idx| self.latest_proposals.get(idx).cloned())
            .unwrap_or_else(|| {
                self.strategy.random_proposal(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                )
            });

        let view = self.strategy.random_view_for_proposal(
            self.context.as_mut(),
            self.last_vote_view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );

        let parent_view = self.strategy.random_parent_view(
            self.context.as_mut(),
            view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );

        let proposal = Proposal::new(
            Round::new(self.epoch, View::new(view)),
            View::new(parent_view),
            payload_source.payload,
        );

        self.prune_latest_proposals();
        proposal
    }

    fn mutate_bytes(&mut self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return vec![0];
        }

        let mut result = input.to_vec();
        let pos = self.context.random_range(0..result.len());

        match (self.context.random::<u8>()) % 5 {
            0 => result[pos] = result[pos].wrapping_add(1),
            1 => result[pos] = result[pos].wrapping_sub(1),
            2 => result[pos] ^= 0xFF,
            3 => result[pos] = 0,
            _ => result[pos] = 0xFF,
        }

        result
    }

    pub fn start(
        mut self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) -> Handle<()> {
        let (vote_sender, vote_receiver) = vote_network;
        let (certificate_sender, certificate_receiver) = certificate_network;
        let (resolver_sender, resolver_receiver) = resolver_network;
        spawn_cell!(
            self.context,
            self.run(
                (Counting::new(vote_sender, ACTOR), vote_receiver),
                (
                    Counting::new(certificate_sender, ACTOR),
                    certificate_receiver
                ),
                (Counting::new(resolver_sender, ACTOR), resolver_receiver),
            )
        )
    }

    async fn run(
        mut self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) {
        let (mut vote_sender, mut vote_receiver) = vote_network;
        let (mut cert_sender, mut cert_receiver) = certificate_network;
        let (mut resolver_sender, mut resolver_receiver) = resolver_network;

        loop {
            // Emit a sampled proactive vote action.
            let action = if self.plan.noise {
                Some(self.context.random::<u8>() % 7)
            } else {
                None
            };
            match action {
                None => {}
                Some(0) => self.send_random_vote(&mut vote_sender).await,
                Some(1) => self.send_proposal_vote(&mut vote_sender).await,
                Some(2) => {
                    // Equivocation style: send multiple different proposals
                    self.send_proposal_vote(&mut vote_sender).await;
                    self.send_proposal_vote(&mut vote_sender).await;
                }
                Some(3 | 4) => self.send_random_vote(&mut vote_sender).await,
                Some(5) => {
                    // flood random victim
                    self.flood_victim(&mut vote_sender).await;
                }
                Some(_) => {
                    // Burst multiple vote actions.
                    self.send_proposal_vote(&mut vote_sender).await;
                    self.send_random_vote(&mut vote_sender).await;
                    self.send_random_vote(&mut vote_sender).await;
                }
            }

            let mut received = false;
            loop {
                let mut pass_received = false;
                if let Some((_, message)) = try_receive(&mut vote_receiver).await {
                    self.handle_vote(&mut vote_sender, message.into()).await;
                    pass_received = true;
                }
                if let Some((_, message)) = try_receive(&mut cert_receiver).await {
                    self.handle_certificate(&mut vote_sender, &mut cert_sender, message.into())
                        .await;
                    pass_received = true;
                }
                if let Some((_, message)) = try_receive(&mut resolver_receiver).await {
                    self.handle_resolver(&mut resolver_sender, message.into())
                        .await;
                    pass_received = true;
                }
                if !pass_received {
                    break;
                }
                received = true;
            }

            if !received {
                // Keep non-finalizing configurations from spinning at one simulated timestamp.
                self.context.sleep(TIMEOUT).await;
            }
        }
    }

    async fn handle_vote(&mut self, sender: &mut impl Sender<Name = S::Name>, msg: Vec<u8>) {
        let msg = IoBuf::from(msg);
        let Ok(vote) = Vote::<S, Sha256Digest>::read(&mut msg.clone()) else {
            return;
        };

        // Update the state for effective fuzzing
        self.last_vote_view = self.last_vote_view.max(vote.view().get());
        if let Vote::Notarize(notarize) = &vote {
            self.latest_proposals.push_back(notarize.proposal.clone());
        }

        if !self.is_faulty_view(self.last_vote_view) {
            return;
        }
        if self.plan.join {
            self.join_vote(sender, &vote);
        }
        if !self.plan.noise {
            return;
        }

        // Optionally send mutated vote
        if self.strategy.emit_byte_corruption() && self.context.random_bool(0.5) {
            let mutated = self.mutate_bytes(msg.as_ref());
            let _ = sender.send(Recipients::All, mutated, true);
        }
        match vote {
            Vote::Notarize(notarize) => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &notarize.proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let proposal = self.attach_mock_block(proposal, Recipients::All);
                if let Some(v) = Notarize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Notarize(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
            Vote::Finalize(finalize) => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &finalize.proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let proposal = self.attach_mock_block(proposal, Recipients::All);
                if let Some(v) = Finalize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Finalize(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
            Vote::Nullify(_) => {
                let v = self.strategy.mutate_nullify_view(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let round = Round::new(self.epoch, View::new(v));
                if let Some(v) = Nullify::<S>::sign::<Sha256Digest>(&self.scheme, round) {
                    let msg = Vote::<S, Sha256Digest>::Nullify(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
        }
    }

    async fn handle_certificate(
        &mut self,
        vote_sender: &mut impl Sender<Name = S::Name>,
        sender: &mut impl Sender,
        msg: Vec<u8>,
    ) {
        let msg = IoBuf::from(msg);
        let cfg = self.scheme.certificate_codec_config();
        let Ok(cert) = Certificate::<S, Sha256Digest>::read_cfg(&mut msg.clone(), &cfg) else {
            return;
        };

        let (view, nullified, finalized) = match cert {
            Certificate::Notarization(n) => {
                let view = n.view().get();
                self.last_notarized_view = self.last_notarized_view.max(view);
                self.certified.insert(view, n.proposal.payload);
                self.record_height(view, n.proposal.parent.get());
                self.record_led(view, n.proposal.payload);
                (view, false, None)
            }
            Certificate::Nullification(n) => {
                let view = n.view().get();
                self.last_nullified_view = self.last_nullified_view.max(view);
                self.nullified.insert(view);
                (view, true, None)
            }
            Certificate::Finalization(f) => {
                let view = f.view().get();
                self.last_finalized_view = self.last_finalized_view.max(view);
                self.certified.insert(view, f.proposal.payload);
                self.record_height(view, f.proposal.parent.get());
                self.record_led(view, f.proposal.payload);
                (view, false, Some(self.last_finalized_view))
            }
        };
        self.prune_plan_state(finalized);
        let next = self.entered_view(view, nullified);
        self.lead_at(vote_sender, next, next > view.saturating_add(1));

        if !self.plan.noise || !self.is_faulty_view(view) {
            return;
        }

        // Optionally send mutated certificate
        if self.strategy.emit_byte_corruption() && self.context.random_bool(0.5) {
            let cert = self
                .strategy
                .mutate_certificate_bytes(self.context.as_mut(), msg.as_ref());
            let _ = sender.send(Recipients::All, cert, true);
        }
    }

    async fn handle_resolver(&mut self, sender: &mut impl Sender, msg: Vec<u8>) {
        if !self.plan.noise || !self.is_faulty_view(self.current_view()) {
            return;
        }
        // Optionally send malformed resolver data
        if self.strategy.emit_byte_corruption() && self.context.random_bool(0.5) {
            let mutated = self
                .strategy
                .mutate_resolver_bytes(self.context.as_mut(), &msg);
            let _ = sender.send(Recipients::All, IoBuf::from(mutated), true);
        }
    }

    async fn flood_victim(&mut self, sender: &mut impl Sender<Name = S::Name>) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let Some(me) = self.scheme.me().map(|m| m.index()) else {
            return;
        };

        let participants: Vec<_> = self
            .scheme
            .participants()
            .iter()
            .enumerate()
            .filter(|(idx, _)| Participant::from_usize(*idx) != me)
            .map(|(_, pk)| pk.clone())
            .collect();

        if participants.is_empty() {
            return;
        }

        let idx = self.context.random_range(0..participants.len());
        let victim = participants[idx].clone();

        // Send 10 messages to victim
        for _ in 0..10 {
            let proposal = self.get_proposal();
            let proposal = self.strategy.mutate_proposal(
                self.context.as_mut(),
                &proposal,
                self.last_vote_view,
                self.last_finalized_view,
                self.last_notarized_view,
                self.last_nullified_view,
            );
            let proposal = self.attach_mock_block(proposal, Recipients::One(victim.clone()));
            if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                let message = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                let _ = sender.send(Recipients::One(victim.clone()), message, true);
            }
        }
    }

    async fn send_proposal_vote(&mut self, sender: &mut impl Sender) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let proposal = self.get_proposal();
        let proposal = self.strategy.mutate_proposal(
            self.context.as_mut(),
            &proposal,
            self.last_vote_view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );
        let proposal = self.attach_mock_block(proposal, Recipients::All);
        if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
            let message = Vote::<S, Sha256Digest>::Notarize(vote).encode();
            let _ = sender.send(Recipients::All, message, true);
        }
    }

    async fn send_random_vote(&mut self, sender: &mut impl Sender<Name = S::Name>) {
        self.send_random_vote_to(sender, Recipients::All).await;
    }

    async fn send_random_vote_to(
        &mut self,
        sender: &mut impl Sender<Name = S::Name>,
        recipients: Recipients<S::Name>,
    ) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let proposal = self.get_proposal();

        match self.message() {
            Message::Notarize => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let proposal = self.attach_mock_block(proposal, recipients.clone());
                if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Finalize => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let proposal = self.attach_mock_block(proposal, recipients.clone());
                if let Some(vote) = Finalize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Finalize(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Nullify => {
                let view = self.strategy.mutate_nullify_view(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let round = Round::new(self.epoch, View::new(view));
                if let Some(vote) = Nullify::<S>::sign::<Sha256Digest>(&self.scheme, round) {
                    let msg = Vote::<S, Sha256Digest>::Nullify(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Random => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let proposal = self.attach_mock_block(proposal, recipients.clone());
                if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                    let message = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                    let _ = sender.send(recipients, message, true);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex_certificate_mock as cert_mock,
        strategy::{HeaderMutation, HeaderScope, SmallScope, SplitHeader},
    };
    use commonware_runtime::{Runner as _, Supervisor as _};

    #[test]
    fn plans_take_every_value_and_unarmed_runs_keep_the_strategy_only_plan() {
        assert_eq!(plan(), Plan::STRATEGY_ONLY);
        {
            let _guard = arm(&[], TermLength::ONE);
            assert_eq!(plan(), Plan::STRATEGY_ONLY);
        }
        let plans: Vec<_> = (0..=u8::MAX)
            .map(|seed| Plan::draw(&[seed, seed.wrapping_mul(31), 7, seed ^ 0x55]))
            .collect();
        for value in [false, true] {
            assert!(plans.iter().any(|plan| plan.always_active == value));
            assert!(plans.iter().any(|plan| plan.noise == value));
            assert!(plans.iter().any(|plan| plan.lead == value));
            assert!(plans.iter().any(|plan| plan.join == value));
        }
        for receivers in [Receivers::Random, Receivers::Both] {
            assert!(plans.iter().any(|plan| plan.receivers == receivers));
        }
        {
            let _guard = arm(&[3, 93, 7, 86], TermLength::ONE);
            assert_eq!(plan(), Plan::draw(&[3, 93, 7, 86]));
        }
        assert_eq!(plan(), Plan::STRATEGY_ONLY);
        {
            let forced = Plan {
                always_active: true,
                noise: false,
                lead: true,
                receivers: Receivers::Both,
                join: true,
            };
            let _forced = force(forced);
            {
                let _inner = arm(&[1, 2, 3], TermLength::ONE);
                assert_eq!(plan(), forced);
            }
            assert_eq!(plan(), forced);
        }
        assert_eq!(plan(), Plan::STRATEGY_ONLY);
    }

    #[test]
    fn a_proposal_names_the_highest_certified_view_across_nullified_ones() {
        let executor = commonware_runtime::deterministic::Runner::seeded(17);
        executor.start(|mut context| async move {
            let schemes = cert_mock::fixture(&mut context, b"disrupter_parent", 4).schemes;
            let mut disrupter = Disrupter::new_with_epoch_and_relay(
                context.child("parent"),
                schemes[0].clone(),
                SmallScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                None,
            );
            let genesis = block_relay::genesis_payload(Epoch::new(EPOCH));
            assert_eq!(disrupter.certified_parent(0), None);
            assert_eq!(disrupter.certified_parent(1), Some((0, genesis)));
            // View 1 is neither certified nor nullified.
            assert_eq!(disrupter.certified_parent(2), None);
            disrupter.nullified.insert(1);
            assert_eq!(disrupter.certified_parent(2), Some((0, genesis)));
            let payload = Sha256Digest::from([5u8; 32]);
            disrupter.certified.insert(2, payload);
            disrupter.nullified.extend([3, 4]);
            assert_eq!(disrupter.certified_parent(5), Some((2, payload)));
            assert_eq!(disrupter.certified_parent(3), Some((2, payload)));
            // A gap above the certified view.
            assert_eq!(disrupter.certified_parent(7), None);
            // Nothing below a finalized view counts.
            disrupter.last_finalized_view = 4;
            disrupter.certified.remove(&2);
            assert_eq!(disrupter.certified_parent(5), None);
        });
    }

    #[test]
    fn a_nullification_skips_to_the_next_term_and_covers_the_rest_of_its_own() {
        let term_length = TermLength::new(std::num::NonZeroU32::new(5).unwrap());
        // The run's arm hands every Disrupter built under it the term length.
        let _guard = arm(&[], term_length);
        let executor = commonware_runtime::deterministic::Runner::seeded(17);
        executor.start(|mut context| async move {
            let schemes = cert_mock::fixture(&mut context, b"disrupter_term", 4).schemes;
            let mut disrupter = Disrupter::new_with_epoch_and_relay(
                context.child("term"),
                schemes[0].clone(),
                SmallScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                None,
            );
            assert_eq!(disrupter.term_length, term_length);
            let genesis = block_relay::genesis_payload(Epoch::new(EPOCH));
            let payload = Sha256Digest::from([5u8; 32]);
            disrupter.certified.insert(1, payload);
            // Inside a term a proposal names the view before it.
            assert_eq!(disrupter.entered_view(1, false), 2);
            assert_eq!(disrupter.certified_parent(2), Some((1, payload)));
            assert_eq!(disrupter.certified_parent(3), None);
            // One nullification at view 2 moves honest nodes to view 6 and
            // covers views 3 to 5.
            assert_eq!(disrupter.certified_parent(6), None);
            disrupter.nullified.insert(2);
            assert_eq!(disrupter.entered_view(2, true), 6);
            assert_eq!(disrupter.certified_parent(6), Some((1, payload)));
            // A nullification covers only the rest of its own term.
            assert_eq!(disrupter.certified_parent(11), None);
            disrupter.nullified.insert(9);
            assert_eq!(disrupter.certified_parent(11), None);
            disrupter.nullified.insert(6);
            assert_eq!(disrupter.certified_parent(11), Some((1, payload)));
            // A term with no certificate and no nullification at its start.
            disrupter.certified.clear();
            disrupter.nullified = [3].into();
            assert_eq!(disrupter.certified_parent(6), None);
            disrupter.nullified = [1].into();
            assert_eq!(disrupter.certified_parent(6), Some((0, genesis)));
        });
    }

    /// A publisher that publishes nothing, with its own genesis block.
    struct Genesis(Sha256Digest);

    impl<N: Array> Publisher<N> for Genesis {
        fn genesis(&self) -> Sha256Digest {
            self.0
        }

        fn publish(
            &self,
            _round: Round,
            _leader: &N,
            _parent: (View, Sha256Digest, u64),
            _seed: u64,
            _recipients: Recipients<N>,
        ) -> Option<Sha256Digest> {
            None
        }
    }

    #[test]
    fn a_publisher_gives_the_genesis_parent_and_certificates_give_heights() {
        let executor = commonware_runtime::deterministic::Runner::seeded(17);
        executor.start(|mut context| async move {
            let schemes = cert_mock::fixture(&mut context, b"disrupter_heights", 4).schemes;
            let genesis = Sha256Digest::from([9u8; 32]);
            let mut disrupter = Disrupter::new_with_epoch_and_relay(
                context.child("heights"),
                schemes[0].clone(),
                SmallScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                None,
            )
            .with_publisher(Some(Arc::new(Genesis(genesis))));
            assert_eq!(disrupter.certified_parent(1), Some((0, genesis)));
            assert_eq!(disrupter.height_of(0), Some(0));
            // A certificate on genesis is at height 1, one on it at height 2.
            disrupter.record_height(1, 0);
            disrupter.record_height(3, 1);
            assert_eq!(disrupter.height_of(1), Some(1));
            assert_eq!(disrupter.height_of(3), Some(2));
            // A certificate whose parent's height it does not know has none.
            disrupter.record_height(6, 5);
            assert_eq!(disrupter.height_of(6), None);
            // Finalization prunes the heights below it with the rest.
            disrupter.prune_plan_state(Some(3));
            assert_eq!(disrupter.height_of(1), None);
            assert_eq!(disrupter.height_of(3), Some(2));
        });
    }

    /// A publisher that records the view of every block it publishes.
    struct Recording(Arc<commonware_utils::sync::Mutex<Vec<u64>>>);

    impl<N: Array> Publisher<N> for Recording {
        fn genesis(&self) -> Sha256Digest {
            Sha256Digest::from([9u8; 32])
        }

        fn publish(
            &self,
            round: Round,
            _leader: &N,
            _parent: (View, Sha256Digest, u64),
            seed: u64,
            _recipients: Recipients<N>,
        ) -> Option<Sha256Digest> {
            self.0.lock().push(round.view().get());
            Some(Sha256Digest::from([seed as u8; 32]))
        }
    }

    /// A certificate that arrives before its parent's leaves the next view
    /// unled (the parent's height is unknown); the same certificate again,
    /// once the parent's arrived, leads it.
    #[test]
    fn a_view_whose_parent_height_arrives_late_is_led_on_a_later_certificate() {
        let executor = commonware_runtime::deterministic::Runner::seeded(17);
        executor.start(|mut context| async move {
            let fixture = cert_mock::fixture(&mut context, b"disrupter_late_height", 4);
            let oracle = crate::start_network::<crate::simplex::SimplexCertificateMock>(
                &context,
                &fixture.participants,
            )
            .await;
            let (mut sender, _receiver) = oracle
                .control(fixture.participants[0].clone())
                .register(
                    0,
                    commonware_runtime::Quota::per_second(commonware_utils::NZU32!(1_024)),
                )
                .await
                .unwrap();
            let _plan = force(Plan {
                always_active: true,
                noise: false,
                lead: true,
                receivers: Receivers::Both,
                join: false,
            });
            let published = Arc::new(commonware_utils::sync::Mutex::new(Vec::new()));
            let mut disrupter = Disrupter::new_with_epoch_and_relay(
                context.child("late_height"),
                fixture.schemes[0].clone(),
                SmallScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                None,
            )
            .with_publisher(Some(Arc::new(Recording(published.clone()))));
            // The certificate for view 2 on view 1 arrives first.
            disrupter.certified.insert(2, Sha256Digest::from([2u8; 32]));
            disrupter.record_height(2, 1);
            disrupter.lead_at(&mut sender, 3, false);
            assert!(published.lock().is_empty());
            // Then view 1's certificate, on genesis, and view 2's again.
            disrupter.certified.insert(1, Sha256Digest::from([1u8; 32]));
            disrupter.record_height(1, 0);
            disrupter.lead_at(&mut sender, 2, false);
            disrupter.record_height(2, 1);
            disrupter.lead_at(&mut sender, 3, false);
            assert!(published.lock().contains(&3));
            // A view it led is not led again.
            let led = published.lock().len();
            disrupter.lead_at(&mut sender, 3, false);
            assert_eq!(published.lock().len(), led);
        });
    }

    fn genesis_parent_proposal(payload: Sha256Digest) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(EPOCH), View::new(1)),
            View::new(0),
            payload,
        )
    }

    #[test]
    fn attach_mock_block_preserves_header_strategy_payloads() {
        let executor = commonware_runtime::deterministic::Runner::seeded(17);
        executor.start(|mut context| async move {
            let schemes = cert_mock::fixture(&mut context, b"disrupter_attach", 4).schemes;
            let payload = Sha256Digest::from([7u8; 32]);
            let proposal = genesis_parent_proposal(payload);

            let relay = Arc::new(BlockRelay::new());
            let mut header = Disrupter::new_with_epoch_and_relay(
                context.child("header"),
                schemes[0].clone(),
                HeaderScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                    mutation: HeaderMutation::PreviousParent,
                },
                1,
                Epoch::new(EPOCH),
                Some(relay.clone()),
            );
            let attached = header.attach_mock_block(proposal.clone(), Recipients::All);
            assert_eq!(attached.payload, payload);

            let mut split = Disrupter::new_with_epoch_and_relay(
                context.child("split"),
                schemes[0].clone(),
                SplitHeader {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                Some(relay.clone()),
            );
            let attached = split.attach_mock_block(proposal.clone(), Recipients::All);
            assert_eq!(attached.payload, payload);

            let mut small = Disrupter::new_with_epoch_and_relay(
                context.child("small"),
                schemes[0].clone(),
                SmallScope {
                    fault_rounds: 1,
                    fault_rounds_bound: 1,
                },
                1,
                Epoch::new(EPOCH),
                Some(relay),
            );
            let attached = small.attach_mock_block(proposal, Recipients::All);
            assert_ne!(attached.payload, payload);
        });
    }
}
