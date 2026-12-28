use crate::reach;
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    Automaton as Au, CertifiableAutomaton as CAu, Handoff, Relay as Re,
    simplex::{
        Plan,
        mocks::{
            application::{self, Certifier},
            relay as mock_relay,
        },
        types::{Context, Proposal},
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Hasher, Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::select_loop;
use commonware_p2p::Recipients;
use commonware_runtime::{Clock, ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{
    Array, FuzzRng,
    channel::{
        fallible::{FallibleExt, OneshotExt},
        mpsc, oneshot,
    },
    sync::Mutex,
};
use rand::{Rng, RngExt as _};
use rand_distr::{Distribution, Normal};
use std::{
    collections::{BTreeMap, HashMap, HashSet, btree_map::Entry},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tracing::{debug, error, warn};

pub const RELAY_TAG_TWIN_PRIMARY: u64 = 1;
pub const RELAY_TAG_TWIN_SECONDARY: u64 = 2;

/// Label an honest node's `Vote` answer to a handoff request counts under: a
/// pipelined vote at a term start whose parent is uncertified. The twin halves,
/// which share the compromised identity, count nothing.
pub const HANDOFF_VOTE: &str = "handoff_vote";
/// Label an honest node's `Stage` answer to a handoff request counts under.
pub const HANDOFF_STAGE: &str = "handoff_stage";
/// Label an honest node's second handoff request for one view counts under:
/// the engine asks again after the candidate's parent was replaced.
pub const SECOND_PREPARE: &str = "second_prepare";

/// Mixed into every byte of a run's tape for its per-request handoff stream
/// ([`arm_per_request`]).
pub const PER_REQUEST_TAG: u8 = 0x8b;

/// The handoff answers of a run armed by [`arm_per_request`].
struct PerRequest {
    /// The stream every application of the run draws its answers from, in
    /// request order.
    stream: FuzzRng,
    /// The requests answered with `Vote`: the answering application's
    /// identity, the view of the request and the candidate it built.
    votes: HashSet<(Vec<u8>, u64, Sha256Digest)>,
}

thread_local! {
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run on the thread that started it.
    static PER_REQUEST: std::cell::RefCell<Option<PerRequest>> =
        const { std::cell::RefCell::new(None) };
}

/// Disarms the per-request handoff answers of a run when dropped.
pub struct PerRequestGuard(());

impl Drop for PerRequestGuard {
    fn drop(&mut self) {
        PER_REQUEST.with(|armed| armed.borrow_mut().take());
    }
}

/// Arms per-request handoff answers for one run over the runtime tape `tape`,
/// for one tape in four: while the returned guard lives, every application
/// answers each handoff request with a decision drawn uniformly from `Wait`,
/// `Stage` and `Vote`, so nodes differ and one node changes its answer between
/// views and between the two requests of one view. The draws come from one
/// stream of the tape (each byte XOR [`PER_REQUEST_TAG`]) that every
/// application shares, in request order, after the arming draw. Returns `None`,
/// and leaves each application's own decision in force, for an empty tape
/// and for the other three tapes in four.
pub fn arm_per_request(tape: &[u8]) -> Option<PerRequestGuard> {
    arm_per_request_with(tape, false)
}

/// [`arm_per_request`] for every non-empty tape: the arming draw is made and
/// its result ignored, so an armed tape draws the same answers either way.
pub fn arm_per_request_forced(tape: &[u8]) -> Option<PerRequestGuard> {
    arm_per_request_with(tape, true)
}

fn arm_per_request_with(tape: &[u8], forced: bool) -> Option<PerRequestGuard> {
    if tape.is_empty() {
        return None;
    }
    let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ PER_REQUEST_TAG).collect());
    if !stream.random_ratio(1, 4) && !forced {
        return None;
    }
    if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
        eprintln!("handoff: answered per request");
    }
    PER_REQUEST.with(|armed| {
        *armed.borrow_mut() = Some(PerRequest {
            stream,
            votes: HashSet::new(),
        });
    });
    Some(PerRequestGuard(()))
}

/// Arms per-request handoff answers that record `votes` (each the answering
/// application's identity, the view of the request and its candidate) as
/// answered with `Vote`, until the returned guard drops, for tests and triage.
/// Requests answered meanwhile draw from an empty stream.
pub fn force_per_request(
    votes: impl IntoIterator<Item = (Vec<u8>, u64, Sha256Digest)>,
) -> PerRequestGuard {
    PER_REQUEST.with(|armed| {
        *armed.borrow_mut() = Some(PerRequest {
            stream: FuzzRng::new(Vec::new()),
            votes: votes.into_iter().collect(),
        });
    });
    PerRequestGuard(())
}

/// Whether this thread's run answers handoff requests per request.
pub fn per_request_armed() -> bool {
    PER_REQUEST.with(|armed| armed.borrow().is_some())
}

/// The static handoff decision of each application of a run, by identity.
type PerNode = Vec<(Vec<u8>, Handoff<()>)>;

thread_local! {
    // Recorded for a run whose applications decide differently.
    static PER_NODE: std::cell::RefCell<Option<PerNode>> =
        const { std::cell::RefCell::new(None) };
}

/// Disarms the per-node handoff decisions of a run when dropped.
pub struct PerNodeHandoffGuard(());

impl Drop for PerNodeHandoffGuard {
    fn drop(&mut self) {
        PER_NODE.with(|armed| armed.borrow_mut().take());
    }
}

/// Records, while the returned guard lives, the static handoff decision each
/// application of `entries` (its identity's bytes and its decision) answers
/// with, for the checks that ask which leader may have voted early
/// ([`may_vote_early`], [`may_vote_early_for`], [`any_node_votes_early`]).
/// Returns `None`, and leaves the checks on the run-wide decision `run_wide`,
/// when every entry holds `run_wide` or the run answers per request
/// ([`per_request_armed`]), whose answers replace every static decision.
pub fn arm_per_node_handoff(
    run_wide: Handoff<()>,
    entries: impl IntoIterator<Item = (Vec<u8>, Handoff<()>)>,
) -> Option<PerNodeHandoffGuard> {
    let entries: Vec<_> = entries.into_iter().collect();
    if per_request_armed() || entries.iter().all(|(_, decision)| *decision == run_wide) {
        return None;
    }
    PER_NODE.with(|armed| *armed.borrow_mut() = Some(entries));
    Some(PerNodeHandoffGuard(()))
}

/// The static decision of the application of `leader` under per-node
/// decisions ([`arm_per_node_handoff`]), else `run_wide`.
fn static_decision(run_wide: Handoff<()>, leader: &[u8]) -> Handoff<()> {
    PER_NODE.with(|armed| {
        armed
            .borrow()
            .as_ref()
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|(identity, _)| identity.as_slice() == leader)
                    .map(|(_, decision)| *decision)
            })
            .unwrap_or(run_wide)
    })
}

/// Whether some application of this thread's run answers with a static `Vote`
/// under per-node decisions ([`arm_per_node_handoff`]).
pub fn any_node_votes_early() -> bool {
    PER_NODE.with(|armed| {
        armed.borrow().as_ref().is_some_and(|entries| {
            entries
                .iter()
                .any(|(_, decision)| matches!(decision, Handoff::Vote(())))
        })
    })
}

/// Whether the application of `leader` (its identity's bytes) may have cast a
/// pipelined handoff vote for some term-start candidate at `view`: under
/// per-request answers when it answered a request for `view` with `Vote`, and
/// otherwise when its static decision is `Vote`: its own under per-node
/// decisions ([`arm_per_node_handoff`]), else the run-wide `run_wide`. For a
/// check that exempts a term the vote may strand, whatever candidate it was
/// for.
pub fn may_vote_early(run_wide: Handoff<()>, leader: &[u8], view: u64) -> bool {
    PER_REQUEST.with(|armed| match armed.borrow().as_ref() {
        Some(per_request) => per_request
            .votes
            .iter()
            .any(|(identity, voted, _)| identity.as_slice() == leader && *voted == view),
        None => matches!(static_decision(run_wide, leader), Handoff::Vote(())),
    })
}

/// Under per-request answers, whether the application of `leader` answered a
/// request for `view` with `Vote` for the candidate `candidate`; `None` when
/// the run answers with its run-wide decision.
pub fn per_request_vote(leader: &[u8], view: u64, candidate: &Sha256Digest) -> Option<bool> {
    PER_REQUEST.with(|armed| {
        armed.borrow().as_ref().map(|per_request| {
            per_request
                .votes
                .contains(&(leader.to_vec(), view, *candidate))
        })
    })
}

/// Whether the application of `leader` may have cast a pipelined handoff vote
/// for the term-start candidate `candidate` at `view`: under per-request
/// answers when it answered the request that built that candidate with `Vote`
/// ([`per_request_vote`]), and otherwise when its static decision is `Vote`,
/// as for [`may_vote_early`]. For a check that exempts the vote itself.
pub fn may_vote_early_for(
    run_wide: Handoff<()>,
    leader: &[u8],
    view: u64,
    candidate: &Sha256Digest,
) -> bool {
    per_request_vote(leader, view, candidate)
        .unwrap_or_else(|| matches!(static_decision(run_wide, leader), Handoff::Vote(())))
}

/// The decision of one handoff request: drawn under per-request answers, else
/// `run_wide`.
fn answer(run_wide: Handoff<()>) -> Handoff<()> {
    PER_REQUEST.with(|armed| {
        let mut armed = armed.borrow_mut();
        let Some(per_request) = armed.as_mut() else {
            return run_wide;
        };
        crate::HANDOFF_DECISIONS[per_request
            .stream
            .random_range(0..crate::HANDOFF_DECISIONS.len())]
    })
}

/// Records, under per-request answers, that the application `me` answered its
/// request for `view` with `Vote` for the candidate `candidate` it built.
fn record_vote(me: &[u8], view: u64, candidate: Sha256Digest) {
    PER_REQUEST.with(|armed| {
        if let Some(per_request) = armed.borrow_mut().as_mut() {
            per_request.votes.insert((me.to_vec(), view, candidate));
        }
    });
}

type Filter<P> = Arc<dyn Fn(&P, Option<u64>, &P, u64, &Sha256Digest, &Bytes) -> bool + Send + Sync>;

#[derive(Clone, Copy)]
pub(crate) struct Registration {
    tag: u64,
}

#[derive(Clone)]
struct Listener {
    registration: Registration,
    sender: mpsc::UnboundedSender<(Sha256Digest, Bytes)>,
}

/// Fuzz-local block relay with per-recipient filtering.
pub struct Relay<P: Array> {
    recipients: Mutex<BTreeMap<P, Vec<Listener>>>,
    filter: Mutex<Option<Filter<P>>>,
    certify_requires_block: AtomicBool,
    /// A trusted continuation's block gate, consulted before the filter: a block it
    /// accepts is held (the gate keeps it), not delivered.
    gate: Mutex<Option<Filter<P>>>,
    /// Per-recipient application latencies a trusted continuation overrides.
    latencies: Mutex<BTreeMap<P, crate::continuation::Latencies>>,
    overridden: AtomicBool,
}

impl<P: Array> Relay<P> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            recipients: Mutex::new(BTreeMap::new()),
            filter: Mutex::new(None),
            certify_requires_block: AtomicBool::new(false),
            gate: Mutex::new(None),
            latencies: Mutex::new(BTreeMap::new()),
            overridden: AtomicBool::new(false),
        }
    }

    /// Installs a trusted continuation's block gate: it returns true for a block it
    /// holds instead of delivering.
    pub(crate) fn set_gate(
        &self,
        gate: impl Fn(&P, Option<u64>, &P, u64, &Sha256Digest, &Bytes) -> bool + Send + Sync + 'static,
    ) {
        *self.gate.lock() = Some(Arc::new(gate));
    }

    /// Removes the block gate.
    pub(crate) fn clear_gate(&self) {
        *self.gate.lock() = None;
    }

    /// Delivers a block the gate held to `recipient`, past the gate and through the
    /// filter, as `sender` (with its twin tag) sent it; returns how many of the
    /// recipient's applications took it.
    pub(crate) fn redeliver(
        &self,
        sender: &P,
        sender_tag: Option<u64>,
        recipient: P,
        block: (Sha256Digest, Bytes),
    ) -> usize {
        self.broadcast_from(
            false,
            sender_tag.map(|tag| Registration { tag }),
            sender,
            Recipients::One(recipient),
            block,
        )
    }

    /// Drops `who`'s registrations whose application is gone, as after a crash, before a
    /// restarted application registers anew.
    pub(crate) fn forget_closed(&self, who: &P) {
        if let Some(listeners) = self.recipients.lock().get_mut(who) {
            listeners.retain(|listener| !listener.sender.is_closed());
        }
    }

    /// Overrides `who`'s application latencies, or restores its own with `None`.
    pub fn set_latency(&self, who: &P, latencies: Option<crate::continuation::Latencies>) {
        let mut overrides = self.latencies.lock();
        match latencies {
            Some(latencies) => {
                overrides.insert(who.clone(), latencies);
            }
            None => {
                overrides.remove(who);
            }
        }
        self.overridden
            .store(!overrides.is_empty(), Ordering::Relaxed);
    }

    fn latency(&self, who: &P) -> Option<crate::continuation::Latencies> {
        if !self.overridden.load(Ordering::Relaxed) {
            return None;
        }
        self.latencies.lock().get(who).copied()
    }

    /// When enabled, a mock [`Application`] backed by this relay holds a certify
    /// request open until the payload's block bytes arrive, so a withheld block
    /// yields a genuinely pending certify. Left off (the default), certification
    /// follows the [`Certifier`] regardless of block possession, matching the
    /// upstream mock application; harnesses whose block drops are recoverable
    /// in-flight faults (e.g. ByzzFuzz pre-GST partitions) rely on that.
    pub fn set_certify_requires_block(&self, requires: bool) {
        self.certify_requires_block
            .store(requires, Ordering::Relaxed);
    }

    pub(crate) fn certify_requires_block(&self) -> bool {
        self.certify_requires_block.load(Ordering::Relaxed)
    }

    pub fn set_filter(
        &self,
        filter: impl Fn(&P, Option<u64>, &P, u64, &Sha256Digest, &Bytes) -> bool + Send + Sync + 'static,
    ) {
        *self.filter.lock() = Some(Arc::new(filter));
    }

    pub(crate) fn register_with_tag(
        &self,
        public_key: P,
        tag: u64,
    ) -> (Registration, mpsc::UnboundedReceiver<(Sha256Digest, Bytes)>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let registration = Registration { tag };
        {
            let mut recipients = self.recipients.lock();
            match recipients.entry(public_key.clone()) {
                Entry::Vacant(vacant) => {
                    vacant.insert(vec![Listener {
                        registration,
                        sender,
                    }]);
                }
                Entry::Occupied(mut occupied) => {
                    warn!(?public_key, "duplicate block relay registration");
                    occupied.get_mut().push(Listener {
                        registration,
                        sender,
                    });
                }
            }
        }
        (registration, receiver)
    }

    pub(crate) fn broadcast(
        &self,
        sender: &P,
        recipients: Recipients<P>,
        (payload, data): (Sha256Digest, Bytes),
    ) {
        self.broadcast_from(true, None, sender, recipients, (payload, data));
    }

    pub(crate) fn broadcast_with_tag(
        &self,
        sender: &P,
        sender_tag: u64,
        recipients: Recipients<P>,
        (payload, data): (Sha256Digest, Bytes),
    ) {
        self.broadcast_from(
            true,
            Some(Registration { tag: sender_tag }),
            sender,
            recipients,
            (payload, data),
        );
    }

    /// Returns how many applications took the block; `gated` consults the gate.
    fn broadcast_from(
        &self,
        gated: bool,
        registration: Option<Registration>,
        sender: &P,
        recipients: Recipients<P>,
        (payload, data): (Sha256Digest, Bytes),
    ) -> usize {
        let channels = {
            let mut channels = Vec::new();
            // A snapshot, so the gate and the filter run with no lock held and may relay.
            let registered = self.recipients.lock().clone();
            let filter = self.filter.lock().clone();
            let gate = if gated {
                self.gate.lock().clone()
            } else {
                None
            };
            let allow = |recipient: &P, listener: &Listener| {
                if recipient == sender
                    && registration
                        .is_some_and(|registration| listener.registration.tag == registration.tag)
                {
                    return false;
                }
                if let Some(gate) = &gate
                    && gate(
                        sender,
                        registration.map(|registration| registration.tag),
                        recipient,
                        listener.registration.tag,
                        &payload,
                        &data,
                    )
                {
                    return false;
                }
                filter.as_ref().is_none_or(|filter| {
                    filter(
                        sender,
                        registration.map(|registration| registration.tag),
                        recipient,
                        listener.registration.tag,
                        &payload,
                        &data,
                    )
                })
            };
            match recipients {
                Recipients::All => {
                    for (public_key, listeners) in registered.iter() {
                        for listener in listeners {
                            if allow(public_key, listener) {
                                channels.push((public_key.clone(), listener.sender.clone()));
                            }
                        }
                    }
                }
                Recipients::AllBut(excluded) => {
                    for (public_key, listeners) in registered.iter() {
                        if public_key == &excluded {
                            continue;
                        }
                        for listener in listeners {
                            if allow(public_key, listener) {
                                channels.push((public_key.clone(), listener.sender.clone()));
                            }
                        }
                    }
                }
                Recipients::Some(peers) => {
                    for public_key in peers {
                        if let Some(listeners) = registered.get(&public_key) {
                            for listener in listeners {
                                if allow(&public_key, listener) {
                                    channels.push((public_key.clone(), listener.sender.clone()));
                                }
                            }
                        }
                    }
                }
                Recipients::One(public_key) => {
                    if let Some(listeners) = registered.get(&public_key) {
                        for listener in listeners {
                            if allow(&public_key, listener) {
                                channels.push((public_key.clone(), listener.sender.clone()));
                            }
                        }
                    }
                }
            }
            channels
        };
        let mut taken = 0;
        for (recipient, listener) in channels {
            if let Err(e) = listener.send((payload, data.clone())) {
                error!(?e, ?recipient, "failed to send block relay payload");
            } else {
                taken += 1;
            }
        }
        taken
    }
}

type Latency = (f64, f64);
type Waiters<P> = HashMap<Sha256Digest, Vec<(Context<Sha256Digest, P>, oneshot::Sender<bool>)>>;
type CertWaiters = HashMap<Sha256Digest, Vec<(Round, oneshot::Sender<bool>)>>;

pub struct Config<P: Array> {
    pub relay: Arc<Relay<P>>,
    pub me: P,
    pub propose_latency: Latency,
    pub verify_latency: Latency,
    pub certify_latency: Latency,
    pub should_certify: Certifier<Sha256Digest>,
}

pub(crate) enum Message<P: Array> {
    Prepare {
        context: Context<Sha256Digest, P>,
        response: oneshot::Sender<Handoff<Sha256Digest>>,
    },
    Propose {
        context: Context<Sha256Digest, P>,
        response: oneshot::Sender<Sha256Digest>,
    },
    Verify {
        context: Context<Sha256Digest, P>,
        payload: Sha256Digest,
        response: oneshot::Sender<bool>,
    },
    Certify {
        round: Round,
        payload: Sha256Digest,
        response: oneshot::Sender<bool>,
    },
    Broadcast {
        payload: Sha256Digest,
        plan: Plan<P>,
    },
}

#[derive(Clone)]
pub struct Mailbox<P: Array> {
    sender: mpsc::UnboundedSender<Message<P>>,
}

impl<P: Array> Mailbox<P> {
    const fn new(sender: mpsc::UnboundedSender<Message<P>>) -> Self {
        Self { sender }
    }
}

impl<P: Array> Au for Mailbox<P> {
    type Digest = Sha256Digest;
    type Context = Context<Sha256Digest, P>;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let (response, receiver) = oneshot::channel();
        self.sender
            .send_lossy(Message::Propose { context, response });
        receiver
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (response, receiver) = oneshot::channel();
        self.sender.send_lossy(Message::Verify {
            context,
            payload,
            response,
        });
        receiver
    }
}

impl<P: Array> CAu for Mailbox<P> {
    async fn prepare(
        &mut self,
        context: Self::Context,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        let (response, receiver) = oneshot::channel();
        self.sender
            .send_lossy(Message::Prepare { context, response });
        receiver
    }

    async fn certify(&mut self, round: Round, payload: Self::Digest) -> oneshot::Receiver<bool> {
        let (response, receiver) = oneshot::channel();
        self.sender.send_lossy(Message::Certify {
            round,
            payload,
            response,
        });
        receiver
    }
}

impl<P: Array> Re for Mailbox<P> {
    type Digest = Sha256Digest;
    type Name = P;
    type Plan = Plan<P>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Plan<P>) -> Feedback {
        if self.sender.send_lossy(Message::Broadcast { payload, plan }) {
            Feedback::Ok
        } else {
            Feedback::Closed
        }
    }
}

/// Fuzz-local mock application backed by the filterable relay above.
///
/// Unlike the consensus mock application, certification waits for missing block
/// contents so payload-denial schedules can exercise pending certify behavior.
pub struct Application<E: Clock + Rng + Spawner, P: Array> {
    context: ContextCell<E>,
    me: P,
    relay: Arc<Relay<P>>,
    relay_registration: Registration,
    broadcast: mpsc::UnboundedReceiver<(Sha256Digest, Bytes)>,
    mailbox: mpsc::UnboundedReceiver<Message<P>>,
    propose_latency: Normal<f64>,
    verify_latency: Normal<f64>,
    certify_latency: Normal<f64>,
    should_certify: Certifier<Sha256Digest>,
    /// The relay tag this application registered under: a twin tag for a half
    /// of the compromised identity, zero for an honest node.
    relay_tag: u64,
    /// The decision attached to a handoff candidate. `Wait` builds nothing.
    handoff: Handoff<()>,
    /// The round of the last handoff request.
    prepared: Option<Round>,
    pending: HashMap<Sha256Digest, Bytes>,
    seen: HashMap<Sha256Digest, Bytes>,
    verified: HashSet<Sha256Digest>,
    pending_certifications: Vec<oneshot::Sender<bool>>,
    certification_waiters: CertWaiters,
}

impl<E: Clock + Rng + Spawner, P: Array> Application<E, P> {
    pub(crate) fn new(context: E, cfg: Config<P>) -> (Self, Mailbox<P>) {
        Self::new_with_relay_tag(context, cfg, 0)
    }

    pub fn new_with_relay_tag(context: E, cfg: Config<P>, relay_tag: u64) -> (Self, Mailbox<P>) {
        let (relay_registration, broadcast) =
            cfg.relay.register_with_tag(cfg.me.clone(), relay_tag);
        let propose_latency = Normal::new(cfg.propose_latency.0, cfg.propose_latency.1).unwrap();
        let verify_latency = Normal::new(cfg.verify_latency.0, cfg.verify_latency.1).unwrap();
        let certify_latency = Normal::new(cfg.certify_latency.0, cfg.certify_latency.1).unwrap();
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Self {
                context: ContextCell::new(context),
                me: cfg.me,
                relay: cfg.relay,
                relay_registration,
                broadcast,
                mailbox: receiver,
                propose_latency,
                verify_latency,
                certify_latency,
                should_certify: cfg.should_certify,
                relay_tag,
                handoff: Handoff::Wait,
                prepared: None,
                pending: HashMap::new(),
                seen: HashMap::new(),
                verified: HashSet::new(),
                pending_certifications: Vec::new(),
                certification_waiters: HashMap::new(),
            },
            Mailbox::new(sender),
        )
    }

    /// Sets the handoff decision, which defaults to `Wait`.
    pub const fn set_handoff(&mut self, handoff: Handoff<()>) {
        self.handoff = handoff;
    }

    /// A latency sample: from the override a trusted continuation set for this
    /// application, else from its own distribution. Either takes one sample.
    fn sample(
        &mut self,
        own: fn(&Self) -> &Normal<f64>,
        pick: fn(&crate::continuation::Latencies) -> Latency,
    ) -> f64 {
        match self.relay.latency(&self.me).and_then(|latencies| {
            let (mean, deviation) = pick(&latencies);
            Normal::new(mean, deviation).ok()
        }) {
            Some(normal) => normal.sample(self.context.as_mut()),
            None => {
                let normal = *own(self);
                normal.sample(self.context.as_mut())
            }
        }
    }

    async fn propose(&mut self, context: Context<Sha256Digest, P>) -> Sha256Digest {
        let duration = self.sample(|app| &app.propose_latency, |latencies| latencies.propose);
        self.context
            .sleep(Duration::from_millis(duration as u64))
            .await;
        let contents = (
            context.round,
            context.parent.1,
            self.context.random::<u64>(),
        )
            .encode();
        let payload = Sha256::hash(&[&contents]);
        self.verified.insert(payload);
        self.pending.insert(payload, contents);
        payload
    }

    async fn verify(
        &mut self,
        context: Context<Sha256Digest, P>,
        payload: Sha256Digest,
        mut contents: Bytes,
    ) -> bool {
        let duration = self.sample(|app| &app.verify_latency, |latencies| latencies.verify);
        self.context
            .sleep(Duration::from_millis(duration as u64))
            .await;
        let Ok((parsed_round, parent, _)) = <(Round, Sha256Digest, u64)>::decode(&mut contents)
        else {
            return false;
        };
        if parsed_round != context.round || parent != context.parent.1 {
            return false;
        }
        self.verified.insert(payload);
        true
    }

    async fn certify(
        &mut self,
        round: Round,
        payload: Sha256Digest,
        response: oneshot::Sender<bool>,
    ) {
        let duration = self.sample(|app| &app.certify_latency, |latencies| latencies.certify);
        self.context
            .sleep(Duration::from_millis(duration as u64))
            .await;
        match &self.should_certify {
            Certifier::Always => {
                response.send_lossy(true);
            }
            Certifier::Custom(func) => {
                response.send_lossy(func(round, payload));
            }
            Certifier::Controlled(controller) => controller(round, payload, response),
            Certifier::Cancel => {}
            Certifier::Pending => self.pending_certifications.push(response),
        }
    }

    fn broadcast(&mut self, payload: Sha256Digest, plan: Plan<P>) {
        let (contents, recipients) = match plan {
            // A held candidate is sent when consensus requests `Plan::Prepare`.
            // Its later `Plan::Propose` broadcast does not send it again,
            // mirroring marshal's relay.
            Plan::Prepare { .. } => {
                let contents = self.pending.get(&payload).expect("missing payload").clone();
                self.seen.insert(payload, contents.clone());
                (contents, Recipients::All)
            }
            Plan::Propose { .. } => {
                let contents = self.pending.remove(&payload).expect("missing payload");
                if self.seen.insert(payload, contents.clone()).is_some() {
                    return;
                }
                (contents, Recipients::All)
            }
            Plan::Forward { recipients, .. } => {
                let contents = match self.seen.get(&payload).cloned() {
                    Some(contents) => contents,
                    None => {
                        let Some(contents) = self.pending.get(&payload).cloned() else {
                            debug!("payload not found for forwarding");
                            return;
                        };
                        self.seen.insert(payload, contents.clone());
                        contents
                    }
                };
                (contents, recipients)
            }
        };
        self.relay.broadcast_from(
            true,
            Some(self.relay_registration),
            &self.me,
            recipients,
            (payload, contents),
        );
    }

    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let mut waiters: Waiters<P> = HashMap::new();

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping fuzz application");
            },
            Some(message) = self.mailbox.recv() else break => {
                match message {
                    Message::Prepare { context, response } => {
                        let honest = self.relay_tag != RELAY_TAG_TWIN_PRIMARY
                            && self.relay_tag != RELAY_TAG_TWIN_SECONDARY;
                        let round = context.round;
                        if honest && self.prepared.replace(round) == Some(round) {
                            reach::record(SECOND_PREPARE);
                        }
                        let decision = answer(self.handoff);
                        if decision.is_wait() {
                            response.send_lossy(Handoff::Wait);
                            continue;
                        }
                        let digest = self.propose(context).await;
                        // Consensus drops the receiver of a request it no
                        // longer waits for: an answer it never reads casts no
                        // vote, so only a delivered one counts and is recorded.
                        if !response.send_lossy(decision.map(|()| digest)) {
                            continue;
                        }
                        match decision {
                            Handoff::Vote(()) => {
                                if honest {
                                    reach::record(HANDOFF_VOTE);
                                }
                                record_vote(self.me.as_ref(), round.view().get(), digest);
                            }
                            Handoff::Stage(()) if honest => reach::record(HANDOFF_STAGE),
                            _ => {}
                        }
                    }
                    Message::Propose { context, response } => {
                        let digest = self.propose(context).await;
                        response.send_lossy(digest);
                    }
                    Message::Verify {
                        context,
                        payload,
                        response,
                    } => {
                        if let Some(contents) = self.seen.get(&payload) {
                            let verified = self.verify(context, payload, contents.clone()).await;
                            response.send_lossy(verified);
                        } else {
                            waiters
                                .entry(payload)
                                .or_default()
                                .push((context, response));
                        }
                    }
                    Message::Certify {
                        round,
                        payload,
                        response,
                    } => {
                        if matches!(self.should_certify, Certifier::Cancel) {
                            // Cancel: drop sender -> immediate RecvError on receiver.
                            drop(response);
                        } else if self.relay.certify_requires_block()
                            && !self.seen.contains_key(&payload)
                        {
                            self.certification_waiters
                                .entry(payload)
                                .or_default()
                                .push((round, response));
                        } else {
                            self.certify(round, payload, response).await;
                        }
                    }
                    Message::Broadcast { payload, plan } => {
                        self.broadcast(payload, plan);
                    }
                }
            },
            Some((digest, contents)) = self.broadcast.recv() else break => {
                self.seen.insert(digest, contents.clone());
                if let Some(waiters) = waiters.remove(&digest) {
                    for (context, sender) in waiters {
                        let verified = self.verify(context, digest, contents.clone()).await;
                        sender.send_lossy(verified);
                    }
                }
                if let Some(waiters) = self.certification_waiters.remove(&digest) {
                    for (round, sender) in waiters {
                        self.certify(round, digest, sender).await;
                    }
                }
            },
        }
    }
}

pub(crate) fn mock_block_round(contents: &Bytes) -> Option<Round> {
    <(Round, Sha256Digest, u64)>::decode(contents.clone())
        .ok()
        .map(|(round, _, _)| round)
}

pub fn mock_block_view(contents: &Bytes) -> Option<View> {
    mock_block_round(contents).map(|round| round.view())
}

/// The payload and contents of the mock block at `round` whose contents name
/// `parent` and carry `nonce`, as the fuzz application proposes it.
pub fn mock_block(round: Round, parent: Sha256Digest, nonce: u64) -> (Sha256Digest, Bytes) {
    let contents = (round, parent, nonce).encode();
    let payload = Sha256::hash(&[&contents]);
    (payload, contents)
}

/// The payload of the genesis block of `epoch`, the parent of a proposal
/// whose parent view is zero.
pub(crate) fn genesis_payload(epoch: Epoch) -> Sha256Digest {
    application::genesis::<Sha256>(epoch)
}

pub(crate) fn genesis_backed_mock_block(
    proposal: &Proposal<Sha256Digest>,
    nonce: u64,
) -> Option<(Proposal<Sha256Digest>, Bytes)> {
    if !proposal.parent.is_zero() {
        return None;
    }
    let (payload, contents) = mock_block(
        proposal.round,
        genesis_payload(proposal.round.epoch()),
        nonce,
    );
    Some((
        Proposal::new(proposal.round, proposal.parent, payload),
        contents,
    ))
}

/// Counts each block [`forward_genesis_blocks`] forwards.
pub const FORWARDED_GENESIS_BLOCK: &str = "forwarded_genesis_block";

/// Whether `contents` is a mock block whose parent is the genesis block of its
/// round's epoch.
fn builds_on_genesis(contents: &Bytes) -> bool {
    <(Round, Sha256Digest, u64)>::decode(contents.clone())
        .is_ok_and(|(round, parent, _)| parent == genesis_payload(round.epoch()))
}

/// Forwards into `mock`, the relay the consensus mock applications listen on,
/// each block that `relay` delivers to one of `recipients` and whose parent is
/// the genesis block of its epoch, from `sender` to that recipient alone. A
/// block on another parent is not forwarded, and `sender` itself is no
/// recipient. Each recipient's forwarding task is a child of `context` and ends
/// once `relay` drops.
pub fn forward_genesis_blocks<P, E>(
    context: &E,
    relay: &Relay<P>,
    mock: &Arc<mock_relay::Relay<Sha256Digest, P>>,
    sender: &P,
    recipients: &[P],
) where
    P: Array,
    E: Spawner,
{
    for recipient in recipients.iter().filter(|recipient| *recipient != sender) {
        let (_, mut blocks) = relay.register_with_tag(recipient.clone(), 0);
        let mock = mock.clone();
        let sender = sender.clone();
        let recipient = recipient.clone();
        context
            .child("genesis_block_forwarder")
            .spawn(move |_| async move {
                while let Some((payload, contents)) = blocks.recv().await {
                    if !builds_on_genesis(&contents) {
                        continue;
                    }
                    reach::record(FORWARDED_GENESIS_BLOCK);
                    mock.broadcast(
                        &sender,
                        Recipients::One(recipient.clone()),
                        (payload, contents),
                    );
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex_certificate_mock as cert_mock;
    use commonware_p2p::Recipients;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::test_rng;

    #[test]
    fn broadcast_with_tag_exposes_sender_tag_to_filter() {
        let relay = Relay::new();
        let fixture = cert_mock::fixture(&mut test_rng(), b"block-relay", 2);
        let sender = fixture.participants[0].clone();
        let recipient = fixture.participants[1].clone();
        let (_primary, mut primary_rx) =
            relay.register_with_tag(recipient.clone(), RELAY_TAG_TWIN_PRIMARY);
        let (_secondary, mut secondary_rx) =
            relay.register_with_tag(recipient.clone(), RELAY_TAG_TWIN_SECONDARY);
        relay.set_filter(|_, sender_tag, _, recipient_tag, _, _| {
            sender_tag != Some(RELAY_TAG_TWIN_SECONDARY)
                || recipient_tag == RELAY_TAG_TWIN_SECONDARY
        });
        let payload = Sha256Digest::from([1u8; 32]);
        let contents = Bytes::from_static(b"block");

        relay.broadcast(
            &sender,
            Recipients::One(recipient.clone()),
            (payload, contents.clone()),
        );
        assert!(primary_rx.try_recv().is_ok());
        assert!(secondary_rx.try_recv().is_ok());

        relay.broadcast_with_tag(
            &sender,
            RELAY_TAG_TWIN_SECONDARY,
            Recipients::One(recipient),
            (payload, contents),
        );
        assert!(primary_rx.try_recv().is_err());
        assert!(secondary_rx.try_recv().is_ok());
    }

    /// A block a Disrupter publishes on genesis through the fuzz block relay
    /// reaches the honest applications' mock relay, only at the recipients the
    /// Disrupter addressed; a block on another parent reaches none, and the
    /// sender, given as a recipient, gets nothing.
    #[test]
    fn a_genesis_block_reaches_the_honest_mock_relay() {
        deterministic::Runner::default().start(|context| async move {
            let fixture = cert_mock::fixture(&mut test_rng(), b"block-relay", 3);
            let byzantine = fixture.participants[0].clone();
            let honest = [
                fixture.participants[1].clone(),
                fixture.participants[2].clone(),
            ];
            let relay = Arc::new(Relay::new());
            let mock = Arc::new(mock_relay::Relay::new());
            let mut first = mock.register(honest[0].clone());
            let mut second = mock.register(honest[1].clone());
            let mut own = mock.register(byzantine.clone());
            reach::reset();
            // The sender is among the recipients given and gets nothing.
            forward_genesis_blocks(&context, &relay, &mock, &byzantine, &fixture.participants);

            let epoch = Epoch::zero();
            let round = |view| Round::new(epoch, View::new(view));
            let to_first = mock_block(round(1), genesis_payload(epoch), 7);
            let to_both = mock_block(round(1), genesis_payload(epoch), 8);
            let on_a_parent = mock_block(round(2), to_both.0, 9);
            relay.broadcast(
                &byzantine,
                Recipients::One(honest[0].clone()),
                to_first.clone(),
            );
            relay.broadcast(&byzantine, Recipients::All, to_both.clone());
            relay.broadcast(&byzantine, Recipients::All, on_a_parent);
            // Long enough for every forwarding task to drain its blocks.
            context.sleep(Duration::from_secs(1)).await;

            assert_eq!(first.try_recv().ok(), Some(to_first));
            assert_eq!(first.try_recv().ok(), Some(to_both.clone()));
            assert!(first.try_recv().is_err());
            assert_eq!(second.try_recv().ok(), Some(to_both));
            assert!(second.try_recv().is_err());
            assert!(own.try_recv().is_err());
            assert_eq!(reach::count(FORWARDED_GENESIS_BLOCK), 3);
        });
    }

    /// Some tapes arm per-request answers and others do not; an armed run
    /// records exactly the requests it answered with `Vote`, ignores the
    /// run-wide decision, and disarms with its guard.
    #[test]
    fn per_request_answers_are_drawn_recorded_and_disarmed() {
        let tapes: Vec<Vec<u8>> = (0u8..64).map(|seed| vec![seed; 16]).collect();
        assert!(arm_per_request(&[]).is_none());
        let armed: Vec<bool> = tapes
            .iter()
            .map(|tape| arm_per_request(tape).is_some())
            .collect();
        assert!(armed.contains(&true) && armed.contains(&false), "{armed:?}");
        assert!(!per_request_armed());

        let tape = &tapes[armed.iter().position(|armed| *armed).unwrap()];
        let guard = arm_per_request(tape).unwrap();
        let candidate = |view: u64| Sha256Digest::from([view as u8; 32]);
        let mut answers = Vec::new();
        for view in 1..=60 {
            let decision = answer(Handoff::Wait);
            if matches!(decision, Handoff::Vote(())) {
                record_vote(b"me", view, candidate(view));
            }
            answers.push((view, decision));
        }
        let kinds: HashSet<_> = answers
            .iter()
            .map(|(_, decision)| std::mem::discriminant(decision))
            .collect();
        assert_eq!(kinds.len(), 3, "{answers:?}");
        for (view, decision) in &answers {
            let voted = matches!(decision, Handoff::Vote(()));
            assert_eq!(may_vote_early(Handoff::Wait, b"me", *view), voted);
            assert_eq!(may_vote_early(Handoff::Vote(()), b"me", *view), voted);
            assert!(!may_vote_early(Handoff::Vote(()), b"other", *view));
            // Only the candidate the request built is exempt.
            let other = Sha256Digest::from([0xFF; 32]);
            assert_eq!(
                per_request_vote(b"me", *view, &candidate(*view)),
                Some(voted)
            );
            assert_eq!(
                may_vote_early_for(Handoff::Vote(()), b"me", *view, &candidate(*view)),
                voted
            );
            assert!(!may_vote_early_for(Handoff::Vote(()), b"me", *view, &other));
        }
        drop(guard);
        assert!(!per_request_armed());
        assert!(may_vote_early(Handoff::Vote(()), b"other", 1));
        assert!(!may_vote_early(Handoff::Stage(()), b"me", 1));
        let any = Sha256Digest::from([0xFF; 32]);
        assert_eq!(per_request_vote(b"me", 1, &any), None);
        assert!(may_vote_early_for(Handoff::Vote(()), b"other", 1, &any));
        assert!(!may_vote_early_for(Handoff::Stage(()), b"me", 1, &any));
    }

    /// A forced record exempts exactly the candidates it names and disarms
    /// with its guard.
    #[test]
    fn a_forced_per_request_record_names_its_candidates() {
        let voted = Sha256Digest::from([1; 32]);
        let replaced = Sha256Digest::from([2; 32]);
        let guard = force_per_request([(b"me".to_vec(), 3, voted)]);
        assert!(per_request_armed());
        assert!(may_vote_early(Handoff::Wait, b"me", 3));
        assert!(may_vote_early_for(Handoff::Wait, b"me", 3, &voted));
        assert!(!may_vote_early_for(Handoff::Vote(()), b"me", 3, &replaced));
        assert!(!may_vote_early(Handoff::Vote(()), b"me", 4));
        drop(guard);
        assert!(!per_request_armed());
    }

    /// A forced arming arms every non-empty tape and draws the answers an
    /// unforced arming of the same tape draws.
    #[test]
    fn a_forced_arming_arms_every_tape_with_the_same_answers() {
        assert!(arm_per_request_forced(&[]).is_none());
        let draws = |guard: Option<PerRequestGuard>| {
            assert!(guard.is_some() && per_request_armed());
            let answers: Vec<_> = (0..16).map(|_| answer(Handoff::Wait)).collect();
            drop(guard);
            answers
        };
        let mut armed = 0;
        for seed in 0u8..64 {
            let tape = vec![seed; 16];
            let forced = draws(arm_per_request_forced(&tape));
            if let Some(guard) = arm_per_request(&tape) {
                assert_eq!(draws(Some(guard)), forced);
                armed += 1;
            }
        }
        assert!(armed > 0);
        assert!(!per_request_armed());
    }

    /// A handoff answer counts and a `Vote` is recorded only when consensus
    /// still waits for it: with the receiver of every request dropped before
    /// the application answers, the same tape counts no answer, records no vote
    /// and excuses no view or candidate, while with every receiver open it
    /// counts each answer and records exactly the views and candidates answered
    /// `Vote`.
    #[test]
    fn a_cancelled_prepare_records_no_vote() {
        const REQUESTS: u64 = 32;
        // `probes` are the candidates whose excuse is read; a run without
        // them reads its own answers.
        let run = |cancel: bool, probes: Option<Vec<(u64, Sha256Digest)>>| {
            deterministic::Runner::default().start(|context| async move {
                reach::reset();
                let _guard = arm_per_request_forced(&[0x5a; 64]).expect("a non-empty tape");
                let fixture = cert_mock::fixture(&mut test_rng(), b"block-relay", 1);
                let me = fixture.participants[0].clone();
                let (actor, mut mailbox) = Application::new(
                    context.child("application"),
                    Config {
                        relay: Arc::new(Relay::new()),
                        me: me.clone(),
                        propose_latency: (1.0, 0.0),
                        verify_latency: (1.0, 0.0),
                        certify_latency: (1.0, 0.0),
                        should_certify: Certifier::Always,
                    },
                );
                actor.start();
                let parent = Sha256Digest::from([0; 32]);
                let mut answered = Vec::new();
                let mut staged = 0;
                for view in 1..=REQUESTS {
                    let receiver = mailbox
                        .prepare(Context {
                            round: Round::new(Epoch::zero(), View::new(view)),
                            leader: me.clone(),
                            parent: (View::new(view - 1), parent),
                        })
                        .await;
                    if cancel {
                        drop(receiver);
                        continue;
                    }
                    match receiver.await.expect("an answer") {
                        Handoff::Vote(digest) => answered.push((view, digest)),
                        Handoff::Stage(_) => staged += 1,
                        Handoff::Wait => {}
                    }
                }
                context.sleep(Duration::from_secs(REQUESTS)).await;
                let recorded = PER_REQUEST.with(|armed| {
                    armed
                        .borrow()
                        .as_ref()
                        .expect("armed")
                        .votes
                        .iter()
                        .map(|(_, view, digest)| (*view, *digest))
                        .collect::<HashSet<_>>()
                });
                let early: Vec<u64> = (1..=REQUESTS)
                    .filter(|view| may_vote_early(Handoff::Wait, me.as_ref(), *view))
                    .collect();
                let early_for: Vec<(u64, Sha256Digest)> = probes
                    .unwrap_or_else(|| answered.clone())
                    .into_iter()
                    .filter(|(view, digest)| {
                        may_vote_early_for(Handoff::Wait, me.as_ref(), *view, digest)
                    })
                    .collect();
                let counted = (reach::count(HANDOFF_VOTE), reach::count(HANDOFF_STAGE));
                (answered, staged, recorded, early, early_for, counted)
            })
        };

        let (answered, staged, recorded, early, early_for, counted) = run(false, None);
        assert!(
            !answered.is_empty(),
            "the tape answers no request with Vote"
        );
        assert!(staged > 0, "the tape answers no request with Stage");
        assert_eq!(counted, (answered.len() as u64, staged));
        assert_eq!(recorded, answered.iter().copied().collect::<HashSet<_>>());
        assert_eq!(
            early,
            answered.iter().map(|(view, _)| *view).collect::<Vec<_>>()
        );
        assert_eq!(early_for, answered);

        let (cancelled, _, recorded, early, early_for, counted) = run(true, Some(answered));
        assert!(cancelled.is_empty());
        assert_eq!(counted, (0, 0), "a cancelled Prepare counts its answers");
        assert!(
            recorded.is_empty(),
            "a cancelled Prepare recorded {recorded:?}"
        );
        assert!(
            early.is_empty(),
            "a cancelled Prepare excuses views {early:?}"
        );
        assert!(
            early_for.is_empty(),
            "a cancelled Prepare excuses candidates {early_for:?}"
        );
    }

    /// Per-node decisions answer the checks for each node by its own decision,
    /// fall back to the run-wide one for an unknown identity, are not armed
    /// when every node holds the run-wide decision or the run answers per
    /// request, and disarm with their guard.
    #[test]
    fn per_node_decisions_answer_for_each_node() {
        let entries = || {
            vec![
                (b"waits".to_vec(), Handoff::Wait),
                (b"votes".to_vec(), Handoff::Vote(())),
            ]
        };
        let any = Sha256Digest::from([0xFF; 32]);
        let guard = arm_per_node_handoff(Handoff::Vote(()), entries()).expect("the nodes differ");
        assert!(any_node_votes_early());
        assert!(!may_vote_early(Handoff::Vote(()), b"waits", 3));
        assert!(may_vote_early(Handoff::Wait, b"votes", 3));
        assert!(!may_vote_early_for(Handoff::Vote(()), b"waits", 3, &any));
        assert!(may_vote_early_for(Handoff::Wait, b"votes", 3, &any));
        assert!(may_vote_early(Handoff::Vote(()), b"other", 3));
        assert!(!may_vote_early(Handoff::Wait, b"other", 3));
        drop(guard);
        assert!(!any_node_votes_early());
        assert!(may_vote_early(Handoff::Vote(()), b"waits", 3));

        let alike = || {
            [
                (b"a".to_vec(), Handoff::Vote(())),
                (b"b".to_vec(), Handoff::Vote(())),
            ]
        };
        assert!(arm_per_node_handoff(Handoff::Vote(()), alike()).is_none());
        let guard = arm_per_node_handoff(Handoff::Wait, alike()).expect("not the run-wide");
        assert!(any_node_votes_early());
        assert!(may_vote_early(Handoff::Wait, b"a", 3));
        drop(guard);
        assert!(arm_per_node_handoff(Handoff::Wait, Vec::new()).is_none());
        let per_request = force_per_request([]);
        assert!(arm_per_node_handoff(Handoff::Wait, entries()).is_none());
        drop(per_request);
        assert!(!any_node_votes_early());
    }
}
