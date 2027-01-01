//! Mock application used by `simplex` tests to produce and verify payloads,
//! simulating proposal/verification latency and broadcasting via a mock relay.

use super::relay::Relay;
use crate::{
    Automaton as Au, CertifiableAutomaton as CAu, Handoff, History, Relay as Re,
    simplex::{Plan, types::Context},
    types::{Epoch, Round},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::{select, select_loop};
use commonware_p2p::Recipients;
use commonware_runtime::{Clock, ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{
    Array,
    channel::{
        fallible::{FallibleExt, OneshotExt},
        mpsc, oneshot,
    },
};
use rand::{Rng, RngExt as _};
use rand_distr::{Distribution, Normal};
use std::{
    collections::{HashMap, HashSet},
    future::poll_fn,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tracing::debug;

pub enum Message<D: Digest, N: Array> {
    Prepare {
        context: Context<D, N>,
        history: History<D>,
        response: oneshot::Sender<Handoff<D>>,
    },
    Propose {
        context: Context<D, N>,
        history: History<D>,
        response: oneshot::Sender<D>,
    },
    Verify {
        context: Context<D, N>,
        payload: D,
        history: History<D>,
        response: oneshot::Sender<bool>,
    },
    Certify {
        round: Round,
        payload: D,
        history: History<D>,
        response: oneshot::Sender<bool>,
    },
    Broadcast {
        payload: D,
        plan: Plan<N>,
    },
}

#[derive(Clone)]
pub struct Mailbox<D: Digest, N: Array> {
    sender: mpsc::UnboundedSender<Message<D, N>>,
}

impl<D: Digest, N: Array> Mailbox<D, N> {
    pub(super) const fn new(sender: mpsc::UnboundedSender<Message<D, N>>) -> Self {
        Self { sender }
    }
}

impl<D: Digest, N: Array> Au for Mailbox<D, N> {
    type Digest = D;
    type Context = Context<D, N>;

    fn propose(
        &mut self,
        context: Self::Context,
        history: History<Self::Digest>,
    ) -> oneshot::Receiver<Self::Digest> {
        let (response, receiver) = oneshot::channel();
        self.sender.send_lossy(Message::Propose {
            context,
            history,
            response,
        });
        receiver
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
        history: History<Self::Digest>,
    ) -> oneshot::Receiver<bool> {
        let (response, receiver) = oneshot::channel();
        self.sender.send_lossy(Message::Verify {
            context,
            payload,
            history,
            response,
        });
        receiver
    }
}

impl<D: Digest, N: Array> CAu for Mailbox<D, N> {
    fn prepare(
        &mut self,
        context: Self::Context,
        history: History<Self::Digest>,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        let (response, receiver) = oneshot::channel();
        self.sender.send_lossy(Message::Prepare {
            context,
            history,
            response,
        });
        receiver
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
        history: History<Self::Digest>,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        self.sender.send_lossy(Message::Certify {
            round,
            payload,
            history,
            response: tx,
        });
        rx
    }
}

impl<D: Digest, N: Array> Re for Mailbox<D, N> {
    type Digest = D;
    type Name = N;
    type Plan = Plan<N>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Plan<N>) -> Feedback {
        if self.sender.send_lossy(Message::Broadcast { payload, plan }) {
            Feedback::Ok
        } else {
            Feedback::Closed
        }
    }
}

const GENESIS_BYTES: &[u8] = b"genesis";

pub fn genesis<H: Hasher>(epoch: Epoch) -> H::Digest {
    H::hash(&[&(Bytes::from(GENESIS_BYTES), epoch).encode()])
}

type Latency = (f64, f64);

/// Callback that receives the context of each handoff or ordinary proposal request.
type ProposeObserver<H, N> = Box<dyn Fn(Context<<H as Hasher>::Digest, N>) + Send + 'static>;

/// Callback that receives a built handoff proposal's round, the proposal, and its response sender.
type HandoffController<D> =
    Box<dyn Fn(Round, Handoff<D>, oneshot::Sender<Handoff<D>>) + Send + 'static>;

/// Observer invoked on every `Message::Verify` request. Used by tests to
/// detect spurious verification calls.
type VerifyObserver<H, N> =
    Box<dyn Fn(Context<<H as Hasher>::Digest, N>, <H as Hasher>::Digest) + Send + 'static>;

/// Callback that takes ownership of a verification request's response sender,
/// so a test decides when (or whether) to answer it.
type VerifyHolder<H, N> =
    Box<dyn Fn(Context<<H as Hasher>::Digest, N>, oneshot::Sender<bool>) + Send + 'static>;

/// Observer invoked with the round and history of every proposal, prepare, verification, and
/// certification request. The candidate payload is present only for certification.
pub type HistoryObserver<D> = Box<dyn Fn(Round, Option<D>, &History<D>) + Send + 'static>;

/// Callback that receives a certification request's round, payload, and response sender.
type CertificationController<D> = Box<dyn Fn(Round, D, oneshot::Sender<bool>) + Send + 'static>;

/// Behavior used to resolve application certification requests.
pub enum Certifier<D: Digest> {
    /// Always certify.
    Always,
    /// A custom predicate function that receives the round and payload digest.
    Custom(Box<dyn Fn(Round, D) -> bool + Send + 'static>),
    /// Lets a test decide when and how to complete each certification request.
    Controlled(CertificationController<D>),
    /// Drop the sender without responding, causing the receiver to be cancelled.
    /// This simulates scenarios where the automaton cannot determine certification
    /// (e.g., missing verification context in Marshaled).
    Cancel,
    /// Hold the sender alive without ever responding, simulating a certify that
    /// hangs indefinitely (e.g., block never arrives for reconstruction because
    /// the proposer is dead and shard gossip didn't deliver enough shards).
    Pending,
}

pub struct Config<H: Hasher, N: Array> {
    pub relay: Arc<Relay<H::Digest, N>>,

    /// The name of the participant.
    ///
    /// It is common to use multiple instances of an application in a single simulation, this
    /// helps to identify the source of both progress and errors.
    pub me: N,

    pub propose_latency: Latency,
    pub verify_latency: Latency,
    pub certify_latency: Latency,

    /// Predicate to determine whether a payload should be certified.
    pub should_certify: Certifier<H::Digest>,
}

pub struct Application<E: Clock + Rng + Spawner, H: Hasher, N: Array> {
    context: ContextCell<E>,
    me: N,

    relay: Arc<Relay<H::Digest, N>>,
    broadcast: mpsc::UnboundedReceiver<(H::Digest, Bytes)>,

    mailbox: mpsc::UnboundedReceiver<Message<H::Digest, N>>,

    propose_latency: Normal<f64>,
    verify_latency: Normal<f64>,
    certify_latency: Normal<f64>,

    fail_verification: bool,
    drop_proposals: bool,
    stall_proposals: bool,
    /// The decision attached to a handoff candidate. `Wait` builds nothing.
    handoff: Handoff<()>,
    drop_verifications: bool,
    should_certify: Certifier<H::Digest>,
    history_observer: Option<HistoryObserver<H::Digest>>,

    pending: HashMap<H::Digest, Bytes>,
    seen: HashMap<H::Digest, Bytes>,

    verified: HashSet<H::Digest>,

    /// Invoked for every handoff and ordinary proposal request. Tests use it to
    /// count requests per view and detect spurious local-leader requests after
    /// replay.
    propose_observer: Option<ProposeObserver<H, N>>,

    /// Receives each built handoff proposal with its response sender, so a test
    /// decides when and how to respond.
    handoff_controller: Option<HandoffController<H::Digest>>,

    /// Invoked on every `Message::Verify` request received by the application.
    /// Used by tests to detect spurious verification requests (e.g. after replay
    /// of a leader-owned proposal).
    verify_observer: Option<VerifyObserver<H, N>>,

    /// Takes every verification response sender instead of answering it.
    verify_holder: Option<VerifyHolder<H, N>>,

    /// Handoff response senders held alive while `stall_proposals` is set.
    pending_prepares: Vec<oneshot::Sender<Handoff<H::Digest>>>,
    /// Senders held alive to simulate proposals that hang indefinitely
    /// (used when `stall_proposals` is set).
    pending_proposes: Vec<oneshot::Sender<H::Digest>>,

    /// Senders held alive to simulate certifications that hang indefinitely
    /// (used by [`Certifier::Pending`]).
    pending_certifications: Vec<oneshot::Sender<bool>>,
}

impl<E: Clock + Rng + Spawner, H: Hasher, N: Array> Application<E, H, N> {
    pub fn new(context: E, cfg: Config<H, N>) -> (Self, Mailbox<H::Digest, N>) {
        // Register self on relay
        let broadcast = cfg.relay.register(cfg.me.clone());

        // Generate samplers
        let propose_latency = Normal::new(cfg.propose_latency.0, cfg.propose_latency.1).unwrap();
        let verify_latency = Normal::new(cfg.verify_latency.0, cfg.verify_latency.1).unwrap();
        let certify_latency = Normal::new(cfg.certify_latency.0, cfg.certify_latency.1).unwrap();

        // Return constructed application
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Self {
                context: ContextCell::new(context),
                me: cfg.me,

                relay: cfg.relay,
                broadcast,

                mailbox: receiver,

                propose_latency,
                verify_latency,
                certify_latency,

                fail_verification: false,
                drop_proposals: false,
                stall_proposals: false,
                handoff: Handoff::Wait,
                drop_verifications: false,
                should_certify: cfg.should_certify,
                history_observer: None,

                pending: HashMap::new(),
                seen: HashMap::new(),
                verified: HashSet::new(),
                propose_observer: None,
                handoff_controller: None,
                verify_observer: None,
                verify_holder: None,
                pending_prepares: Vec::new(),
                pending_proposes: Vec::new(),
                pending_certifications: Vec::new(),
            },
            Mailbox::new(sender),
        )
    }

    pub const fn set_fail_verification(&mut self, fail: bool) {
        self.fail_verification = fail;
    }

    pub const fn set_drop_proposals(&mut self, drop: bool) {
        self.drop_proposals = drop;
    }

    /// When set, `Message::Prepare` requests, unless the handoff decision is `Wait`, and
    /// `Message::Propose` requests are held open indefinitely. The response sender is parked in
    /// `pending_prepares` or `pending_proposes`, keeping the oneshot alive so the caller's
    /// `receiver` never resolves. This simulates a build that is still in flight at the moment
    /// the voter crashes.
    pub const fn set_stall_proposals(&mut self, stall: bool) {
        self.stall_proposals = stall;
    }

    /// Sets the handoff decision, which defaults to `Wait`.
    pub const fn set_handoff(&mut self, handoff: Handoff<()>) {
        self.handoff = handoff;
    }

    pub const fn set_drop_verifications(&mut self, drop: bool) {
        self.drop_verifications = drop;
    }

    pub fn set_propose_observer(&mut self, observer: ProposeObserver<H, N>) {
        self.propose_observer = Some(observer);
    }

    pub fn set_handoff_controller(&mut self, controller: HandoffController<H::Digest>) {
        self.handoff_controller = Some(controller);
    }

    pub fn set_verify_observer(&mut self, observer: VerifyObserver<H, N>) {
        self.verify_observer = Some(observer);
    }

    pub fn set_verify_holder(&mut self, holder: VerifyHolder<H, N>) {
        self.verify_holder = Some(holder);
    }

    /// Sets the observer called with the history of each propose, prepare, verify, and certify
    /// request.
    pub fn set_history_observer(&mut self, observer: HistoryObserver<H::Digest>) {
        self.history_observer = Some(observer);
    }

    /// Passes a request's round, certification candidate, and history to the history observer,
    /// if one is set.
    fn observe_history(
        &self,
        round: Round,
        candidate: Option<H::Digest>,
        history: &History<H::Digest>,
    ) {
        if let Some(observer) = &self.history_observer {
            observer(round, candidate, history);
        }
    }

    #[cfg(not(feature = "mocks"))]
    fn panic(&self, msg: &str) -> ! {
        panic!("[{:?}] {}", self.me, msg);
    }

    async fn answer<T>(mut response: oneshot::Sender<T>, work: impl Future<Output = T>) {
        select! {
            _ = response.closed() => (),
            value = work => { response.send_lossy(value); },
        }
    }

    /// When proposing a block, we do not care if the parent is verified (or even in our possession).
    /// Backfilling verification dependencies is considered out-of-scope for consensus.
    async fn propose(&mut self, context: Context<H::Digest, N>) -> H::Digest {
        // Simulate the propose latency
        let duration = self.propose_latency.sample(self.context.as_mut());
        self.context
            .sleep(Duration::from_millis(duration as u64))
            .await;

        // Generate the payload
        let rand = self.context.random::<u64>();
        let payload = (context.round, context.parent.1, rand).encode();
        let digest = H::hash(&[&payload]);

        // Mark verified
        self.verified.insert(digest);

        // Store pending payload
        self.pending.insert(digest, payload);
        digest
    }

    async fn verify(
        &mut self,
        context: Context<H::Digest, N>,
        payload: H::Digest,
        mut contents: Bytes,
    ) -> bool {
        // Simulate the verify latency
        let duration = self.verify_latency.sample(self.context.as_mut());
        self.context
            .sleep(Duration::from_millis(duration as u64))
            .await;

        // Check if we should fail verification
        if self.fail_verification {
            return false;
        }

        // Verify contents
        let Ok((parsed_round, parent, _)) = <(Round, H::Digest, u64)>::decode(&mut contents) else {
            #[cfg(feature = "mocks")]
            {
                // During fuzzing, return false for invalid payloads
                return false;
            }
            #[cfg(not(feature = "mocks"))]
            panic!("[{:?}] invalid payload", self.me);
        };

        if parsed_round != context.round {
            #[cfg(feature = "mocks")]
            {
                // During fuzzing, return false for round mismatches
                return false;
            }
            #[cfg(not(feature = "mocks"))]
            self.panic(&format!(
                "invalid round (in payload): {} != {}",
                parsed_round, context.round
            ));
        }
        if parent != context.parent.1 {
            #[cfg(feature = "mocks")]
            {
                // During fuzzing, return false for parent mismatches
                return false;
            }
            #[cfg(not(feature = "mocks"))]
            self.panic(&format!(
                "invalid parent (in payload): {:?} != {:?}",
                parent, context.parent.1
            ));
        }
        // We don't care about the random number
        self.verified.insert(payload);
        true
    }

    async fn certify(
        &mut self,
        round: Round,
        payload: H::Digest,
        mut response: oneshot::Sender<bool>,
    ) {
        // A queued request may already have lost its caller. Leave the
        // shared random stream untouched until the delay is needed.
        if response.is_closed() {
            return;
        }
        let duration = self.certify_latency.sample(self.context.as_mut());
        select! {
            _ = response.closed() => return,
            _ = self.context.sleep(Duration::from_millis(duration as u64)) => (),
        }

        // Complete, hand off, park, or drop the response as configured.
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

    fn broadcast(&mut self, payload: H::Digest, plan: Plan<N>) {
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
        self.relay
            .broadcast(&self.me, recipients, (payload, contents));
    }

    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        // Setup digest tracking
        #[allow(clippy::type_complexity)]
        let mut waiters: HashMap<
            H::Digest,
            Vec<(Context<H::Digest, N>, oneshot::Sender<bool>)>,
        > = HashMap::new();

        // Handle actions
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping application");
            },
            // A missing payload may never arrive to release canceled waiters.
            _ = poll_fn(|cx| {
                if waiters.values_mut().flatten().any(|(_, tx)| tx.poll_closed(cx).is_ready()) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }) => {
                waiters.retain(|_, waiting| {
                    waiting.retain(|(_, tx)| !tx.is_closed());
                    !waiting.is_empty()
                });
            },
            Some(message) = self.mailbox.recv() else break => {
                match message {
                    Message::Prepare {
                        context,
                        history,
                        mut response,
                    } => {
                        self.observe_history(context.round, None, &history);
                        if let Some(observer) = &self.propose_observer {
                            observer(context.clone());
                        }
                        let decision = self.handoff;
                        if decision.is_wait() {
                            response.send_lossy(Handoff::Wait);
                            continue;
                        }
                        if self.stall_proposals {
                            self.pending_prepares.push(response);
                            continue;
                        }
                        if self.drop_proposals {
                            continue;
                        }
                        let round = context.round;
                        let digest = select! {
                            _ = response.closed() => continue,
                            digest = self.propose(context) => digest,
                        };
                        let proposal = decision.map(|()| digest);
                        if let Some(controller) = &self.handoff_controller {
                            controller(round, proposal, response);
                        } else {
                            response.send_lossy(proposal);
                        }
                    }
                    Message::Propose { context, history, response } => {
                        self.observe_history(context.round, None, &history);
                        if let Some(observer) = &self.propose_observer {
                            observer(context.clone());
                        }
                        if self.stall_proposals {
                            self.pending_proposes.push(response);
                            continue;
                        }
                        if self.drop_proposals {
                            continue;
                        }
                        Self::answer(response, self.propose(context)).await;
                    }
                    Message::Verify {
                        context,
                        payload,
                        history,
                        response,
                    } => {
                        self.observe_history(context.round, None, &history);
                        if let Some(observer) = &self.verify_observer {
                            observer(context.clone(), payload);
                        }
                        if self.drop_verifications {
                            continue;
                        }
                        if let Some(holder) = &self.verify_holder {
                            holder(context, response);
                            continue;
                        }
                        if let Some(contents) = self.seen.get(&payload) {
                            let verify = self.verify(context, payload, contents.clone());
                            Self::answer(response, verify).await;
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
                        history,
                        response,
                    } => {
                        self.observe_history(round, Some(payload), &history);
                        self.certify(round, payload, response).await;
                    }
                    Message::Broadcast { payload, plan } => {
                        self.broadcast(payload, plan);
                    }
                }
            },
            Some((digest, contents)) = self.broadcast.recv() else break => {
                // Record digest for future use
                self.seen.insert(digest, contents.clone());

                // Check if we have a waiter
                if let Some(waiters) = waiters.remove(&digest) {
                    for (context, sender) in waiters {
                        let verify = self.verify(context, digest, contents.clone());
                        Self::answer(sender, verify).await;
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::View;
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_runtime::{Runner, Supervisor as _, deterministic};

    fn config() -> Config<Sha256, Sha256Digest> {
        Config {
            relay: Arc::new(Relay::new()),
            me: Sha256::hash(&[b"validator"]),
            propose_latency: (1., 0.),
            verify_latency: (500., 0.),
            certify_latency: (500., 0.),
            should_certify: Certifier::Always,
        }
    }

    /// The observer sees a certification even if consensus has stopped waiting.
    #[test]
    fn abandoned_certification_still_reports_its_history() {
        fn first_live_proposal(abandon: bool) -> Sha256Digest {
            deterministic::Runner::seeded(11).start(|context| async move {
                // Record certification requests independently of their responses.
                let cfg = config();
                let leader = cfg.me;
                let (mut app, mut mailbox) = Application::new(context.child("app"), cfg);
                let (tx, mut seen) = mpsc::unbounded_channel();
                app.set_history_observer(Box::new(move |round, candidate, history| {
                    if let Some(digest) = candidate {
                        tx.send_lossy((round, digest, history.clone()));
                    }
                }));

                // Cancel before the actor starts, then wait for the following proposal.
                let parent = genesis::<Sha256>(Epoch::zero());
                let round = Round::new(Epoch::zero(), View::new(1));
                let digest = Sha256::hash(&[b"candidate"]);
                let history = History::anchored([parent]);
                if abandon {
                    drop(mailbox.certify(round, digest, history.clone()));
                }
                let ctx = Context {
                    round,
                    leader,
                    parent: (View::zero(), parent),
                };
                let live = mailbox.propose(ctx, history);
                let start = context.current();
                let actor = app.start();
                let proposal = live.await.unwrap();
                assert!(
                    context.current().duration_since(start).unwrap() < Duration::from_millis(50)
                );

                // Dispatch carries the exact history even though certification did no work.
                if abandon {
                    let (actual, candidate, history) = seen.try_recv().unwrap();
                    assert_eq!((actual, candidate), (round, digest));
                    assert!(history.is_anchored());
                    assert_eq!(history.commitments().as_ref(), &[parent]);
                }
                assert!(seen.try_recv().is_err());
                actor.abort();
                proposal
            })
        }

        assert_eq!(first_live_proposal(true), first_live_proposal(false));
    }

    /// Cancellation frees the actor before it spends the verification delay.
    #[rstest::rstest]
    #[case::waiting(true, false)]
    #[case::verifying(false, true)]
    #[case::live(false, false)]
    fn dropped_verification_releases_the_mock_actor(
        #[case] before_delivery: bool,
        #[case] during_delay: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(3)).start(|context| async move {
            let cfg = config();
            let me = cfg.me;
            let relay = cfg.relay.clone();
            let leader = Sha256::hash(&[b"leader"]);
            let (app, mut mailbox) = Application::new(context.child("app"), cfg);
            let actor = app.start();
            let parent = genesis::<Sha256>(Epoch::zero());
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = Context {
                round,
                leader,
                parent: (View::zero(), parent),
            };
            let contents = (round, parent, 7u64).encode();
            let digest = Sha256::hash(&[&contents]);
            let history = History::anchored([parent]);

            // Dispatch before the payload arrives, then deliver it during the wait.
            let mut verification = Some(mailbox.verify(ctx.clone(), digest, history.clone()));
            context.sleep(Duration::from_millis(5)).await;
            if before_delivery {
                drop(verification.take());
            }
            relay.broadcast(&leader, Recipients::One(me), (digest, contents));
            context.sleep(Duration::from_millis(5)).await;
            if during_delay {
                drop(verification.take());
            }

            // A live verification spends the delay. An abandoned one frees the actor.
            let start = context.current();
            mailbox.propose(ctx, history).await.unwrap();
            let elapsed = context.current().duration_since(start).unwrap();
            if let Some(verdict) = verification {
                assert!(verdict.await.unwrap());
                assert!(elapsed >= Duration::from_millis(400));
            } else {
                assert!(
                    elapsed < Duration::from_millis(50),
                    "canceled verification delayed proposal by {elapsed:?}"
                );
            }
            actor.abort();
        });
    }
}
