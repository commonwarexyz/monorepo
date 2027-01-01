//! Deterministic application and attachment fixtures for attached-actor tests.

use crate::{
    Automaton, Epochable, Heightable, History, Relay, Reporter,
    multimmit::{
        scheme::Scheme,
        types::{Activity as MultimmitActivity, ChainId, Context},
    },
    types::Height,
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digest, Hasher, Sha256, ed25519, sha256::Digest as Sha256Digest};
use commonware_utils::{
    NZUsize,
    channel::{oneshot, ring},
    sync::Mutex,
};
use std::{collections::VecDeque, marker::PhantomData, sync::Arc};

/// Namespace for the commitments [`MockApplication`] builds.
const BLOCK_NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MOCK_APPLICATION_BLOCK";

/// A peer blocker that records every blocked peer for later assertions.
#[derive(Clone, Default)]
pub struct RecordingBlocker {
    blocked: Arc<Mutex<Vec<ed25519::PublicKey>>>,
}

impl RecordingBlocker {
    /// Returns the peers blocked so far, in block order.
    pub fn blocked(&self) -> Vec<ed25519::PublicKey> {
        self.blocked.lock().clone()
    }
}

impl commonware_p2p::Blocker for RecordingBlocker {
    type Name = ed25519::PublicKey;

    fn block(&mut self, peer: Self::Name) -> Feedback {
        self.blocked.lock().push(peer);
        Feedback::Ok
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::Name> {
        let (_, receiver) = ring::channel(NZUsize!(1));
        receiver
    }
}

#[cfg(test)]
type VerifyPayload =
    dyn Fn(Context<Sha256Digest>, Sha256Digest, oneshot::Sender<bool>) + Send + Sync;

/// Observable state of one [`MockApplication`].
#[derive(Default)]
pub struct MockApplicationLog {
    /// Number of proposals requested.
    pub proposed: u64,
    /// First branch delivered to a build and a custody check, respectively.
    #[cfg(test)]
    pub(crate) first_proposal: Option<History<Sha256Digest>>,
    #[cfg(test)]
    pub(crate) first_verification: Option<History<Sha256Digest>>,
    /// Number of bodies built.
    pub built: u64,
    /// Maps a build context to a concrete body's commitment when the application also drives
    /// Marshal.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) body: Option<fn(Context<Sha256Digest>) -> Sha256Digest>,
    /// Context and commitment returned for each built body.
    pub builds: Vec<(Context<Sha256Digest>, Sha256Digest)>,
    /// Optional application-specific custody check that decides an otherwise accepted
    /// verification.
    #[cfg(test)]
    pub(crate) validate: Option<Arc<VerifyPayload>>,
    /// Context and commitment supplied to payload verification.
    pub verifications: Vec<(Context<Sha256Digest>, Sha256Digest)>,
}

/// Which proposal requests build a body once pending declines are spent.
#[derive(Clone, Copy)]
enum BuildPolicy {
    /// Build every request.
    Continuous,
    /// Build the next `n` requests, then decline.
    Permitted(u64),
}

impl BuildPolicy {
    /// Returns whether the next request builds, advancing the policy.
    const fn permit(&mut self) -> bool {
        match *self {
            Self::Continuous => true,
            Self::Permitted(0) => false,
            Self::Permitted(remaining) => {
                *self = Self::Permitted(remaining - 1);
                true
            }
        }
    }
}

/// The gate owns the response until release. A cancelled request closes its receiver.
enum Pending {
    Build(
        MockApplication,
        Context<Sha256Digest>,
        oneshot::Sender<Sha256Digest>,
    ),
    Verify(
        MockApplication,
        Context<Sha256Digest>,
        Sha256Digest,
        oneshot::Sender<bool>,
    ),
}

impl Pending {
    fn complete(self) {
        match self {
            Self::Build(app, context, response) => {
                if response.is_closed() || !app.control.lock().permit_build() {
                    return;
                }
                let mut log = app.log.lock();
                log.built += 1;
                let payload = format!("mock payload {}{}", app.salt, log.built);
                let commitment = MockApplication::block_digest(context, payload.as_bytes());
                #[cfg(any(test, feature = "fuzz"))]
                let commitment = log.body.map_or(commitment, |body| body(context));
                log.builds.push((context, commitment));

                // A gated receiver can inspect the log as soon as it wakes.
                drop(log);
                let _ = response.send(commitment);
            }
            Self::Verify(app, context, payload, response) => {
                #[cfg(test)]
                if app.verify_result == Some(true) {
                    // The validator can inspect the request recorded in the log.
                    let validate = app.log.lock().validate.clone();
                    if let Some(validate) = validate {
                        if !response.is_closed() {
                            validate(context, payload, response);
                        }
                        return;
                    }
                }
                #[cfg(not(test))]
                let _ = (context, payload);
                if let Some(result) = app.verify_result {
                    let _ = response.send(result);
                }
            }
        }
    }

    fn dispatch(self, gate: Option<GateSender>) {
        if let Some(gate) = gate {
            let _ = gate.started.send(());
            if let Err(pending) = gate.pending.send(self) {
                pending.complete();
            }
        } else {
            self.complete();
        }
    }
}

/// Early release passes the result through. The start notification
/// still occupies its slot until the operation starts or the gate drops.
struct GateSender {
    started: oneshot::Sender<()>,
    pending: oneshot::Sender<Pending>,
}

/// A pending verification gate, optionally limited to one chain height.
struct VerificationGate {
    height: Option<Height>,
    sender: GateSender,
}

/// The application's mutable controls, shared by every clone.
struct Control {
    /// Requests to decline before `build_policy` applies. The policy setters leave it intact.
    declines: u64,
    build_policy: BuildPolicy,
    build_gate: Option<GateSender>,
    verify_gates: VecDeque<VerificationGate>,
}

impl Control {
    /// Returns whether the next proposal request builds, spending a pending decline first.
    const fn permit_build(&mut self) -> bool {
        if self.declines > 0 {
            self.declines -= 1;
            return false;
        }
        self.build_policy.permit()
    }
}

/// One-shot control over a mock application's next build or verification result.
pub struct MockGate {
    started: oneshot::Receiver<()>,
    pending: oneshot::Receiver<Pending>,
}

impl MockGate {
    fn new() -> (GateSender, Self) {
        let (start, started) = oneshot::channel();
        let (hold, pending) = oneshot::channel();
        (
            GateSender {
                started: start,
                pending: hold,
            },
            Self { started, pending },
        )
    }

    /// Waits until the application operation starts, even after early release.
    pub async fn wait_started(&mut self) {
        (&mut self.started)
            .await
            .expect("application must report operation start");
    }

    /// Releases the pending application result, even if the request has not arrived yet.
    pub fn release(&mut self) {
        self.pending.close();
        if let Ok(pending) = self.pending.try_recv() {
            pending.complete();
        }
    }

    /// Waits until cancellation drops the pending application operation.
    pub async fn wait_cancelled(&mut self) {
        match (&mut self.pending)
            .await
            .expect("application operation must be pending")
        {
            Pending::Build(_, _, mut response) => response.closed().await,
            Pending::Verify(_, _, _, mut response) => response.closed().await,
        }
    }
}

impl Drop for MockGate {
    fn drop(&mut self) {
        self.release();
    }
}

/// A deterministic application whose commitments bind block context and body bytes.
#[derive(Clone)]
pub struct MockApplication {
    log: Arc<Mutex<MockApplicationLog>>,
    control: Arc<Mutex<Control>>,
    salt: &'static str,
    gate_chain: Option<ChainId>,
    verify_result: Option<bool>,
}

impl Default for MockApplication {
    fn default() -> Self {
        Self::builder().build()
    }
}

/// Builds a [`MockApplication`].
pub struct MockApplicationBuilder {
    salt: &'static str,
    declines: u64,
    gate_chain: Option<ChainId>,
    verify_result: Option<bool>,
}

impl MockApplicationBuilder {
    /// Embeds `salt` in every built body.
    ///
    /// Two applications with different salts build conflicting bodies from identical work. Twin
    /// tests use this to force producer equivocation.
    pub const fn salt(mut self, salt: &'static str) -> Self {
        self.salt = salt;
        self
    }

    /// Declines the first `count` proposal requests before the build policy applies.
    ///
    /// Pending declines survive later calls to the build-policy setters.
    pub const fn decline(mut self, count: u64) -> Self {
        self.declines = count;
        self
    }

    /// Limits verification gates to verifications on `chain`.
    pub const fn gate_chain(mut self, chain: ChainId) -> Self {
        self.gate_chain = Some(chain);
        self
    }

    /// Answers every verification with `result`, or never answers when `None`.
    pub const fn verify_result(mut self, result: Option<bool>) -> Self {
        self.verify_result = result;
        self
    }

    /// Creates the application.
    pub fn build(self) -> MockApplication {
        MockApplication {
            log: Arc::new(Mutex::new(MockApplicationLog::default())),
            control: Arc::new(Mutex::new(Control {
                declines: self.declines,
                build_policy: BuildPolicy::Continuous,
                build_gate: None,
                verify_gates: VecDeque::new(),
            })),
            salt: self.salt,
            gate_chain: self.gate_chain,
            verify_result: self.verify_result,
        }
    }
}

impl MockApplication {
    /// Returns the commitment this application builds for `payload` in `context`.
    ///
    /// The digest binds every context field, so the same payload at another position yields a
    /// different commitment.
    pub(crate) fn block_digest(context: Context<Sha256Digest>, payload: &[u8]) -> Sha256Digest {
        let epoch = context.epoch().get().to_be_bytes();
        let chain = context.chain().get().to_be_bytes();
        let height = context.height().get().to_be_bytes();
        Sha256::hash(&[
            BLOCK_NAMESPACE,
            &epoch,
            &chain,
            &height,
            context.parent().as_ref(),
            payload,
        ])
    }

    /// Creates an application that builds every requested block and accepts every
    /// verification.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a builder whose defaults match [`Self::new`].
    pub const fn builder() -> MockApplicationBuilder {
        MockApplicationBuilder {
            salt: "",
            declines: 0,
            gate_chain: None,
            verify_result: Some(true),
        }
    }

    /// Declines every proposal request until another build policy is selected.
    pub fn pause_building(&self) {
        self.control.lock().build_policy = BuildPolicy::Permitted(0);
    }

    /// Builds every proposal requested by the protocol.
    pub fn produce_continuously(&self) {
        self.control.lock().build_policy = BuildPolicy::Continuous;
    }

    /// Allows exactly `count` subsequent proposal requests to build a body.
    pub fn permit_builds(&self, count: u64) {
        self.control.lock().build_policy = BuildPolicy::Permitted(count);
    }

    /// Holds the next build until the returned gate is released or dropped.
    pub fn gate_build(&self) -> MockGate {
        let (sender, gate) = MockGate::new();
        self.control.lock().build_gate = Some(sender);
        gate
    }

    /// Holds the next verification until the returned gate is released or dropped.
    pub fn gate_verification(&self) -> MockGate {
        self.gate_verification_slots([None])
            .pop()
            .expect("a one-slot request must return one gate")
    }

    /// Holds the next `count` verifications until the returned gates are released or dropped.
    pub fn gate_verifications(&self, count: usize) -> Vec<MockGate> {
        self.gate_verification_slots((0..count).map(|_| None))
    }

    /// Holds one verification per listed height until its gate is released or dropped.
    pub fn gate_verification_heights(
        &self,
        heights: impl IntoIterator<Item = Height>,
    ) -> Vec<MockGate> {
        self.gate_verification_slots(heights.into_iter().map(Some))
    }

    fn gate_verification_slots(
        &self,
        heights: impl IntoIterator<Item = Option<Height>>,
    ) -> Vec<MockGate> {
        let mut control = self.control.lock();
        heights
            .into_iter()
            .map(|height| {
                let (sender, gate) = MockGate::new();
                control
                    .verify_gates
                    .push_back(VerificationGate { height, sender });
                gate
            })
            .collect()
    }

    /// Returns the shared observable log.
    pub fn log(&self) -> Arc<Mutex<MockApplicationLog>> {
        Arc::clone(&self.log)
    }
}

impl Automaton for MockApplication {
    type Context = Context<Sha256Digest>;
    type Digest = Sha256Digest;

    fn propose(
        &mut self,
        context: Self::Context,
        _history: History<Self::Digest>,
    ) -> oneshot::Receiver<Self::Digest> {
        let (response, receiver) = oneshot::channel();
        {
            let mut log = self.log.lock();
            log.proposed += 1;
            #[cfg(test)]
            log.first_proposal.get_or_insert(_history);
        }
        let gate = self.control.lock().build_gate.take();
        Pending::Build(self.clone(), context, response).dispatch(gate);
        receiver
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
        _history: History<Self::Digest>,
    ) -> oneshot::Receiver<bool> {
        let (response, receiver) = oneshot::channel();
        {
            let mut log = self.log.lock();
            log.verifications.push((context, payload));
            #[cfg(test)]
            log.first_verification.get_or_insert(_history);
        }
        let gate = if self.gate_chain.is_none_or(|chain| chain == context.chain()) {
            let mut control = self.control.lock();
            control
                .verify_gates
                .retain(|gate| !gate.sender.started.is_closed());
            control
                .verify_gates
                .iter()
                .position(|gate| gate.height.is_none_or(|height| height == context.height()))
                .and_then(|index| control.verify_gates.remove(index))
                .map(|gate| gate.sender)
        } else {
            None
        };
        Pending::Verify(self.clone(), context, payload, response).dispatch(gate);
        receiver
    }
}

impl Relay for MockApplication {
    type Digest = Sha256Digest;
    type Name = ed25519::PublicKey;
    type Plan = ();

    fn broadcast(&mut self, _payload: Self::Digest, (): Self::Plan) -> Feedback {
        Feedback::Ok
    }
}

/// Reporter fixture that discards authenticated Multimmit activity.
#[derive(Clone)]
pub struct NoopReporter<S, D> {
    _marker: PhantomData<fn() -> (S, D)>,
}

impl<S, D> Default for NoopReporter<S, D> {
    fn default() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl<S, D> Reporter for NoopReporter<S, D>
where
    S: Scheme,
    D: Digest,
{
    type Activity = MultimmitActivity<S, D>;

    fn report(&mut self, _activity: Self::Activity) -> Feedback {
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Epoch;
    use futures::FutureExt as _;
    use std::{
        pin::Pin,
        task::{Context as TaskContext, Wake, Waker},
    };

    /// The validation hook can inspect the request that invoked it.
    #[test]
    fn validation_can_read_the_application_log() {
        // Observe the request inside the hook without keeping the log alive.
        let mut app = MockApplication::new();
        let observed = Arc::downgrade(&app.log());
        app.log().lock().validate = Some(Arc::new(move |context, payload, response| {
            let log = observed.upgrade().unwrap();
            assert_eq!(
                log.try_lock()
                    .expect("validation must have access to the log")
                    .verifications,
                [(context, payload)]
            );
            response.send(true).unwrap();
        }));

        // The application records the request before asking for a verdict.
        let parent = Sha256::hash(&[b"parent"]);
        let context = Context::new(Epoch::zero(), ChainId::new(0), Height::new(1), parent).unwrap();
        let mut result = app.verify(context, Sha256::hash(&[b"body"]), History::suffix([parent]));
        assert_eq!(result.try_recv(), Ok(true));
    }

    /// Releasing a build can wake a consumer that inspects the completed proposal.
    #[test]
    fn build_wakes_after_unlocking_the_application_log() {
        // The receiver's waker runs inside the send.
        struct Inspect(Arc<Mutex<MockApplicationLog>>);

        impl Wake for Inspect {
            fn wake(self: Arc<Self>) {
                let log = self
                    .0
                    .try_lock()
                    .expect("the receiver must have access to the log");
                assert_eq!(log.builds.len(), 1);
            }
        }

        // Park the receiver before the gate releases the build.
        let mut app = MockApplication::new();
        let mut gate = app.gate_build();
        let parent = Sha256::hash(&[b"parent"]);
        let context = Context::new(Epoch::zero(), ChainId::new(0), Height::new(1), parent).unwrap();
        let mut result = app.propose(context, History::suffix([parent]));
        let waker = Waker::from(Arc::new(Inspect(app.log())));
        let mut cx = TaskContext::from_waker(&waker);
        assert!(Pin::new(&mut result).poll(&mut cx).is_pending());

        // The published commitment is already in the log when the receiver wakes.
        gate.release();
        assert_eq!(
            app.log().lock().builds,
            [(context, result.try_recv().unwrap())]
        );
    }

    /// Releasing a reserved slot lets that call through. Dropping it removes the slot.
    #[rstest::rstest]
    fn release_preserves_verification_order(#[values(false, true)] release: bool) {
        // Only the second gate will hold a response.
        let mut app = MockApplication::new();
        let mut gates = app.gate_verifications(2);
        let mut second = gates.pop().unwrap();
        let mut first = gates.pop();
        if release {
            first.as_mut().unwrap().release();
        } else {
            drop(first.take());
        }

        // Releasing the result leaves the start notification pending.
        let mut started = first.as_mut().map(|gate| Box::pin(gate.wait_started()));
        if let Some(wait) = &mut started {
            assert!(wait.now_or_never().is_none());
        }

        // The two calls arrive after the first gate was released or dropped.
        let parent = Sha256::hash(&[b"parent"]);
        let mut verify = |height| {
            let context =
                Context::new(Epoch::zero(), ChainId::new(0), Height::new(height), parent).unwrap();
            app.verify(context, Sha256::hash(&[b"body"]), History::suffix([parent]))
        };
        let mut one = verify(1);
        if let Some(wait) = started {
            assert!(wait.now_or_never().is_some());
        }
        let mut two = verify(2);
        let (ready, held) = if release {
            (&mut one, &mut two)
        } else {
            (&mut two, &mut one)
        };
        assert_eq!(ready.try_recv(), Ok(true));
        assert_eq!(held.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        second.release();
        assert_eq!(held.try_recv(), Ok(true));
        assert!(second.wait_started().now_or_never().is_some());
    }

    #[test]
    fn build_policy_spends_permits_then_declines() {
        let mut policy = BuildPolicy::Permitted(1);
        assert!(policy.permit());
        assert!(!policy.permit());
        assert!(!policy.permit());
        let mut policy = BuildPolicy::Continuous;
        assert!(policy.permit());
        assert!(policy.permit());
    }

    #[test]
    fn pending_declines_survive_build_policy_setters() {
        let application = MockApplication::builder().decline(2).build();
        application.pause_building();
        application.permit_builds(1);
        let mut control = application.control.lock();
        assert!(!control.permit_build());
        assert!(!control.permit_build());
        assert!(control.permit_build());
        assert!(!control.permit_build());
    }
}
