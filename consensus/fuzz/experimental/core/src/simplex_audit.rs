//! Fuzz-only observation of Simplex activity and automaton interactions.
//!
//! The production Simplex reporter exports complete protocol activities, but
//! the mock reporter intentionally reduces them to summary maps. This module
//! preserves the existing mock reporter behavior while retaining every
//! activity and every automaton request/result in one per-node append-only log.
//! Audited Simplex runs also record selected voter actions in that log.

use commonware_actor::Feedback;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, IndexSubscription, Monitor,
    Reporter as ReporterTrait,
    simplex::{
        elector::Config as ElectorConfig,
        mocks::reporter,
        scheme,
        types::{Activity, Context, Finalization, Notarization, Nullification},
    },
    types::{Participant, Round, View},
};
use commonware_cryptography::{Digest, certificate};
use commonware_macros::select;
use commonware_runtime::{Handle, Spawner};
use commonware_utils::{
    Array,
    channel::{fallible::OneshotExt, oneshot},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

/// Completion of an automaton request at the proxy response boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion<T> {
    /// The proxy successfully placed the returned value on consensus's response channel.
    Returned(T),
    /// The automaton dropped its response channel while consensus was still waiting.
    Closed,
    /// Consensus dropped its response receiver before the proxy could deliver a value.
    Canceled,
}

/// An automaton interaction observed at the fuzz harness boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutomatonEvent<D: Digest, P: Array> {
    PrepareRequested {
        context: Context<D, P>,
    },
    PrepareCompleted {
        context: Context<D, P>,
        outcome: Completion<Handoff<D>>,
    },
    ProposeRequested {
        context: Context<D, P>,
    },
    ProposeCompleted {
        context: Context<D, P>,
        outcome: Completion<D>,
    },
    VerifyRequested {
        context: Context<D, P>,
        payload: D,
    },
    VerifyCompleted {
        context: Context<D, P>,
        payload: D,
        outcome: Completion<bool>,
    },
    CertifyRequested {
        round: Round,
        payload: D,
    },
    CertifyCompleted {
        round: Round,
        payload: D,
        outcome: Completion<bool>,
    },
}

/// A complete fuzz observation from the Reporter, automaton, or voter trace.
#[derive(Clone, Debug)]
pub enum Event<S: certificate::Attester, D: Digest> {
    /// A Simplex activity together with the mock reporter's validity verdict.
    Activity {
        valid: bool,
        activity: Activity<S, D>,
    },
    /// A request to or result from the application automaton.
    Automaton(AutomatonEvent<D, S::Name>),
    /// A voter action observed before its state update or vote publication.
    VoterTrace {
        kind: VoterTraceKind,
        round: Round,
        /// The voted proposal's parent view, for an own notarize trace.
        parent: Option<View>,
    },
}

/// Voter actions whose task order is needed to audit rejected certifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoterTraceKind {
    /// The voter is about to record a failed certification verdict.
    CertifyFailed,
    /// The voter is broadcasting its notarize vote.
    Notarize,
    /// The voter is broadcasting its finalize vote.
    Finalize,
}

/// One item in a node's append-only audit history.
#[derive(Clone, Debug)]
pub struct RecordedEvent<S: certificate::Attester, D: Digest> {
    pub sequence: u64,
    pub generation: u32,
    pub event: Event<S, D>,
}

/// Shared append-only history for one validator identity.
pub struct AuditLog<S: certificate::Attester, D: Digest> {
    observer: S::Name,
    state: Arc<Mutex<AuditState<S, D>>>,
}

struct AuditState<S: certificate::Attester, D: Digest> {
    generation: u32,
    events: Vec<RecordedEvent<S, D>>,
    /// Whether the engine's application results reach this log (see
    /// [`AuditLog::records_application`]).
    application: bool,
}

impl<S: certificate::Attester, D: Digest> Clone for AuditLog<S, D> {
    fn clone(&self) -> Self {
        Self {
            observer: self.observer.clone(),
            state: self.state.clone(),
        }
    }
}

impl<S: certificate::Attester, D: Digest> AuditLog<S, D> {
    fn new(observer: S::Name, generation: u32) -> Self {
        Self {
            observer,
            state: Arc::new(Mutex::new(AuditState {
                generation,
                events: Vec::new(),
                application: true,
            })),
        }
    }

    /// Whether the engine's application requests and results reach this log
    /// ([`Event::Automaton`]). A log an [`ActivityRecorder`] keeps holds only the
    /// activities: its engine's automaton is not proxied, so a check that needs
    /// an application result has no evidence to read there.
    pub fn records_application(&self) -> bool {
        self.state.lock().application
    }

    /// Validator whose local engine owns this log.
    pub const fn observer(&self) -> &S::Name {
        &self.observer
    }

    /// A log of its own holding what this one holds now: later records reach
    /// only this one.
    fn snapshot(&self) -> Self {
        let state = self.state.lock();
        Self {
            observer: self.observer.clone(),
            state: Arc::new(Mutex::new(AuditState {
                generation: state.generation,
                events: state.events.clone(),
                application: state.application,
            })),
        }
    }

    /// Selects the incarnation attached to subsequently recorded events.
    pub fn set_generation(&self, generation: u32) {
        self.state.lock().generation = generation;
    }

    /// Returns a stable snapshot in report-call order.
    pub fn events(&self) -> Vec<RecordedEvent<S, D>> {
        self.state.lock().events.clone()
    }

    /// The events recorded under the generation selected last
    /// ([`Self::set_generation`]), in report-call order: what the engine
    /// running now reported, since its start. The earlier incarnations of a
    /// restarted engine recorded under lower generations.
    pub fn current_incarnation_events(&self) -> Vec<RecordedEvent<S, D>> {
        let state = self.state.lock();
        state
            .events
            .iter()
            .filter(|recorded| recorded.generation == state.generation)
            .cloned()
            .collect()
    }

    /// Number of events recorded so far, without copying them.
    pub fn len(&self) -> usize {
        self.state.lock().events.len()
    }

    /// Whether no event has been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.state.lock().events.is_empty()
    }

    pub fn record(&self, event: Event<S, D>) {
        let mut state = self.state.lock();
        let sequence = u64::try_from(state.events.len()).expect("audit history exceeds u64");
        let recorded = RecordedEvent {
            sequence,
            generation: state.generation,
            event,
        };
        state.events.push(recorded);
    }

    /// Checks only append-order metadata. Activity validity comes from the
    /// mock reporter's counters when the event is recorded; event content is
    /// not validated here.
    fn assert_history_ordering(&self) {
        let mut previous_generation = None;
        for (expected, recorded) in self.events().iter().enumerate() {
            assert_eq!(
                recorded.sequence,
                u64::try_from(expected).expect("audit history exceeds u64"),
                "audit sequence is not append-only"
            );
            if let Some(previous) = previous_generation {
                assert!(
                    recorded.generation >= previous,
                    "audit generation regressed from {previous} to {}",
                    recorded.generation
                );
            }
            previous_generation = Some(recorded.generation);
        }
    }
}

/// Fuzz Reporter that keeps the existing mock summaries and a lossless history.
///
/// Validity is derived from the inner mock reporter's invalid-activity
/// counters before and after each report, so every report that reaches those
/// counters, through a clone, a resumed reporter, or a clone of the inner
/// mock reporter, must come from one thread.
pub struct RecordingReporter<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    inner: reporter::Reporter<E, S, L, D>,
    scheme: S,
    /// Built copy of the configured elector: the inner mock keeps its own
    /// instance private, and the audit invariants need certificate-less
    /// election for views no certificate unlocked (view 1).
    elector: L::Elector,
    audit: AuditLog<S, D>,
    /// The handle of the engine this reporter serves, when its spawner keeps
    /// none of its own (see [`RecordingReporter::keep_engine`]).
    engine: Arc<Mutex<Option<Handle<()>>>>,
}

impl<E, S, L, D> Clone for RecordingReporter<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            scheme: self.scheme.clone(),
            elector: self.elector.clone(),
            audit: self.audit.clone(),
            engine: self.engine.clone(),
        }
    }
}

impl<E, S, L, D> RecordingReporter<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    /// Creates a recording layer over the existing mock Reporter.
    pub fn new(
        context: E,
        observer: S::Name,
        generation: u32,
        config: reporter::Config<S, L>,
    ) -> Self {
        Self {
            scheme: config.scheme.clone(),
            elector: config.elector.clone().build(&config.participants),
            inner: reporter::Reporter::new(context, config),
            audit: AuditLog::new(observer, generation),
            engine: Arc::default(),
        }
    }
}

/// Votes of one kind by view, then payload, then signer, as the mock reporter keeps them.
type Participation<P, D> = HashMap<View, HashMap<D, HashSet<P>>>;

/// Finalizations the mock reporter records, by view, with how often each was reported.
type Finalizations<S, D> = HashMap<View, (Finalization<S, D>, usize)>;

/// The faults the mock reporter records, by signer, then view.
type Faults<S, D> =
    HashMap<<S as certificate::Roster>::Name, HashMap<View, HashSet<Activity<S, D>>>>;

/// The records of a [RecordingReporter] without its runtime context: the mock reporter's
/// summary maps and the audit history. They hold plain data only, so they can cross a
/// runtime crash, and [RecordingReporter::resume] builds a reporter around them in the next
/// runtime. They are shared with the reporter they came from, not copied.
pub struct ReporterRecords<S: certificate::Attester, D: Digest> {
    leaders: Arc<Mutex<HashMap<View, S::Name>>>,
    certified: Arc<Mutex<HashSet<View>>>,
    notarizes: Arc<Mutex<Participation<S::Name, D>>>,
    notarizations: Arc<Mutex<HashMap<View, Notarization<S, D>>>>,
    certifications: Arc<Mutex<HashMap<View, Notarization<S, D>>>>,
    nullifies: Arc<Mutex<HashMap<View, HashSet<S::Name>>>>,
    nullifications: Arc<Mutex<HashMap<View, Nullification<S>>>>,
    finalizes: Arc<Mutex<Participation<S::Name, D>>>,
    finalizations: Arc<Mutex<Finalizations<S, D>>>,
    faults: Arc<Mutex<Faults<S, D>>>,
    invalid_votes: Arc<Mutex<usize>>,
    invalid_certificates: Arc<Mutex<usize>>,
    audit: AuditLog<S, D>,
}

impl<E, S, L, D> RecordingReporter<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    /// The records this reporter keeps, shared with it.
    pub fn records(&self) -> ReporterRecords<S, D> {
        let inner = &self.inner;
        ReporterRecords {
            leaders: inner.leaders.clone(),
            certified: inner.certified.clone(),
            notarizes: inner.notarizes.clone(),
            notarizations: inner.notarizations.clone(),
            certifications: inner.certifications.clone(),
            nullifies: inner.nullifies.clone(),
            nullifications: inner.nullifications.clone(),
            finalizes: inner.finalizes.clone(),
            finalizations: inner.finalizations.clone(),
            faults: inner.faults.clone(),
            invalid_votes: inner.invalid_votes.clone(),
            invalid_certificates: inner.invalid_certificates.clone(),
            audit: self.audit.clone(),
        }
    }

    /// A reporter on `context` that keeps `records`: what it records from now on joins
    /// what the reporter they came from recorded. Its subscriptions start anew, from view
    /// zero, so a caller that tracks finalizations across a runtime crash must drain its
    /// monitors before the crash and carry what they held.
    pub fn resume(
        context: E,
        config: reporter::Config<S, L>,
        records: ReporterRecords<S, D>,
    ) -> Self {
        let scheme = config.scheme.clone();
        let elector = config.elector.clone().build(&config.participants);
        let mut inner = reporter::Reporter::new(context, config);
        inner.leaders = records.leaders;
        inner.certified = records.certified;
        inner.notarizes = records.notarizes;
        inner.notarizations = records.notarizations;
        inner.certifications = records.certifications;
        inner.nullifies = records.nullifies;
        inner.nullifications = records.nullifications;
        inner.finalizes = records.finalizes;
        inner.finalizations = records.finalizations;
        inner.faults = records.faults;
        inner.invalid_votes = records.invalid_votes;
        inner.invalid_certificates = records.invalid_certificates;
        Self {
            inner,
            scheme,
            elector,
            audit: records.audit,
            engine: Arc::default(),
        }
    }
}

impl<E, S, L, D> RecordingReporter<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    /// Built copy of the configured elector.
    pub const fn elector(&self) -> &L::Elector {
        &self.elector
    }

    /// Existing mock Reporter used by legacy summaries and invariants.
    pub const fn inner(&self) -> &reporter::Reporter<E, S, L, D> {
        &self.inner
    }

    /// Shared event history used by the Reporter and automaton decorator.
    pub fn audit(&self) -> AuditLog<S, D> {
        self.audit.clone()
    }

    /// Selects the incarnation attached to subsequently recorded events.
    pub fn set_generation(&self, generation: u32) {
        self.audit.set_generation(generation);
    }

    /// The signing scheme of the participant whose engine reports here.
    pub const fn scheme(&self) -> &S {
        &self.scheme
    }

    /// The participant whose engine reports here, if its scheme can sign.
    pub fn me(&self) -> Option<Participant> {
        self.scheme.me().map(|me| me.index())
    }

    /// Keeps the handle of the engine this reporter serves, replacing any
    /// earlier one, for [`Self::engine_returned`].
    pub fn keep_engine(&self, engine: Handle<()>) {
        *self.engine.lock() = Some(engine);
    }

    /// Whether the engine kept by [`Self::keep_engine`] returned on its own
    /// (see [`crate::returned`]).
    pub fn engine_returned(&self) -> bool {
        crate::returned(&mut self.engine.lock())
    }

    /// A copy of this reporter's records as they are now, for checks: its
    /// summary maps and history are its own, so what this reporter records
    /// later does not reach it. Nothing reports to a snapshot.
    pub fn snapshot(&self) -> Self {
        fn copy<T: Clone>(shared: &Arc<Mutex<T>>) -> Arc<Mutex<T>> {
            Arc::new(Mutex::new(shared.lock().clone()))
        }
        let mut inner = self.inner.clone();
        inner.leaders = copy(&self.inner.leaders);
        inner.certified = copy(&self.inner.certified);
        inner.notarizes = copy(&self.inner.notarizes);
        inner.notarizations = copy(&self.inner.notarizations);
        inner.certifications = copy(&self.inner.certifications);
        inner.nullifies = copy(&self.inner.nullifies);
        inner.nullifications = copy(&self.inner.nullifications);
        inner.finalizes = copy(&self.inner.finalizes);
        inner.finalizations = copy(&self.inner.finalizations);
        inner.faults = copy(&self.inner.faults);
        inner.invalid_votes = copy(&self.inner.invalid_votes);
        inner.invalid_certificates = copy(&self.inner.invalid_certificates);
        Self {
            inner,
            scheme: self.scheme.clone(),
            elector: self.elector.clone(),
            audit: self.audit.snapshot(),
            engine: Arc::default(),
        }
    }
}

/// Clones the Arc-backed summary reporters expected by existing invariants.
pub fn summaries<E, S, L, D>(
    reporters: &[RecordingReporter<E, S, L, D>],
) -> Vec<reporter::Reporter<E, S, L, D>>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    for reporter in reporters {
        reporter.audit.assert_history_ordering();
    }
    reporters
        .iter()
        .map(|reporter| reporter.inner().clone())
        .collect()
}

impl<E, S, L, D> ReporterTrait for RecordingReporter<E, S, L, D>
where
    E: CryptoRng + Send + Sync + 'static,
    S: scheme::Scheme<D>,
    L: ElectorConfig<S>,
    D: Digest,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        // The mock verifies each activity once with the runtime RNG and
        // increments `invalid_votes` or `invalid_certificates` on failure.
        // Under the single-threaded deterministic runtime no other report
        // can interleave, so unchanged counters mean the activity verified.
        let invalid_votes = *self.inner.invalid_votes.lock();
        let invalid_certificates = *self.inner.invalid_certificates.lock();
        let feedback = self.inner.report(activity.clone());
        let valid = *self.inner.invalid_votes.lock() == invalid_votes
            && *self.inner.invalid_certificates.lock() == invalid_certificates;
        self.audit.record(Event::Activity { valid, activity });
        feedback
    }
}

impl<E, S, L, D> Monitor for RecordingReporter<E, S, L, D>
where
    E: CryptoRng + Send + Sync + 'static,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    type Index = View;

    async fn subscribe(&mut self) -> (Self::Index, IndexSubscription<Self::Index>) {
        self.inner.subscribe().await
    }
}

/// A [RecordingReporter] whose engine keeps its automaton unwrapped: the drivers
/// that are not audited record every activity without the automaton proxy
/// changing their runs.
pub struct ActivityRecorder<E, S, L, D>(RecordingReporter<E, S, L, D>)
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest;

impl<E, S, L, D> Clone for ActivityRecorder<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<E, S, L, D> ActivityRecorder<E, S, L, D>
where
    E: CryptoRng,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    /// Creates a recording layer over the existing mock Reporter, whose log
    /// holds no application result ([`AuditLog::records_application`]).
    pub fn new(context: E, observer: S::Name, config: reporter::Config<S, L>) -> Self {
        let recording = RecordingReporter::new(context, observer, 0, config);
        recording.audit.state.lock().application = false;
        Self(recording)
    }

    /// The recording reporter holding the summaries and the history.
    pub const fn recording(&self) -> &RecordingReporter<E, S, L, D> {
        &self.0
    }
}

impl<E, S, L, D> ReporterTrait for ActivityRecorder<E, S, L, D>
where
    E: CryptoRng + Send + Sync + 'static,
    S: scheme::Scheme<D>,
    L: ElectorConfig<S>,
    D: Digest,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.0.report(activity)
    }
}

impl<E, S, L, D> Monitor for ActivityRecorder<E, S, L, D>
where
    E: CryptoRng + Send + Sync + 'static,
    S: certificate::Attester,
    L: ElectorConfig<S>,
    D: Digest,
{
    type Index = View;

    async fn subscribe(&mut self) -> (Self::Index, IndexSubscription<Self::Index>) {
        self.0.subscribe().await
    }
}

/// Automaton decorator that records requests and their delivered outcomes.
pub struct RecordingAutomaton<E, A, S, D>
where
    S: certificate::Attester,
    D: Digest,
{
    context: Arc<Mutex<E>>,
    inner: A,
    audit: AuditLog<S, D>,
}

impl<E, A, S, D> Clone for RecordingAutomaton<E, A, S, D>
where
    A: Clone,
    S: certificate::Attester,
    D: Digest,
{
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            inner: self.inner.clone(),
            audit: self.audit.clone(),
        }
    }
}

impl<E, A, S, D> RecordingAutomaton<E, A, S, D>
where
    E: Spawner,
    A: CertifiableAutomaton<Context = Context<D, S::Name>, Digest = D>,
    S: certificate::Attester,
    D: Digest,
{
    pub fn new(context: E, inner: A, audit: AuditLog<S, D>) -> Self {
        Self {
            context: Arc::new(Mutex::new(context)),
            inner,
            audit,
        }
    }

    fn proxy<T, F>(&self, receiver: oneshot::Receiver<T>, completed: F) -> oneshot::Receiver<T>
    where
        T: Clone + Send + 'static,
        F: FnOnce(Completion<T>) -> AutomatonEvent<D, S::Name> + Send + 'static,
    {
        let (mut sender, output) = oneshot::channel();
        let audit = self.audit.clone();
        self.context
            .lock()
            .child("automaton_response")
            .spawn(move |_| async move {
                select! {
                    result = receiver => {
                        match result {
                            Ok(value) => {
                                let completion = if sender.send_lossy(value.clone()) {
                                    Completion::Returned(value)
                                } else {
                                    Completion::Canceled
                                };
                                audit.record(Event::Automaton(completed(completion)));
                            }
                            Err(_) => {
                                let completion = if sender.is_closed() {
                                    Completion::Canceled
                                } else {
                                    Completion::Closed
                                };
                                audit.record(Event::Automaton(completed(completion)));
                            }
                        }
                    },
                    _ = sender.closed() => {
                        audit.record(Event::Automaton(completed(Completion::Canceled)));
                    },
                }
            });
        output
    }
}

impl<E, A, S, D> Automaton for RecordingAutomaton<E, A, S, D>
where
    E: Spawner,
    A: CertifiableAutomaton<Context = Context<D, S::Name>, Digest = D>,
    S: certificate::Attester,
    D: Digest,
{
    type Context = Context<D, S::Name>;
    type Digest = D;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        self.audit
            .record(Event::Automaton(AutomatonEvent::ProposeRequested {
                context: context.clone(),
            }));
        let completion_context = context.clone();
        let receiver = self.inner.propose(context).await;
        self.proxy(receiver, move |outcome| AutomatonEvent::ProposeCompleted {
            context: completion_context,
            outcome,
        })
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        self.audit
            .record(Event::Automaton(AutomatonEvent::VerifyRequested {
                context: context.clone(),
                payload,
            }));
        let completion_context = context.clone();
        let receiver = self.inner.verify(context, payload).await;
        self.proxy(receiver, move |outcome| AutomatonEvent::VerifyCompleted {
            context: completion_context,
            payload,
            outcome,
        })
    }
}

impl<E, A, S, D> CertifiableAutomaton for RecordingAutomaton<E, A, S, D>
where
    E: Spawner,
    A: CertifiableAutomaton<Context = Context<D, S::Name>, Digest = D>,
    S: certificate::Attester,
    D: Digest,
{
    async fn prepare(
        &mut self,
        context: Self::Context,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        self.audit
            .record(Event::Automaton(AutomatonEvent::PrepareRequested {
                context: context.clone(),
            }));
        let completion_context = context.clone();
        let receiver = self.inner.prepare(context).await;
        self.proxy(receiver, move |outcome| AutomatonEvent::PrepareCompleted {
            context: completion_context,
            outcome,
        })
    }

    async fn certify(&mut self, round: Round, payload: Self::Digest) -> oneshot::Receiver<bool> {
        self.audit
            .record(Event::Automaton(AutomatonEvent::CertifyRequested {
                round,
                payload,
            }));
        let receiver = self.inner.certify(round, payload).await;
        self.proxy(receiver, move |outcome| AutomatonEvent::CertifyCompleted {
            round,
            payload,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex_certificate_mock as cert_mock;
    use commonware_consensus::{
        Viewable as _,
        simplex::{
            elector::RoundRobin,
            mocks::reporter::Config as ReporterConfig,
            scheme::ed25519 as ed25519_scheme,
            types::{
                ConflictingFinalize, ConflictingNotarize, Finalization, Finalize, Notarization,
                Notarize, Nullification, Nullify, NullifyFinalize, Proposal,
            },
        },
        types::Epoch,
    };
    use commonware_cryptography::{
        ed25519::PublicKey as Ed25519PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::{TestRng, non_empty, ordered::Set, test_rng};

    const N: u32 = 4;
    const QUORUM: usize = 3;

    type MockScheme = cert_mock::Scheme<Ed25519PublicKey>;
    type TestReporter = RecordingReporter<TestRng, MockScheme, RoundRobin, Sha256Digest>;

    fn fixture(namespace: &[u8]) -> (Vec<Ed25519PublicKey>, Vec<MockScheme>) {
        let fixture = cert_mock::fixture(&mut test_rng(), namespace, N);
        (fixture.participants, fixture.schemes)
    }

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest([byte; 32])
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::new(0), View::new(view))
    }

    fn recording_reporter() -> (TestReporter, Vec<Ed25519PublicKey>, Vec<MockScheme>) {
        let (participants, schemes) = fixture(b"simplex-audit-tests");
        let reporter = RecordingReporter::new(
            test_rng(),
            participants[0].clone(),
            0,
            ReporterConfig {
                participants: Set::try_from(participants.clone()).expect("unique keys"),
                scheme: schemes[0].clone(),
                elector: RoundRobin::default(),
            },
        );
        (reporter, participants, schemes)
    }

    #[test]
    fn reporter_retains_full_ordered_activity_history_across_generations() {
        let (mut reporter, _, schemes) = recording_reporter();
        let payload = digest(0xA);
        let proposal_a = Proposal::new(round(5), View::new(1), payload);
        let proposal_b = Proposal::new(round(5), View::new(2), payload);

        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal_a.clone()).unwrap(),
        ));
        reporter.report(Activity::Notarize(
            Notarize::sign(&schemes[0], proposal_b.clone()).unwrap(),
        ));

        let votes: Vec<_> = schemes[..QUORUM]
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal_a.clone()).unwrap())
            .collect();
        let notarization =
            Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap();
        reporter.report(Activity::Notarization(notarization.clone()));

        reporter.set_generation(1);
        reporter.report(Activity::Certification(notarization));

        // The legacy Reporter intentionally summarizes votes by (view, payload),
        // so these two full proposals occupy one summary bucket.
        let summarized = reporter.inner().notarizes.lock();
        let signers = summarized
            .get(&View::new(5))
            .and_then(|payloads| payloads.get(&payload))
            .expect("summarized vote");
        assert_eq!(signers.len(), 1);
        drop(summarized);

        let events = reporter.audit().events();
        assert_eq!(events.len(), 4);
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert_eq!(
            events
                .iter()
                .map(|event| event.generation)
                .collect::<Vec<_>>(),
            [0, 0, 0, 1]
        );

        let proposal_at = |index: usize| match &events[index].event {
            Event::Activity {
                valid: true,
                activity: Activity::Notarize(vote),
            } => &vote.proposal,
            event => panic!("unexpected event at {index}: {event:?}"),
        };
        assert_eq!(proposal_at(0), &proposal_a);
        assert_eq!(proposal_at(1), &proposal_b);
        assert!(matches!(
            &events[2].event,
            Event::Activity {
                valid: true,
                activity: Activity::Notarization(_),
            }
        ));
        assert!(matches!(
            &events[3].event,
            Event::Activity {
                valid: true,
                activity: Activity::Certification(_),
            }
        ));

        // Existing invariant inputs remain available through the wrapper.
        assert_eq!(summaries(std::slice::from_ref(&reporter)).len(), 1);
    }

    /// The current incarnation's events are those recorded since the last
    /// generation was selected; before any restart they are every event.
    #[test]
    fn current_incarnation_events_start_at_the_last_generation() {
        let (mut reporter, _, schemes) = recording_reporter();
        let notarize = |view: u64| {
            Activity::Notarize(
                Notarize::sign(
                    &schemes[1],
                    Proposal::new(round(view), View::new(view - 1), digest(0xB)),
                )
                .unwrap(),
            )
        };
        let views = |events: Vec<RecordedEvent<MockScheme, Sha256Digest>>| {
            events
                .iter()
                .map(|recorded| match &recorded.event {
                    Event::Activity { activity, .. } => activity.view().get(),
                    event => panic!("unexpected event: {event:?}"),
                })
                .collect::<Vec<_>>()
        };
        let audit = reporter.audit();
        assert!(audit.current_incarnation_events().is_empty());
        reporter.report(notarize(2));
        reporter.report(notarize(3));
        assert_eq!(views(audit.current_incarnation_events()), [2, 3]);

        reporter.set_generation(1);
        assert!(audit.current_incarnation_events().is_empty());
        reporter.report(notarize(3));
        reporter.report(notarize(4));
        assert_eq!(views(audit.current_incarnation_events()), [3, 4]);
        assert_eq!(views(audit.events()), [2, 3, 3, 4]);

        reporter.set_generation(2);
        reporter.report(notarize(5));
        assert_eq!(views(audit.current_incarnation_events()), [5]);
    }

    #[test]
    fn reporter_records_verdict_from_mock_counters() {
        type Ed25519Scheme = ed25519_scheme::Scheme<Ed25519PublicKey>;

        let valid_fixture =
            ed25519_scheme::fixture(&mut TestRng::new(0), b"simplex-audit-verdict", N);
        let forged_fixture =
            ed25519_scheme::fixture(&mut TestRng::new(0), b"simplex-audit-wrong-namespace", N);
        assert_eq!(valid_fixture.participants, forged_fixture.participants);

        let mut reporter: RecordingReporter<_, _, RoundRobin, Sha256Digest> =
            RecordingReporter::new(
                test_rng(),
                valid_fixture.participants[0].clone(),
                0,
                ReporterConfig {
                    participants: Set::try_from(valid_fixture.participants.clone())
                        .expect("unique keys"),
                    scheme: valid_fixture.schemes[0].clone(),
                    elector: RoundRobin::default(),
                },
            );

        fn is_certificate<S: certificate::Attester, D: Digest>(activity: &Activity<S, D>) -> bool {
            match activity {
                Activity::Notarization(_)
                | Activity::Certification(_)
                | Activity::Nullification(_)
                | Activity::Finalization(_) => true,
                Activity::Notarize(_)
                | Activity::Nullify(_)
                | Activity::Finalize(_)
                | Activity::ConflictingNotarize(_)
                | Activity::ConflictingFinalize(_)
                | Activity::NullifyFinalize(_) => false,
            }
        }

        let proposal_a = Proposal::new(round(5), View::new(4), digest(0xA));
        let proposal_b = Proposal::new(round(5), View::new(4), digest(0xB));
        let build_all = |schemes: &[Ed25519Scheme]| -> Vec<Activity<Ed25519Scheme, Sha256Digest>> {
            let notarizes_a: Vec<_> = schemes[..QUORUM]
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal_a.clone()).unwrap())
                .collect();
            let notarize_b = Notarize::sign(&schemes[0], proposal_b.clone()).unwrap();
            let notarization =
                Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes_a], &Sequential)
                    .unwrap();
            let nullifies: Vec<_> = schemes[..QUORUM]
                .iter()
                .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(5)).unwrap())
                .collect();
            let nullification =
                Nullification::from_nullifies(&schemes[0], non_empty![@&nullifies], &Sequential)
                    .unwrap();
            let finalizes_a: Vec<_> = schemes[..QUORUM]
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal_a.clone()).unwrap())
                .collect();
            let finalize_b = Finalize::sign(&schemes[0], proposal_b.clone()).unwrap();
            let finalization =
                Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes_a], &Sequential)
                    .unwrap();
            vec![
                Activity::Notarize(notarizes_a[0].clone()),
                Activity::Notarization(notarization.clone()),
                Activity::Certification(notarization),
                Activity::Nullify(nullifies[0].clone()),
                Activity::Nullification(nullification),
                Activity::Finalize(finalizes_a[0].clone()),
                Activity::Finalization(finalization),
                Activity::ConflictingNotarize(ConflictingNotarize::new(
                    notarizes_a[0].clone(),
                    notarize_b,
                )),
                Activity::ConflictingFinalize(ConflictingFinalize::new(
                    finalizes_a[0].clone(),
                    finalize_b,
                )),
                Activity::NullifyFinalize(NullifyFinalize::new(
                    nullifies[0].clone(),
                    finalizes_a[0].clone(),
                )),
            ]
        };

        let valid_cases = build_all(&valid_fixture.schemes);
        let forged_cases = build_all(&forged_fixture.schemes);
        let expected_notarization = match &valid_cases[1] {
            Activity::Notarization(cert) => cert.clone(),
            _ => unreachable!(),
        };

        let mut expected_invalid_votes = 0usize;
        let mut expected_invalid_certs = 0usize;
        let mut check_rng = TestRng::new(0);

        // Interleave valid and forged activities across all ten variants so valid
        // activities are tested both before and after both counters are non-zero.
        for (valid_activity, forged_activity) in valid_cases.into_iter().zip(forged_cases) {
            assert!(valid_activity.verify(&mut check_rng, &valid_fixture.schemes[0], &Sequential));
            assert_eq!(reporter.report(valid_activity), Feedback::Ok);
            assert_eq!(
                *reporter.inner().invalid_votes.lock(),
                expected_invalid_votes
            );
            assert_eq!(
                *reporter.inner().invalid_certificates.lock(),
                expected_invalid_certs
            );

            assert!(!forged_activity.verify(
                &mut check_rng,
                &valid_fixture.schemes[0],
                &Sequential
            ));
            let forged_is_cert = is_certificate(&forged_activity);
            assert_eq!(reporter.report(forged_activity), Feedback::Ok);
            if forged_is_cert {
                expected_invalid_certs += 1;
            } else {
                expected_invalid_votes += 1;
            }
            assert_eq!(
                *reporter.inner().invalid_votes.lock(),
                expected_invalid_votes
            );
            assert_eq!(
                *reporter.inner().invalid_certificates.lock(),
                expected_invalid_certs
            );
        }

        let events = reporter.audit().events();
        assert_eq!(events.len(), 20);
        for (index, recorded) in events.iter().enumerate() {
            assert_eq!(recorded.sequence, u64::try_from(index).unwrap());
            let expected_valid = index % 2 == 0;
            assert!(
                matches!(
                    &recorded.event,
                    Event::Activity { valid, .. } if *valid == expected_valid
                ),
                "event {index}: expected valid={expected_valid}, got {:?}",
                recorded.event
            );
        }
        assert_eq!(
            reporter.inner().notarizations.lock().get(&View::new(5)),
            Some(&expected_notarization)
        );
    }

    #[derive(Clone)]
    struct ImmediateAutomaton {
        proposed: Sha256Digest,
    }

    impl Automaton for ImmediateAutomaton {
        type Context = Context<Sha256Digest, Ed25519PublicKey>;
        type Digest = Sha256Digest;

        async fn propose(&mut self, _: Self::Context) -> oneshot::Receiver<Self::Digest> {
            let (sender, receiver) = oneshot::channel();
            sender.send_lossy(self.proposed);
            receiver
        }

        async fn verify(&mut self, _: Self::Context, _: Self::Digest) -> oneshot::Receiver<bool> {
            let (sender, receiver) = oneshot::channel();
            sender.send_lossy(true);
            receiver
        }
    }

    impl CertifiableAutomaton for ImmediateAutomaton {
        async fn certify(&mut self, _: Round, _: Self::Digest) -> oneshot::Receiver<bool> {
            let (sender, receiver) = oneshot::channel();
            sender.send_lossy(false);
            receiver
        }
    }

    #[test]
    fn automaton_records_each_request_and_delivered_outcome() {
        deterministic::Runner::seeded(7).start(|context| async move {
            let (participants, _) = fixture(b"simplex-audit-automaton");
            let audit: AuditLog<MockScheme, Sha256Digest> =
                AuditLog::new(participants[0].clone(), 7);
            let proposed = digest(0xA);
            let verified = digest(0xB);
            let certified = digest(0xC);
            let request_context = Context {
                round: round(5),
                leader: participants[1].clone(),
                parent: (View::new(3), digest(0xD)),
            };
            let mut automaton =
                RecordingAutomaton::new(context, ImmediateAutomaton { proposed }, audit.clone());

            assert_eq!(
                automaton
                    .propose(request_context.clone())
                    .await
                    .await
                    .unwrap(),
                proposed
            );
            assert!(
                automaton
                    .verify(request_context.clone(), verified)
                    .await
                    .await
                    .unwrap()
            );
            assert!(
                !automaton
                    .certify(request_context.round, certified)
                    .await
                    .await
                    .unwrap()
            );

            let events = audit.events();
            assert_eq!(events.len(), 6);
            assert!(
                events
                    .iter()
                    .enumerate()
                    .all(|(sequence, event)| event.sequence == sequence as u64
                        && event.generation == 7)
            );
            assert!(matches!(
                &events[0].event,
                Event::Automaton(AutomatonEvent::ProposeRequested { context })
                    if context == &request_context
            ));
            assert!(matches!(
                &events[1].event,
                Event::Automaton(AutomatonEvent::ProposeCompleted {
                    context,
                    outcome: Completion::Returned(payload),
                }) if context == &request_context && payload == &proposed
            ));
            assert!(matches!(
                &events[2].event,
                Event::Automaton(AutomatonEvent::VerifyRequested { context, payload })
                    if context == &request_context && payload == &verified
            ));
            assert!(matches!(
                &events[3].event,
                Event::Automaton(AutomatonEvent::VerifyCompleted {
                    context,
                    payload,
                    outcome: Completion::Returned(true),
                }) if context == &request_context && payload == &verified
            ));
            assert!(matches!(
                &events[4].event,
                Event::Automaton(AutomatonEvent::CertifyRequested { round, payload })
                    if round == &request_context.round && payload == &certified
            ));
            assert!(matches!(
                &events[5].event,
                Event::Automaton(AutomatonEvent::CertifyCompleted {
                    round,
                    payload,
                    outcome: Completion::Returned(false),
                }) if round == &request_context.round && payload == &certified
            ));
        });
    }

    #[test]
    fn automaton_records_canceled_when_immediate_value_cannot_be_delivered() {
        deterministic::Runner::seeded(7).start(|context| async move {
            let (participants, _) = fixture(b"simplex-audit-canceled");
            let audit: AuditLog<MockScheme, Sha256Digest> =
                AuditLog::new(participants[0].clone(), 0);
            let request_context = Context {
                round: round(5),
                leader: participants[0].clone(),
                parent: (View::new(3), digest(0xD)),
            };
            let mut automaton = RecordingAutomaton::new(
                context,
                ImmediateAutomaton {
                    proposed: digest(0xA),
                },
                audit.clone(),
            );

            let output = automaton.propose(request_context.clone()).await;
            drop(output);
            assert!(
                automaton
                    .verify(request_context.clone(), digest(0xB))
                    .await
                    .await
                    .unwrap()
            );

            let events = audit.events();
            assert!(events.iter().any(|recorded| matches!(
                &recorded.event,
                Event::Automaton(AutomatonEvent::ProposeCompleted {
                    context,
                    outcome: Completion::Canceled,
                }) if context == &request_context
            )));
        });
    }
}
