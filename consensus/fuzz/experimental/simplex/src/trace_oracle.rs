//! The tracing oracle of clean all-honest Standard, audit and Chaos runs.
//!
//! A run with a valid configuration, no Byzantine participant, the
//! always-certifying application, no notarize omission and no trusted
//! continuation runs honest engines only, over the fuzz block relay. Its
//! network faults (partitions, degraded links, clogs, slow links, withheld
//! blocks) delay or drop messages but never change one. In such a run a few
//! `WARN` events of the voter can only follow a misbehaving proposer or
//! application, so each Standard or audit run of that profile collects its
//! `WARN` and `ERROR` events and fails if one of them is a [`FORBIDDEN_SITES`]
//! entry. An event matches an entry only when its level, target, and message
//! all equal the entry's: no prefix, substring, or field matching.
//!
//! A Chaos episode, in one runtime or on hosts, pins the same profile over
//! the mock application, and crashes, tears and restarts its engines; it
//! forbids the [`CHAOS_FORBIDDEN_SITES`].
//!
//! See `consensus/fuzz/experimental/specs/clean-profile-tracing-oracle.md`.

use commonware_consensus_fuzz_core::{CertifyChoice, Configuration};
use commonware_runtime::telemetry::traces::collector::{
    CollectingLayer, RecordedEvent, TraceStorage,
};
use tracing::{Dispatch, Level, dispatcher, level_filters::LevelFilter};
use tracing_subscriber::{Layer as _, filter::filter_fn, layer::SubscriberExt as _};

/// A `WARN` or `ERROR` event a clean all-honest run never emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForbiddenSite {
    pub(crate) level: Level,
    pub(crate) target: &'static str,
    pub(crate) message: &'static str,
}

impl ForbiddenSite {
    /// Whether `event` is this site: level, target, and message all equal.
    fn matches(&self, event: &RecordedEvent) -> bool {
        event.level == self.level
            && event.target == self.target
            && event.metadata.content == self.message
    }
}

/// The module path the voter actor's events carry as their target.
const VOTER_ACTOR: &str = "commonware_consensus::simplex::actors::voter::actor";

/// The module path the voter's per-view slot events carry as their target.
const VOTER_SLOT: &str = "commonware_consensus::simplex::actors::voter::slot";

/// The module path the voter state's events carry as their target.
const VOTER_STATE: &str = "commonware_consensus::simplex::actors::voter::state";

/// The application answered a verification with false. The fuzz block relay,
/// and the mock application of the Chaos runners, do so only for contents that
/// do not decode or name another round or parent than the proposal, and every
/// proposer is honest.
const ACTOR_VERIFICATION: ForbiddenSite = ForbiddenSite {
    level: Level::WARN,
    target: VOTER_ACTOR,
    message: "proposal failed verification",
};

/// The application answered a certification with false, which the
/// always-certifying application never does.
const ACTOR_CERTIFICATION: ForbiddenSite = ForbiddenSite {
    level: Level::WARN,
    target: VOTER_ACTOR,
    message: "proposal failed certification",
};

/// A view's slot already held another verified proposal. With no
/// equivocating proposer and no restarted engine, a view has one proposal.
const SLOT_POPULATED: ForbiddenSite = ForbiddenSite {
    level: Level::WARN,
    target: VOTER_SLOT,
    message: "ignoring verified proposal because slot already populated",
};

/// A proposal's ancestry is permanently invalid: its parent is not before it,
/// an intra-term proposal skips a view, or its parent is below the last
/// finalized view. An honest leader builds on the previous view inside a term
/// and, at a term start, on a certified view after which a nullification
/// covers every view, each nullification the rest of its term. A node that
/// voted to nullify a view votes to finalize no view from there to the end of
/// its term, so in an all-honest run, where a nullify quorum and a finalize
/// quorum share a signer, no covered view is finalized.
const STATE_VERIFICATION: ForbiddenSite = ForbiddenSite {
    level: Level::WARN,
    target: VOTER_STATE,
    message: "proposal failed verification",
};

/// The ancestry rules of [`STATE_VERIFICATION`], checked again before
/// certification.
const STATE_PRECHECK: ForbiddenSite = ForbiddenSite {
    level: Level::WARN,
    target: VOTER_STATE,
    message: "proposal failed certification precheck",
};

/// The sites the oracle forbids in a clean all-honest Standard or audit run.
pub(crate) const FORBIDDEN_SITES: &[ForbiddenSite] = &[
    ACTOR_VERIFICATION,
    ACTOR_CERTIFICATION,
    SLOT_POPULATED,
    STATE_VERIFICATION,
    STATE_PRECHECK,
];

/// The sites the oracle forbids in a Chaos episode: [`FORBIDDEN_SITES`]
/// without [`SLOT_POPULATED`], whose argument holds only for an engine that
/// never restarted. A restarted engine fills its slots from its journal
/// (`Round::replay`), which that argument does not cover.
///
/// The arguments of the other four sites hold under the episode's crashes,
/// torn writes, restarts and storage faults. Every incarnation of every
/// engine is honest and has the always-certifying application
/// (`chaos::runner::pin_input`). The voter broadcasts its votes only after the
/// journal sync that covers them, so a crash, a tear or a failed operation
/// loses only votes no peer received, and each restart, under the suspended
/// syncs of the Chaos entries, checks that the journal holds every vote its
/// reporter saw (`check_durable_restart`). A storage fault victim that a
/// failed operation stopped restarts on its durable storage, and one whose
/// journal a bit flip changed stays down to the end. A restarted engine
/// therefore votes as an honest engine that rejoined late, and its replay
/// restores its journaled votes, certificates and certification verdicts
/// without asking the application.
pub(crate) const CHAOS_FORBIDDEN_SITES: &[ForbiddenSite] = &[
    ACTOR_VERIFICATION,
    ACTOR_CERTIFICATION,
    STATE_VERIFICATION,
    STATE_PRECHECK,
];

/// Whether a run is clean and all honest, so the oracle applies: its
/// configuration is valid, it has no Byzantine participant, every engine
/// certifies with [`CertifyChoice::Always`], no node omits notarize votes
/// (`notarize_omission`), and it is not a trusted continuation (`hooked`).
pub(crate) fn is_clean_all_honest(
    configuration: &Configuration,
    certify: CertifyChoice,
    notarize_omission: bool,
    hooked: bool,
) -> bool {
    configuration.is_valid()
        && configuration.faults == 0
        && matches!(certify, CertifyChoice::Always)
        && !notarize_omission
        && !hooked
}

/// A dispatcher that stores every `WARN` and `ERROR` event in `store`.
pub(crate) fn oracle_dispatch(store: TraceStorage) -> Dispatch {
    let filter = filter_fn(|metadata| metadata.is_event() && *metadata.level() <= Level::WARN)
        .with_max_level_hint(LevelFilter::WARN);
    Dispatch::new(
        tracing_subscriber::registry().with(CollectingLayer::new(store).with_filter(filter)),
    )
}

/// Panics on the first of `events` that is one of `sites`.
pub(crate) fn check_events(events: &[RecordedEvent], sites: &[ForbiddenSite]) {
    for event in events {
        if let Some(site) = sites.iter().find(|site| site.matches(event)) {
            panic!(
                "TRACING-ORACLE violated: forbidden tracing event [{}] {}: {} (fields={:?})",
                site.level, site.target, site.message, event.metadata.fields
            );
        }
    }
}

/// [`run_checked_with_sites`] over [`FORBIDDEN_SITES`].
pub(crate) fn run_checked<T>(armed: bool, run: impl FnOnce(Option<&Dispatch>) -> T) -> T {
    run_checked_with_sites(armed, FORBIDDEN_SITES, run)
}

/// Run `run`, then check what it emitted against `sites` when `armed`;
/// unarmed, `run` runs with no collector.
///
/// Armed, the oracle collects on this thread while `run` runs, and `run` gets
/// its dispatcher to tee per-node subscribers into. The deterministic runtime
/// polls every task of every host on the thread that runs it, so a runtime
/// started inside `run` reports every engine's events here.
pub(crate) fn run_checked_with_sites<T>(
    armed: bool,
    sites: &[ForbiddenSite],
    run: impl FnOnce(Option<&Dispatch>) -> T,
) -> T {
    if !armed {
        return run(None);
    }
    let store = TraceStorage::default();
    let dispatch = oracle_dispatch(store.clone());
    let output = dispatcher::with_default(&dispatch, || run(Some(&dispatch)));
    check_events(&store.get_all(), sites);
    output
}

/// Test-only faults in one honest engine, which make its voter emit a
/// forbidden event, or its node sign what a correct one never signs, in a live
/// run.
#[cfg(test)]
pub(crate) mod plant {
    use bytes::Bytes;
    use commonware_actor::Feedback;
    use commonware_codec::{Encode, ReadExt as _};
    use commonware_consensus::{
        Automaton, CertifiableAutomaton, Handoff, Reporter, Viewable as _,
        simplex::{
            elector::{Config as ElectorConfig, Elector, Mode as _},
            mocks::reporter,
            types::{Activity, Notarize, Proposal, Vote},
        },
        types::{Attributable as _, Round, View},
    };
    use commonware_consensus_fuzz_core::{HarnessReporter, PublicKeyOf, simplex::Simplex};
    use commonware_cryptography::{certificate::Roster as _, sha256::Digest as Sha256Digest};
    use commonware_runtime::{Handle, Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::{
        channel::{fallible::OneshotExt as _, oneshot},
        sync::Mutex,
    };
    use futures::future::Either;
    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, BTreeSet},
        future::{Future, Ready, ready},
        sync::Arc,
    };

    /// What the planted engine does wrong.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        /// Its automaton answers every verification with false at once.
        Verify,
        /// Its automaton answers every certification with false at once.
        Certify,
        /// Its node accepts a second proposal in a view: after notarizing one
        /// proposal, it also notarizes each other proposal with the same
        /// parent that the view's leader sends it. The leader is the one a
        /// schedule fixed when the elector is built names.
        AcceptSecond,
    }

    /// Sends an encoded vote from the planted node to every participant.
    type VoteSender = Box<dyn FnMut(Bytes) + Send>;

    thread_local! {
        static PLANTED: Cell<Option<(usize, Fault)>> = const { Cell::new(None) };
        /// The planted node's vote sender ([`send_with`]), until its
        /// reporter takes it.
        static SEND: RefCell<Option<VoteSender>> = const { RefCell::new(None) };
    }

    /// Gives the planted node of [`Fault::AcceptSecond`] its vote sender,
    /// which its reporter takes when it is built, so the sender lives no
    /// longer than the engine.
    pub(crate) fn send_with(send: impl FnMut(Bytes) + Send + 'static) {
        SEND.with_borrow_mut(|slot| *slot = Some(Box::new(send)));
    }

    /// Emits the voter state's certification precheck warning, a site of
    /// [`super::CHAOS_FORBIDDEN_SITES`].
    pub(crate) fn chaos_site() {
        tracing::warn!(
            target: super::VOTER_STATE,
            "proposal failed certification precheck"
        );
    }

    /// Emits the voter slot's warning, a site of [`super::FORBIDDEN_SITES`]
    /// that a chaos episode does not forbid.
    pub(crate) fn slot_site() {
        tracing::warn!(
            target: super::VOTER_SLOT,
            "ignoring verified proposal because slot already populated"
        );
    }

    /// Spawns on `context` a task that emits [`chaos_site`], as a voter
    /// running on `context` would.
    pub(crate) fn emit_chaos_site(context: &deterministic::Context) {
        context
            .child("planted_event")
            .spawn(|_| async { chaos_site() });
    }

    /// Plant `fault` in the application of the honest engine at participant
    /// `index` until the returned guard drops, which restores what was
    /// planted before, also when the test unwinds.
    pub(crate) fn fail(index: usize, fault: Fault) -> Armed {
        Armed {
            previous: PLANTED.replace(Some((index, fault))),
        }
    }

    /// Guard of [`fail`].
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Armed {
        previous: Option<(usize, Fault)>,
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            PLANTED.set(self.previous);
            SEND.with_borrow_mut(|send| *send = None);
        }
    }

    /// The fault planted in the honest engine at participant `index`, if any.
    pub(crate) fn fault(index: usize) -> Option<Fault> {
        PLANTED
            .get()
            .and_then(|(planted, fault)| (planted == index).then_some(fault))
    }

    /// Watches each activity of the planted node of [`Fault::AcceptSecond`].
    type Watch<A> = Box<dyn FnMut(&A) + Send>;

    /// A [`Watch`] that the clones of one reporter share.
    type Acceptor<A> = Arc<Mutex<Watch<A>>>;

    /// A reporter whose automaton answers false at once where the planted
    /// [`Fault`] says and otherwise passes through to `R`'s, and whose node
    /// accepts a second proposal where it says so.
    pub(crate) struct Faulty<R: Reporter> {
        pub(crate) inner: R,
        accept: Option<Acceptor<R::Activity>>,
    }

    impl<R: Reporter> Clone for Faulty<R> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                accept: self.accept.clone(),
            }
        }
    }

    impl<R: Reporter> Reporter for Faulty<R> {
        type Activity = R::Activity;

        fn report(&mut self, activity: Self::Activity) -> Feedback {
            if let Some(accept) = &self.accept {
                (accept.lock())(&activity);
            }
            self.inner.report(activity)
        }
    }

    /// The two notarizes of `evidence`, in the order of its encoding.
    fn conflicting<S: commonware_consensus::simplex::scheme::Scheme<Sha256Digest>>(
        evidence: &impl Encode,
    ) -> Option<(Notarize<S, Sha256Digest>, Notarize<S, Sha256Digest>)> {
        let mut bytes = evidence.encode();
        let first = Notarize::read(&mut bytes).ok()?;
        let second = Notarize::read(&mut bytes).ok()?;
        Some((first, second))
    }

    /// The acceptor of [`Fault::AcceptSecond`] for a node signing with
    /// `config`'s scheme: it records the node's own notarize and the proposals
    /// the leader of each view sends, and signs and sends each such proposal
    /// that differs from its own and has the same parent, once.
    fn acceptor<P: Simplex, EC: ElectorConfig<P::Scheme>>(
        config: &reporter::Config<P::Scheme, EC>,
    ) -> Watch<Activity<P::Scheme, Sha256Digest>> {
        let scheme = config.scheme.clone();
        let me = scheme.me().map(|me| me.index());
        let elector = config.elector.clone().build(&config.participants);
        let mut own: BTreeMap<View, Proposal<Sha256Digest>> = BTreeMap::new();
        let mut offered: BTreeMap<View, Vec<Proposal<Sha256Digest>>> = BTreeMap::new();
        let mut signed: BTreeSet<(View, Sha256Digest)> = BTreeSet::new();
        let mut send = SEND.with_borrow_mut(Option::take);
        Box::new(move |activity| {
            let leader = |round: Round| {
                elector.elect(
                    round,
                    <EC::Elector as Elector<P::Scheme>>::Mode::input(None),
                )
            };
            let mut notarizes = Vec::new();
            match activity {
                Activity::Notarize(vote) => notarizes.push(vote.clone()),
                Activity::ConflictingNotarize(evidence) => {
                    if let Some((first, second)) = conflicting::<P::Scheme>(evidence) {
                        notarizes.push(first);
                        notarizes.push(second);
                    }
                }
                _ => return,
            }
            let mut views = BTreeSet::new();
            for vote in notarizes {
                let view = vote.view();
                if Some(vote.signer()) == me {
                    own.insert(view, vote.proposal);
                } else if vote.signer() == leader(vote.proposal.round) {
                    offered.entry(view).or_default().push(vote.proposal);
                } else {
                    continue;
                }
                views.insert(view);
            }
            for view in views {
                let (Some(mine), Some(proposals)) = (own.get(&view), offered.get(&view)) else {
                    continue;
                };
                for proposal in proposals {
                    if proposal.payload == mine.payload
                        || proposal.parent != mine.parent
                        || !signed.insert((view, proposal.payload))
                    {
                        continue;
                    }
                    if let (Some(send), Some(vote)) =
                        (send.as_mut(), Notarize::sign(&scheme, proposal.clone()))
                    {
                        send(Vote::<P::Scheme, Sha256Digest>::Notarize(vote).encode());
                    }
                }
            }
        })
    }

    impl<P, EC, M, R> HarnessReporter<P, EC, M> for Faulty<R>
    where
        P: Simplex,
        EC: ElectorConfig<P::Scheme>,
        R: HarnessReporter<P, EC, M>,
    {
        type Automaton = Failing<R::Automaton>;

        // Built while the plant is armed: the engine is spawned for it.
        fn create(
            context: deterministic::Context,
            observer: PublicKeyOf<P>,
            config: reporter::Config<P::Scheme, EC>,
        ) -> Self {
            let accept = matches!(PLANTED.get(), Some((_, Fault::AcceptSecond)))
                .then(|| Arc::new(Mutex::new(acceptor::<P, EC>(&config))));
            Self {
                inner: R::create(context, observer, config),
                accept,
            }
        }

        // Built while the plant is armed: the engine is spawned for it.
        fn automaton(&self, context: &deterministic::Context, application: M) -> Self::Automaton {
            let (_, fault) = PLANTED
                .get()
                .expect("a faulty engine is spawned for a plant");
            Failing {
                inner: self.inner.automaton(context, application),
                fault,
            }
        }

        fn new_incarnation(&self, generation: u32) {
            self.inner.new_incarnation(generation);
        }

        fn keep_engine(&self, engine: Handle<()>) {
            self.inner.keep_engine(engine);
        }
    }

    /// An automaton that answers false at once where `fault` says.
    #[derive(Clone)]
    pub(crate) struct Failing<A> {
        inner: A,
        fault: Fault,
    }

    /// A receiver that already holds false.
    fn rejected() -> Ready<oneshot::Receiver<bool>> {
        let (sender, receiver) = oneshot::channel();
        sender.send_lossy(false);
        ready(receiver)
    }

    impl<A: Automaton> Automaton for Failing<A> {
        type Context = A::Context;
        type Digest = A::Digest;

        fn propose(
            &mut self,
            context: Self::Context,
        ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
            self.inner.propose(context)
        }

        fn verify(
            &mut self,
            context: Self::Context,
            payload: Self::Digest,
        ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
            match self.fault {
                Fault::Verify => Either::Left(rejected()),
                Fault::Certify | Fault::AcceptSecond => {
                    Either::Right(self.inner.verify(context, payload))
                }
            }
        }
    }

    impl<A: CertifiableAutomaton> CertifiableAutomaton for Failing<A> {
        fn prepare(
            &mut self,
            context: Self::Context,
        ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
            self.inner.prepare(context)
        }

        fn certify(
            &mut self,
            round: Round,
            payload: Self::Digest,
        ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
            match self.fault {
                Fault::Certify => Either::Left(rejected()),
                Fault::Verify | Fault::AcceptSecond => {
                    Either::Right(self.inner.certify(round, payload))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::types::View;
    use commonware_consensus_fuzz_core::{N4F0C4, N4F1C3};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// The events `emit` produces under the oracle's dispatcher.
    fn collected(emit: impl FnOnce()) -> Vec<RecordedEvent> {
        let store = TraceStorage::default();
        let dispatch = oracle_dispatch(store.clone());
        dispatcher::with_default(&dispatch, emit);
        store.get_all().to_vec()
    }

    /// The panic message of `run`, if it panics.
    fn panic_message(run: impl FnOnce()) -> Option<String> {
        catch_unwind(AssertUnwindSafe(run)).err().map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .expect("the oracle panics with a formatted message")
        })
    }

    /// The panic message of [`check_events`] over `events` and `sites`, if it
    /// panics.
    fn violation_of(events: &[RecordedEvent], sites: &[ForbiddenSite]) -> Option<String> {
        panic_message(|| check_events(events, sites))
    }

    /// The panic message of [`check_events`] over `events` and
    /// [`FORBIDDEN_SITES`], if it panics.
    fn violation(events: &[RecordedEvent]) -> Option<String> {
        violation_of(events, FORBIDDEN_SITES)
    }

    /// Emits one event at `site`, with the fields its voter logs.
    fn emit(site: &ForbiddenSite) {
        match (site.target, site.message) {
            (
                "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed verification",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                round = 3,
                "proposal failed verification"
            ),
            (
                "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed certification",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                round = 3,
                "proposal failed certification"
            ),
            (
                "commonware_consensus::simplex::actors::voter::slot",
                "ignoring verified proposal because slot already populated",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::slot",
                "ignoring verified proposal because slot already populated"
            ),
            (
                "commonware_consensus::simplex::actors::voter::state",
                "proposal failed verification",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::state",
                round = 3,
                err = "parent before finalized",
                "proposal failed verification"
            ),
            (
                "commonware_consensus::simplex::actors::voter::state",
                "proposal failed certification precheck",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::state",
                round = 3,
                err = "parent before finalized",
                "proposal failed certification precheck"
            ),
            (target, message) => panic!("no emitter for site {target}: {message}"),
        }
    }

    #[test]
    fn every_site_fires_on_an_exact_match() {
        assert_eq!(FORBIDDEN_SITES.len(), 5);
        for site in FORBIDDEN_SITES {
            let events = collected(|| emit(site));
            assert_eq!(events.len(), 1, "{site:?}");
            let message = violation(&events).expect("an exact match fires");
            assert!(
                message.starts_with(&format!(
                    "TRACING-ORACLE violated: forbidden tracing event [WARN] {}: {}",
                    site.target, site.message
                )),
                "{message}"
            );
        }
    }

    #[test]
    fn near_misses_do_not_fire() {
        let events = collected(|| {
            // Same message, another target.
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::slot",
                "proposal failed verification"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed certification precheck"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::resolver::actor",
                "proposal failed verification"
            );
            // Same target and message, a level the oracle does not forbid.
            tracing::error!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed certification"
            );
            tracing::error!(
                target: "commonware_consensus::simplex::actors::voter::state",
                "proposal failed verification"
            );
            // Same target, a message that only extends or abbreviates a site.
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed verification twice"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::slot",
                "ignoring verified proposal"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::state",
                "proposal failed certification"
            );
            // The allowed voter warnings an honest run may emit.
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "dropped our proposal"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::state",
                "entry certificate not found"
            );
        });
        assert_eq!(events.len(), 10, "every WARN and ERROR event is collected");
        assert_eq!(violation(&events), None);
    }

    #[test]
    fn info_and_debug_events_are_not_collected() {
        let events = collected(|| {
            tracing::info!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed verification"
            );
            tracing::debug!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed certification"
            );
            let _span = tracing::warn_span!(
                target: "commonware_consensus::simplex::actors::voter::slot",
                "simplex.voter.slot"
            )
            .entered();
        });
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn no_events_pass() {
        assert_eq!(violation(&[]), None);
    }

    #[test]
    fn only_clean_all_honest_runs_are_checked() {
        let always = CertifyChoice::Always;
        assert!(is_clean_all_honest(&N4F0C4, always, false, false));
        // A Byzantine participant.
        assert!(!is_clean_all_honest(&N4F1C3, always, false, false));
        // An invalid configuration.
        assert!(!is_clean_all_honest(
            &Configuration::new(4, 0, 3),
            always,
            false,
            false
        ));
        // A certifier other than the always-certifying one.
        for certify in [
            CertifyChoice::SingleCancel { target_idx: 0 },
            CertifyChoice::SinglePending { target_idx: 0 },
            CertifyChoice::RejectView { view: View::new(2) },
        ] {
            assert!(!is_clean_all_honest(&N4F0C4, certify, false, false));
        }
        // A notarize omission.
        assert!(!is_clean_all_honest(&N4F0C4, always, true, false));
        // A trusted continuation.
        assert!(!is_clean_all_honest(&N4F0C4, always, false, true));
    }

    #[test]
    fn unarmed_runs_install_no_collector() {
        run_checked(false, |dispatch| {
            assert!(dispatch.is_none());
            tracing::warn!(
                target: "commonware_consensus::simplex::actors::voter::actor",
                "proposal failed verification"
            );
        });
    }

    #[test]
    fn chaos_runs_forbid_every_site_but_the_slot_site() {
        assert!(
            CHAOS_FORBIDDEN_SITES
                .iter()
                .all(|site| FORBIDDEN_SITES.contains(site))
        );
        for site in FORBIDDEN_SITES {
            let fired = violation_of(&collected(|| emit(site)), CHAOS_FORBIDDEN_SITES).is_some();
            assert_eq!(fired, *site != SLOT_POPULATED, "{site:?}");
        }
    }

    #[test]
    fn an_armed_run_checks_the_sites_it_is_given() {
        run_checked_with_sites(true, CHAOS_FORBIDDEN_SITES, |dispatch| {
            assert!(dispatch.is_some());
            emit(&SLOT_POPULATED);
        });
        for (sites, site) in [
            (FORBIDDEN_SITES, SLOT_POPULATED),
            (CHAOS_FORBIDDEN_SITES, STATE_PRECHECK),
        ] {
            let message = panic_message(|| run_checked_with_sites(true, sites, |_| emit(&site)))
                .expect("a listed site fails an armed run");
            assert!(
                message.starts_with("TRACING-ORACLE violated:"),
                "{site:?}: {message}"
            );
        }
    }
}
