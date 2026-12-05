//! Simplex-facing wrapper (`Gated`) around marshal's [`commonware_consensus::marshal::standard::Inline`].
//!
//! ```text
//!               Simplex engine
//!                     |
//!    propose/verify   |  Relay::broadcast         Reporter::report
//!    certify          |  (Plan::Propose/Forward)  (verified certificates)
//!                     v
//!                   Gated  ---> column_sender (per-validator columns)
//!                     |    ---> NotarizationCache (insert / prune below finalized)
//!                     |    ---> SessionMailbox (rising verified views)
//!                     v
//!              marshal Inline
//! ```
//!
//! Every [`Automaton`] and [`CertifiableAutomaton`] call forwards straight to `Inline` and
//! returns immediately without waiting. View observations run on `propose`, `verify`, `certify`,
//! and verified certificates in `report`, never on speculative `prepare` calls.

use crate::{
    application::{BuiltColumns, NotarizationCache},
    column::ColumnSender,
    session::server::Mailbox as SessionMailbox,
    types::{ConsensusScheme, ValidatorKey},
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Relay, Reporter, Viewable as _,
    simplex::{
        Plan,
        types::{Activity, Context as SimplexContext},
    },
    types::{Round, View},
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::Recipients;
use commonware_utils::channel::oneshot;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

type ViewHook = Arc<dyn Fn(View) + Send + Sync>;

/// Wrapper sitting between Simplex and marshal `Inline`.
#[derive(Clone)]
pub struct Gated<I, S: ColumnSender> {
    inner: I,
    me: ValidatorKey,
    built: BuiltColumns,
    notarizations: NotarizationCache,
    column_sender: S,
    highest_view: Arc<AtomicU64>,
    on_view: Option<ViewHook>,
}

impl<I, S: ColumnSender> Gated<I, S> {
    /// Wraps `inner` with column relay and notarization cache hooks.
    pub fn new(
        inner: I,
        me: ValidatorKey,
        built: BuiltColumns,
        notarizations: NotarizationCache,
        column_sender: S,
    ) -> Self {
        Self {
            inner,
            me,
            built,
            notarizations,
            column_sender,
            highest_view: Arc::new(AtomicU64::new(0)),
            on_view: None,
        }
    }

    /// Attaches the session server mailbox so rising consensus views are pushed to subscribed
    /// user sessions.
    pub fn with_sessions(mut self, sessions: SessionMailbox) -> Self {
        self.on_view = Some(Arc::new(move |view| sessions.view_changed(view)));
        self
    }

    #[cfg(test)]
    fn with_view_recorder(mut self, views: Arc<commonware_utils::sync::Mutex<Vec<View>>>) -> Self {
        self.on_view = Some(Arc::new(move |view| views.lock().push(view)));
        self
    }

    fn observe_view(&self, view: View) {
        let raw = view.get();
        let prev = self.highest_view.fetch_max(raw, Ordering::AcqRel);
        if raw > prev
            && let Some(on_view) = &self.on_view
        {
            on_view(view);
        }
    }
}

impl<I, S> Automaton for Gated<I, S>
where
    I: Automaton<Digest = Sha256Digest, Context = SimplexContext<Sha256Digest, ValidatorKey>>,
    S: ColumnSender,
{
    type Digest = Sha256Digest;
    type Context = SimplexContext<Sha256Digest, ValidatorKey>;

    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl std::future::Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        self.observe_view(context.round.view());
        self.inner.propose(context)
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl std::future::Future<Output = oneshot::Receiver<bool>> + Send {
        self.observe_view(context.round.view());
        self.inner.verify(context, payload)
    }
}

impl<I, S> CertifiableAutomaton for Gated<I, S>
where
    I: CertifiableAutomaton<
            Digest = Sha256Digest,
            Context = SimplexContext<Sha256Digest, ValidatorKey>,
        >,
    S: ColumnSender,
{
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl std::future::Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        // Speculative handoff prepares for view v + 1 before view v has a quorum, so do not
        // advance the pushed view here.
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl std::future::Future<Output = oneshot::Receiver<bool>> + Send {
        self.observe_view(round.view());
        self.inner.certify(round, payload)
    }
}

impl<I, S> Relay for Gated<I, S>
where
    I: Relay<Digest = Sha256Digest, PublicKey = ValidatorKey, Plan = Plan<ValidatorKey>>,
    S: ColumnSender,
{
    type Digest = Sha256Digest;
    type PublicKey = ValidatorKey;
    type Plan = Plan<ValidatorKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        match &plan {
            Plan::Propose { .. } => {
                if let Some(columns) = self.built.get(&payload) {
                    let others: Vec<_> = columns
                        .into_iter()
                        .filter(|(peer, _)| peer != &self.me)
                        .collect();
                    self.column_sender.send_columns(others);
                }
            }
            Plan::Forward { recipients, .. } => {
                if let Some(columns) = self.built.get(&payload) {
                    let filtered: Vec<_> = columns
                        .into_iter()
                        .filter(|(peer, _)| {
                            if peer == &self.me {
                                return false;
                            }
                            match recipients {
                                Recipients::All => true,
                                Recipients::One(target) => peer == target,
                                Recipients::Some(list) => list.contains(peer),
                            }
                        })
                        .collect();
                    self.column_sender.send_columns(filtered);
                }
            }
            Plan::Prepare { .. } => {}
        }
        self.inner.broadcast(payload, plan)
    }
}

impl<I, S> Reporter for Gated<I, S>
where
    I: Reporter<Activity = Activity<ConsensusScheme, Sha256Digest>>,
    S: ColumnSender,
{
    type Activity = Activity<ConsensusScheme, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if activity.verified() {
            self.observe_view(activity.view());
        }
        match &activity {
            Activity::Notarization(notarization) | Activity::Certification(notarization) => {
                self.notarizations.insert(notarization.clone());
            }
            Activity::Finalization(finalization) => {
                self.notarizations
                    .prune_below(finalization.proposal.round.view());
            }
            _ => {}
        }
        self.inner.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{report::Report, scheme::fixture, tag::Tags, types::Column};
    use commonware_consensus::{
        simplex::types::{Finalization, Notarization, Proposal, Subject},
        types::{Epoch, View},
    };
    use commonware_cryptography::certificate::Scheme as _;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, sync::Mutex, test_rng};
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct MockInner {
        broadcasts: Arc<Mutex<Vec<Sha256Digest>>>,
        reports: Arc<Mutex<usize>>,
        proposes: Arc<Mutex<usize>>,
        verifies: Arc<Mutex<usize>>,
        prepares: Arc<Mutex<usize>>,
        certifies: Arc<Mutex<usize>>,
    }

    impl Automaton for MockInner {
        type Digest = Sha256Digest;
        type Context = SimplexContext<Sha256Digest, ValidatorKey>;

        async fn propose(&mut self, _context: Self::Context) -> oneshot::Receiver<Self::Digest> {
            *self.proposes.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Sha256Digest::from([42u8; 32]));
            rx
        }

        async fn verify(
            &mut self,
            _context: Self::Context,
            _payload: Self::Digest,
        ) -> oneshot::Receiver<bool> {
            *self.verifies.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(false);
            rx
        }
    }

    impl CertifiableAutomaton for MockInner {
        async fn prepare(
            &mut self,
            _context: Self::Context,
        ) -> oneshot::Receiver<Handoff<Self::Digest>> {
            *self.prepares.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Handoff::Wait);
            rx
        }

        async fn certify(
            &mut self,
            _round: Round,
            _payload: Self::Digest,
        ) -> oneshot::Receiver<bool> {
            *self.certifies.lock() += 1;
            let (tx, rx) = oneshot::channel();
            // Return false so falling back to the trait default (true) fails the test.
            let _ = tx.send(false);
            rx
        }
    }

    impl Relay for MockInner {
        type Digest = Sha256Digest;
        type PublicKey = ValidatorKey;
        type Plan = Plan<ValidatorKey>;

        fn broadcast(&mut self, payload: Self::Digest, _plan: Self::Plan) -> Feedback {
            self.broadcasts.lock().push(payload);
            Feedback::Ok
        }
    }

    impl Reporter for MockInner {
        type Activity = Activity<ConsensusScheme, Sha256Digest>;

        fn report(&mut self, _activity: Self::Activity) -> Feedback {
            *self.reports.lock() += 1;
            Feedback::Ok
        }
    }

    #[derive(Clone, Default)]
    struct RecordingSender {
        sent: Arc<Mutex<Vec<Vec<ValidatorKey>>>>,
    }

    impl ColumnSender for RecordingSender {
        fn send_columns(&self, items: Vec<(ValidatorKey, Column)>) {
            self.sent
                .lock()
                .push(items.into_iter().map(|(k, _)| k).collect());
        }
    }

    fn make_notarization(
        fix: &crate::scheme::Fixture,
        view: u64,
        digest: Sha256Digest,
    ) -> Notarization<ConsensusScheme, Sha256Digest> {
        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view.saturating_sub(1)),
            payload: digest,
        };
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let mut votes = Vec::new();
        for s in &fix.schemes {
            s.reports()
                .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
            votes.push(s.sign(subject).unwrap());
        }
        let certificate = fix
            .verifier
            .assemble(non_empty![@votes], &Sequential)
            .unwrap();
        Notarization {
            proposal,
            certificate,
        }
    }

    fn make_finalization(
        fix: &crate::scheme::Fixture,
        view: u64,
        digest: Sha256Digest,
    ) -> Finalization<ConsensusScheme, Sha256Digest> {
        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view.saturating_sub(1)),
            payload: digest,
        };
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let mut votes = Vec::new();
        for s in &fix.schemes {
            votes.push(s.sign(subject).unwrap());
        }
        let certificate = fix
            .verifier
            .assemble(non_empty![@votes], &Sequential)
            .unwrap();
        Finalization {
            proposal,
            certificate,
        }
    }

    #[test]
    fn gated_relay_filters_recipients_and_reporter_manages_cache() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_TEST", 6);
        let me = fix.participants[0].clone();
        let digest = Sha256Digest::from([7u8; 32]);
        let round = Round::new(Epoch::zero(), View::new(2));

        let built = BuiltColumns::new();
        let cols: Vec<_> = fix
            .participants
            .iter()
            .map(|p| {
                (
                    p.clone(),
                    Column {
                        round,
                        block: digest,
                        tags: Tags::new(64),
                    },
                )
            })
            .collect();
        built.insert(digest, cols);

        let inner = MockInner::default();
        let sender = RecordingSender::default();
        let cache = NotarizationCache::new();
        let mut gated = Gated::new(
            inner.clone(),
            me.clone(),
            built,
            cache.clone(),
            sender.clone(),
        );

        // Plan::Propose sends to every other participant, never to self.
        assert_eq!(
            gated.broadcast(digest, Plan::Propose { round }),
            Feedback::Ok
        );
        // Plan::Forward sends only to requested non-self recipients.
        assert_eq!(
            gated.broadcast(
                digest,
                Plan::Forward {
                    round,
                    recipients: Recipients::Some(vec![
                        me.clone(),
                        fix.participants[2].clone(),
                        fix.participants[4].clone()
                    ]),
                },
            ),
            Feedback::Ok,
        );
        assert_eq!(
            gated.broadcast(
                digest,
                Plan::Forward {
                    round,
                    recipients: Recipients::One(fix.participants[3].clone()),
                },
            ),
            Feedback::Ok,
        );
        // Plan::Prepare sends no columns but still forwards to inner.
        assert_eq!(
            gated.broadcast(digest, Plan::Prepare { round }),
            Feedback::Ok
        );

        let sent = sender.sent.lock().clone();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0].len(), 5);
        assert!(!sent[0].contains(&me));
        assert_eq!(
            sent[1],
            vec![fix.participants[2].clone(), fix.participants[4].clone()]
        );
        assert_eq!(sent[2], vec![fix.participants[3].clone()]);
        assert_eq!(inner.broadcasts.lock().len(), 4);

        // Reporter caches Notarization and Certification, then prunes strictly below Finalization view.
        let d1 = Sha256Digest::from([1u8; 32]);
        let d2 = Sha256Digest::from([2u8; 32]);
        let n1 = make_notarization(&fix, 1, d1);
        let n2 = make_notarization(&fix, 2, d2);
        let f2 = make_finalization(&fix, 2, d2);

        assert_eq!(gated.report(Activity::Notarization(n1)), Feedback::Ok);
        assert_eq!(
            gated.report(Activity::Certification(n2.clone())),
            Feedback::Ok
        );
        assert_eq!(gated.report(Activity::Finalization(f2)), Feedback::Ok);
        assert_eq!(*inner.reports.lock(), 3);

        // View 2 survives pruning, view 1 is evicted.
        assert_eq!(cache.get_or_wait(View::new(2), d2).try_recv().unwrap(), n2);
        assert!(cache.get_or_wait(View::new(1), d1).try_recv().is_err());

        // Automaton and CertifiableAutomaton methods forward directly to inner (certify must not use default).
        let ctx = SimplexContext {
            round,
            leader: me,
            parent: (View::new(1), d1),
        };
        futures::executor::block_on(async {
            assert_eq!(
                gated.propose(ctx.clone()).await.await.unwrap(),
                Sha256Digest::from([42u8; 32])
            );
            assert!(!gated.verify(ctx.clone(), digest).await.await.unwrap());
            assert!(matches!(
                gated.prepare(ctx).await.await.unwrap(),
                Handoff::Wait
            ));
            assert!(!gated.certify(round, digest).await.await.unwrap());
        });
        assert_eq!(*inner.proposes.lock(), 1);
        assert_eq!(*inner.verifies.lock(), 1);
        assert_eq!(*inner.prepares.lock(), 1);
        assert_eq!(*inner.certifies.lock(), 1);
    }

    #[test]
    fn gated_view_stream_ignores_unverified_votes_and_tracks_contexts_and_certs() {
        use commonware_consensus::simplex::types::{Finalize, Notarize, Nullification, Nullify};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_VIEW_TEST", 6);
        let me = fix.participants[0].clone();
        let inner = MockInner::default();
        let sender = RecordingSender::default();
        let cache = NotarizationCache::new();
        let pushed = Arc::new(Mutex::new(Vec::new()));
        let mut gated = Gated::new(inner, me.clone(), BuiltColumns::new(), cache, sender)
            .with_view_recorder(Arc::clone(&pushed));

        let d = Sha256Digest::from([9u8; 32]);
        let make_proposal = |v: u64| Proposal {
            round: Round::new(Epoch::zero(), View::new(v)),
            parent: View::new(v.saturating_sub(1)),
            payload: d,
        };

        // Unverified vote activities for higher views must not move the view or push anything.
        let prop10 = make_proposal(10);
        fix.schemes[1]
            .reports()
            .insert(prop10.round, prop10.payload.as_ref(), Report::empty());
        let vote_notarize = Notarize::sign(&fix.schemes[1], prop10).unwrap();
        let vote_nullify = Nullify::sign::<Sha256Digest>(
            &fix.schemes[1],
            Round::new(Epoch::zero(), View::new(11)),
        )
        .unwrap();
        let vote_finalize = Finalize::sign(&fix.schemes[1], make_proposal(12)).unwrap();
        assert_eq!(
            gated.report(Activity::Notarize(vote_notarize)),
            Feedback::Ok
        );
        assert_eq!(gated.report(Activity::Nullify(vote_nullify)), Feedback::Ok);
        assert_eq!(
            gated.report(Activity::Finalize(vote_finalize)),
            Feedback::Ok
        );
        assert!(
            pushed.lock().is_empty(),
            "unverified votes must not push views, got {:?}",
            *pushed.lock()
        );

        // Verified certificates advance the view and push.
        let n2 = make_notarization(&fix, 2, d);
        let c3 = make_notarization(&fix, 3, d);
        let null4 = {
            let r4 = Round::new(Epoch::zero(), View::new(4));
            let votes: Vec<_> = fix
                .schemes
                .iter()
                .map(|s| Nullify::sign::<Sha256Digest>(s, r4).unwrap())
                .collect();
            Nullification::from_owned_nullifies(&fix.verifier, non_empty![@votes], &Sequential)
                .unwrap()
        };
        let f5 = make_finalization(&fix, 5, d);
        assert_eq!(gated.report(Activity::Notarization(n2)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Certification(c3)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Nullification(null4)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Finalization(f5)), Feedback::Ok);

        // Equal or lower views never push.
        assert_eq!(
            gated.report(Activity::Notarization(make_notarization(&fix, 3, d))),
            Feedback::Ok
        );
        assert_eq!(
            gated.report(Activity::Finalization(make_finalization(&fix, 5, d))),
            Feedback::Ok
        );

        // Entered/certified contexts (propose, verify, certify) advance the view and push.
        // Lower views and speculative prepare calls for a higher view push nothing.
        let make_ctx = |v: u64| SimplexContext {
            round: Round::new(Epoch::zero(), View::new(v)),
            leader: me.clone(),
            parent: (View::new(v.saturating_sub(1)), d),
        };
        futures::executor::block_on(async {
            let _ = gated.propose(make_ctx(5)).await.await;
            let _ = gated.propose(make_ctx(6)).await.await;
            let _ = gated.verify(make_ctx(4), d).await.await;
            let _ = gated.verify(make_ctx(7), d).await.await;
            let _ = gated.prepare(make_ctx(7)).await.await;
            let _ = gated.prepare(make_ctx(8)).await.await;
            let _ = gated
                .certify(Round::new(Epoch::zero(), View::new(6)), d)
                .await
                .await;
            let _ = gated
                .certify(Round::new(Epoch::zero(), View::new(9)), d)
                .await
                .await;
        });

        // A later unverified vote above the current view still pushes nothing.
        let prop20 = make_proposal(20);
        fix.schemes[1]
            .reports()
            .insert(prop20.round, prop20.payload.as_ref(), Report::empty());
        let vote_late = Notarize::sign(&fix.schemes[1], prop20).unwrap();
        assert_eq!(gated.report(Activity::Notarize(vote_late)), Feedback::Ok);

        assert_eq!(
            *pushed.lock(),
            vec![
                View::new(2),
                View::new(3),
                View::new(4),
                View::new(5),
                View::new(6),
                View::new(7),
                View::new(9),
            ]
        );
    }
}
