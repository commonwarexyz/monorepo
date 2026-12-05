//! Simplex-facing wrapper (`Gated`) around marshal's [`commonware_consensus::marshal::standard::Inline`].
//!
//! ```text
//!               Simplex engine
//!                     |
//!    propose/verify   |  Relay::broadcast         Reporter::report
//!    prepare/certify  |  (Plan::Propose/Forward)  (Notarization/Certification/Finalization)
//!                     v
//!                   Gated  ---> column_sender (per-validator columns)
//!                     |    ---> NotarizationCache (insert / prune below finalized)
//!                     v
//!              marshal Inline
//! ```
//!
//! Every [`Automaton`] and [`CertifiableAutomaton`] call forwards straight to `Inline` and
//! returns immediately without waiting.

use crate::{
    application::{BuiltColumns, NotarizationCache},
    column::ColumnSender,
    types::{ConsensusScheme, ValidatorKey},
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Relay, Reporter,
    simplex::{
        Plan,
        types::{Activity, Context as SimplexContext},
    },
    types::Round,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::Recipients;
use commonware_utils::channel::oneshot;

/// Wrapper sitting between Simplex and marshal `Inline`.
#[derive(Clone)]
pub struct Gated<I, S: ColumnSender> {
    inner: I,
    me: ValidatorKey,
    built: BuiltColumns,
    notarizations: NotarizationCache,
    column_sender: S,
}

impl<I, S: ColumnSender> Gated<I, S> {
    /// Wraps `inner` with column relay and notarization cache hooks.
    pub const fn new(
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
        self.inner.propose(context)
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl std::future::Future<Output = oneshot::Receiver<bool>> + Send {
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
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl std::future::Future<Output = oneshot::Receiver<bool>> + Send {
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
}
