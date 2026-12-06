//! Report the certificates of one epoch's engine to a reporter that holds both schemes.

use crate::types::{Certificate, Digest, Scheme};
use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter,
    simplex::types::{Activity, Finalization, Notarization, Nullification},
};
use commonware_cryptography::certificate;

/// Reporter of an engine on scheme `S`. It forwards the certificates marshal needs to a
/// reporter on [Scheme], each wrapped as the side of the scheme its epoch uses.
///
/// ```text
///   engine on S                                        reporter on Scheme
///   Notarization  { proposal, certificate }  --wrap-->  Notarization  { proposal, Left or Right }
///   Certification { proposal, certificate }  --wrap-->  Certification { proposal, Left or Right }
///   Nullification { round, certificate }     --wrap-->  Nullification { round, Left or Right }
///   Finalization  { proposal, certificate }  --wrap-->  Finalization  { proposal, Left or Right }
///   votes and faults                         dropped
/// ```
///
/// Votes are dropped because [Scheme] never signs and has no vote to carry. Marshal reads none.
/// Nullifications are forwarded because marshal's application wrapper releases the state of
/// earlier epochs on any activity of a later one.
#[derive(Clone)]
pub struct Lift<S: certificate::Scheme, R> {
    reporter: R,
    wrap: fn(S::Certificate) -> Certificate,
}

impl<S: certificate::Scheme, R> Lift<S, R> {
    /// Returns a reporter that wraps each certificate with `wrap` and forwards it to
    /// `reporter`.
    pub const fn new(reporter: R, wrap: fn(S::Certificate) -> Certificate) -> Self {
        Self { reporter, wrap }
    }

    /// Returns `notarization` with its certificate wrapped.
    fn notarization(&self, notarization: Notarization<S, Digest>) -> Notarization<Scheme, Digest> {
        Notarization {
            proposal: notarization.proposal,
            certificate: (self.wrap)(notarization.certificate),
        }
    }
}

impl<S, R> Reporter for Lift<S, R>
where
    S: certificate::Scheme,
    R: Reporter<Activity = Activity<Scheme, Digest>>,
{
    type Activity = Activity<S, Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let activity = match activity {
            Activity::Notarization(notarization) => {
                Activity::Notarization(self.notarization(notarization))
            }
            Activity::Certification(notarization) => {
                Activity::Certification(self.notarization(notarization))
            }
            Activity::Nullification(nullification) => Activity::Nullification(Nullification {
                round: nullification.round,
                certificate: (self.wrap)(nullification.certificate),
            }),
            Activity::Finalization(finalization) => Activity::Finalization(Finalization {
                proposal: finalization.proposal,
                certificate: (self.wrap)(finalization.certificate),
            }),
            _ => return Feedback::Ok,
        };
        self.reporter.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Plan,
        keys::{Keys, Network},
        types::{Bls, MlDsa},
    };
    use commonware_consensus::{
        Epochable as _,
        simplex::{
            scheme::{self, either},
            types::{Finalize, Nullify, Proposal},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Hasher as _, Sha256, certificate::Provider as _};
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU64, non_empty, sync::Mutex, test_rng};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    /// Plan of the test network: epochs of ten heights, upgraded at epoch 2.
    const PLAN: Plan = Plan {
        epoch_length: NZU64!(10),
        upgrade_epoch: Epoch::new(2),
    };

    /// Returns a network of four validators on [PLAN].
    fn network() -> Network {
        Network::from_seeds(PLAN, 4, 0, |seed| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + seed as u16)
        })
    }

    /// Reporter that keeps what it receives.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Activity<Scheme, Digest>>>>);

    impl Reporter for Recorder {
        type Activity = Activity<Scheme, Digest>;

        fn report(&mut self, activity: Self::Activity) -> Feedback {
            self.0.lock().push(activity);
            Feedback::Ok
        }
    }

    /// Returns a finalization in `epoch` that every scheme of `schemes` voted for.
    fn finalization<S: scheme::Scheme<Digest>>(
        schemes: &[S],
        epoch: u64,
    ) -> Finalization<S, Digest> {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(1)),
            View::zero(),
            Sha256::hash(&[b"block"]),
        );
        let finalizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("validator must sign"))
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@finalizes.iter()], &Sequential)
            .expect("votes of every validator must form a certificate")
    }

    /// Returns a nullification in `epoch` that every scheme of `schemes` voted for.
    fn nullification<S: scheme::Scheme<Digest>>(schemes: &[S], epoch: u64) -> Nullification<S> {
        let round = Round::new(Epoch::new(epoch), View::new(1));
        let nullifies: Vec<_> = schemes
            .iter()
            .map(|scheme| Nullify::sign::<Digest>(scheme, round).expect("validator must sign"))
            .collect();
        Nullification::from_nullifies(&schemes[0], non_empty![@nullifies.iter()], &Sequential)
            .expect("votes of every validator must form a certificate")
    }

    /// Checks that a nullification reaches the reporter in its round, wrapped as the side it was
    /// given, and that a vote does not.
    #[test]
    fn nullifications_are_forwarded_and_votes_dropped() {
        // Build the classical schemes of four validators.
        let network = network();
        let classical: Vec<Bls> = (0..4)
            .map(|seed| network.schemes(&Keys::from_seed(seed)).classical)
            .collect();

        // Report a vote and then a nullification through the adapter.
        let recorder = Recorder::default();
        let mut lift = Lift::<Bls, _>::new(recorder.clone(), either::Certificate::Left);
        let finalization = finalization(&classical, 1);
        let vote =
            Finalize::sign(&classical[0], finalization.proposal).expect("validator must sign");
        let _ = lift.report(Activity::Finalize(vote));
        let nullification = nullification(&classical, 1);
        let _ = lift.report(Activity::Nullification(nullification.clone()));

        // Only the nullification arrives, on its side and in its round.
        let reported = recorder.0.lock();
        let [Activity::Nullification(lifted)] = reported.as_slice() else {
            panic!("only the nullification must be reported");
        };
        assert_eq!(
            lifted.round, nullification.round,
            "the nullification must keep its round"
        );
        assert!(
            matches!(lifted.certificate, either::Certificate::Left(_)),
            "the nullification must arrive on the side it was given"
        );
    }

    /// Checks that a finalization of each scheme reaches the reporter wrapped as the side it was
    /// given and verifies under the provider marshal uses in its own epoch, and that a classical
    /// finalization does not verify in a post-quantum epoch.
    #[test]
    fn lifted_finalizations_verify_in_their_era() {
        // Build the schemes of four validators that upgrade at epoch 2.
        let network = network();
        let schemes: Vec<_> = (0..4)
            .map(|seed| network.schemes(&Keys::from_seed(seed)))
            .collect();
        let classical: Vec<Bls> = schemes.iter().map(|s| s.classical.clone()).collect();
        let post_quantum: Vec<MlDsa> = schemes.iter().map(|s| s.post_quantum.clone()).collect();

        // Report one finalization of each scheme through its adapter.
        let recorder = Recorder::default();
        let mut left = Lift::<Bls, _>::new(recorder.clone(), either::Certificate::Left);
        let _ = left.report(Activity::Finalization(finalization(&classical, 1)));
        let mut right = Lift::<MlDsa, _>::new(recorder.clone(), either::Certificate::Right);
        let _ = right.report(Activity::Finalization(finalization(&post_quantum, 2)));

        // Each arrives on its side and verifies under the scheme of its epoch.
        let reported = recorder.0.lock();
        let [Activity::Finalization(left), Activity::Finalization(right)] = reported.as_slice()
        else {
            panic!("both finalizations must be reported");
        };
        assert!(matches!(left.certificate, either::Certificate::Left(_)));
        assert!(matches!(right.certificate, either::Certificate::Right(_)));
        let schedule = either::Schedule::new();
        for epoch in (0..=2).map(Epoch::new) {
            schedule.set(epoch, PLAN.era(epoch).side());
        }
        let provider = network.provider(schedule);
        let mut rng = test_rng();
        for finalization in [left, right] {
            let scheme = provider
                .scheme(finalization.epoch())
                .expect("schedule must name the epoch");
            assert!(finalization.verify(&mut rng, scheme.as_ref(), &Sequential));
        }

        // A classical certificate does not verify in a post-quantum epoch.
        let scheme = provider
            .scheme(Epoch::new(2))
            .expect("schedule must name the epoch");
        assert!(!left.verify(&mut rng, scheme.as_ref(), &Sequential));
    }
}
