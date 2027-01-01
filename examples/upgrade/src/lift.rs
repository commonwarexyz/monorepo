//! Report the certificates of one epoch's engine to a reporter on the verifier of every
//! committee.

use crate::types::{Certificate, Verifier};
use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter,
    simplex::types::{Activity, CertificateActivity, Finalization, Notarization, Nullification},
};
use commonware_cryptography::{Digest, certificate};
use std::marker::PhantomData;
use tracing::debug;

/// A reporter of the certificates of every committee, such as a marshal application wrapper.
///
/// [Verifier] only verifies, so it has no vote and cannot name the activity of an engine. Its
/// reporters take certificates alone.
pub trait Certificates<D: Digest>: Clone + Send + 'static {
    /// Reports a certificate on [Verifier].
    fn certificate(&mut self, activity: CertificateActivity<Verifier, D>) -> Feedback;
}

/// Reporter of an engine on scheme `S` and payload `D`. It forwards the certificates marshal needs
/// to a reporter on [Verifier], each wrapped as the variant of the committee its epoch uses.
///
/// ```text
///   engine on S                                        reporter on Verifier
///   Notarization  { proposal, certificate }  --wrap-->  Notarization  { proposal, variant }
///   Certification { proposal, certificate }  --wrap-->  Certification { proposal, variant }
///   Nullification { round, certificate }     --wrap-->  Nullification { round, variant }
///   Finalization  { proposal, certificate }  --wrap-->  Finalization  { proposal, variant }
///   votes and faults                         dropped
/// ```
///
/// The engines of [Committee::FnDsa](crate::types::Committee::FnDsa) and
/// [Committee::Rekeyed](crate::types::Committee::Rekeyed) run one scheme type, so only `wrap`
/// tells their certificates apart.
///
/// Votes are dropped because [Verifier] only verifies and has no vote type. Marshal reads none.
/// Nullifications are forwarded because marshal's application wrapper releases the state of
/// earlier epochs on any activity of a later one.
pub struct Lift<S: certificate::Attester, D, R> {
    reporter: R,
    wrap: fn(S::Certificate) -> Certificate,
    _digest: PhantomData<D>,
}

impl<S: certificate::Attester, D, R: Clone> Clone for Lift<S, D, R> {
    fn clone(&self) -> Self {
        Self {
            reporter: self.reporter.clone(),
            wrap: self.wrap,
            _digest: PhantomData,
        }
    }
}

impl<S: certificate::Attester, D, R> Lift<S, D, R> {
    /// Returns a reporter that wraps each certificate with `wrap` and forwards it to
    /// `reporter`.
    pub const fn new(reporter: R, wrap: fn(S::Certificate) -> Certificate) -> Self {
        Self {
            reporter,
            wrap,
            _digest: PhantomData,
        }
    }

    /// Returns `notarization` with its certificate wrapped.
    fn notarization(&self, notarization: Notarization<S, D>) -> Notarization<Verifier, D>
    where
        D: Digest,
    {
        Notarization {
            proposal: notarization.proposal,
            certificate: (self.wrap)(notarization.certificate),
        }
    }
}

impl<S, D, R> Reporter for Lift<S, D, R>
where
    S: certificate::Attester,
    D: Digest,
    R: Certificates<D>,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let activity = match activity {
            Activity::Notarization(notarization) => {
                CertificateActivity::Notarization(self.notarization(notarization))
            }
            Activity::Certification(notarization) => {
                CertificateActivity::Certification(self.notarization(notarization))
            }
            Activity::Nullification(nullification) => {
                CertificateActivity::Nullification(Nullification {
                    round: nullification.round,
                    certificate: (self.wrap)(nullification.certificate),
                })
            }
            Activity::Finalization(finalization) => {
                let proposal = finalization.proposal;
                let certificate = (self.wrap)(finalization.certificate);
                if let Certificate::WotsC(proof) = &certificate {
                    let (votes, fallback) = match proof {
                        commonware_consensus::simplex::scheme::wots_c::fallback::Certificate::Wots(part) => {
                            (part.signatures().len(), false)
                        }
                        commonware_consensus::simplex::scheme::wots_c::fallback::Certificate::Fallback(_) => {
                            (0, true)
                        }
                        commonware_consensus::simplex::scheme::wots_c::fallback::Certificate::Hybrid(part, _) => {
                            (part.signatures().len(), true)
                        }
                    };
                    debug!(
                        epoch = %proposal.round.epoch(),
                        view = %proposal.round.view(),
                        votes,
                        fallback,
                        "WOTS+C finalization"
                    );
                }
                CertificateActivity::Finalization(Finalization {
                    proposal,
                    certificate,
                })
            }
            _ => return Feedback::Ok,
        };
        self.reporter.certificate(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Plan,
        keys::{Keys, Network},
        types::{Bls, Committee, Digest, FnDsa, MlDsa},
    };
    use commonware_codec::{Decode as _, Encode as _};
    use commonware_consensus::{
        Epochable as _,
        simplex::{
            scheme,
            types::{Finalize, Nullify, Proposal},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        Hasher as _, Sha256,
        certificate::{Provider as _, indexed},
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU64, non_empty, sync::Mutex, test_rng};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    /// Plan of the test network: epochs of ten heights, ML-DSA from epoch 2, FN-DSA from epoch
    /// 3, new FN-DSA keys from epoch 4, ML-KEM-1024 from epoch 5 and WOTS+C from epoch 6.
    const PLAN: Plan = Plan::new(NZU64!(10), [2, 3, 4, 5, 6]);

    /// Returns a network of four validators on [PLAN].
    fn network() -> Network {
        Network::from_seeds(PLAN, 4, 0, |seed| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + seed as u16)
        })
    }

    /// Reporter that keeps what it receives.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<CertificateActivity<Verifier, Digest>>>>);

    impl Certificates<Digest> for Recorder {
        fn certificate(&mut self, activity: CertificateActivity<Verifier, Digest>) -> Feedback {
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

    /// Checks that a nullification reaches the reporter in its round, wrapped as the variant it
    /// was given, and that a vote does not.
    #[test]
    fn nullifications_are_forwarded_and_votes_dropped() {
        let network = network();
        let classical: Vec<Bls> = (0..4)
            .map(|seed| network.schemes(&Keys::from_seed(seed)).classical)
            .collect();

        let recorder = Recorder::default();
        let mut lift = Lift::<Bls, Digest, _>::new(recorder.clone(), Certificate::Classical);
        let finalization = finalization(&classical, 1);
        let vote =
            Finalize::sign(&classical[0], finalization.proposal).expect("validator must sign");
        let _ = lift.report(Activity::Finalize(vote));
        let nullification = nullification(&classical, 1);
        let _ = lift.report(Activity::Nullification(nullification.clone()));

        let reported = recorder.0.lock();
        let [CertificateActivity::Nullification(lifted)] = reported.as_slice() else {
            panic!("only the nullification must be reported");
        };
        assert_eq!(lifted.round, nullification.round);
        assert!(matches!(lifted.certificate, Certificate::Classical(_)));
    }

    /// Returns the schedule of [PLAN] for epochs 1 to 5.
    fn schedule() -> indexed::Index<Epoch, Committee> {
        let schedule = indexed::Index::new();
        for epoch in (1..=5).map(Epoch::new) {
            schedule.set(epoch, PLAN.era(epoch).committee());
        }
        schedule
    }

    /// Checks that a finalization of each CUPS era reaches the reporter wrapped as its variant
    /// and verifies under the provider marshal uses in its own epoch, and that a certificate
    /// does not verify in the epoch of another committee.
    #[test]
    fn lifted_finalizations_verify_in_their_era() {
        let network = network();
        let schemes: Vec<_> = (0..4)
            .map(|seed| network.schemes(&Keys::from_seed(seed)))
            .collect();
        let classical: Vec<Bls> = schemes.iter().map(|s| s.classical.clone()).collect();
        let ml_dsa: Vec<MlDsa> = schemes.iter().map(|s| s.ml_dsa.clone()).collect();
        let fn_dsa: Vec<FnDsa> = schemes.iter().map(|s| s.fn_dsa.clone()).collect();
        let rekeyed: Vec<FnDsa> = schemes.iter().map(|s| s.rekeyed.clone()).collect();

        let recorder = Recorder::default();
        let mut lift_bls = Lift::<Bls, Digest, _>::new(recorder.clone(), Certificate::Classical);
        let _ = lift_bls.report(Activity::Finalization(finalization(&classical, 1)));
        let mut lift_mldsa = Lift::<MlDsa, Digest, _>::new(recorder.clone(), Certificate::MlDsa);
        let _ = lift_mldsa.report(Activity::Finalization(finalization(&ml_dsa, 2)));
        let mut lift_fn_dsa = Lift::<FnDsa, Digest, _>::new(recorder.clone(), Certificate::FnDsa);
        let _ = lift_fn_dsa.report(Activity::Finalization(finalization(&fn_dsa, 3)));
        let mut lift_rekeyed =
            Lift::<FnDsa, Digest, _>::new(recorder.clone(), Certificate::Rekeyed);
        let _ = lift_rekeyed.report(Activity::Finalization(finalization(&rekeyed, 4)));
        let _ = lift_rekeyed.report(Activity::Finalization(finalization(&rekeyed, 5)));

        let reported = recorder.0.lock();
        let [
            CertificateActivity::Finalization(bls_fin),
            CertificateActivity::Finalization(mldsa_fin),
            CertificateActivity::Finalization(fn_dsa_fin),
            CertificateActivity::Finalization(rekeyed_fin),
            CertificateActivity::Finalization(ml_kem_1024_fin),
        ] = reported.as_slice()
        else {
            panic!("all five finalizations must be reported");
        };
        assert!(matches!(bls_fin.certificate, Certificate::Classical(_)));
        assert!(matches!(mldsa_fin.certificate, Certificate::MlDsa(_)));
        assert!(matches!(fn_dsa_fin.certificate, Certificate::FnDsa(_)));
        assert!(matches!(rekeyed_fin.certificate, Certificate::Rekeyed(_)));
        assert!(matches!(
            ml_kem_1024_fin.certificate,
            Certificate::Rekeyed(_)
        ));

        let provider = network.schemes(&Keys::from_seed(0)).provider(schedule());
        let mut rng = test_rng();
        let finalizations = [bls_fin, mldsa_fin, fn_dsa_fin, rekeyed_fin, ml_kem_1024_fin];
        for finalization in finalizations {
            let scheme = provider
                .verifier(finalization.epoch())
                .expect("schedule must name the epoch");
            assert!(finalization.verify(&mut rng, scheme.as_ref(), &Sequential));
        }

        for (epoch, foreign) in [
            (2, [bls_fin, fn_dsa_fin]),
            (3, [mldsa_fin, rekeyed_fin]),
            (4, [mldsa_fin, fn_dsa_fin]),
        ] {
            let scheme = provider
                .verifier(Epoch::new(epoch))
                .expect("schedule must name the epoch");
            for finalization in foreign {
                assert!(!finalization.verify(&mut rng, scheme.as_ref(), &Sequential));
            }
        }
    }

    /// Checks that the epoch alone selects the keys an FN-DSA certificate is checked under.
    /// Certificates of [Committee::FnDsa] and [Committee::Rekeyed] encode alike:
    ///
    /// ```text
    ///   stored finalization     decodes as            verifies under
    ///   epoch 3, first keys     Certificate::FnDsa    first keys:  yes
    ///   epoch 4, second keys    Certificate::Rekeyed  second keys: yes
    ///   epoch 4, first keys     Certificate::Rekeyed  second keys: no
    ///   epoch 3, second keys    Certificate::FnDsa    first keys:  no
    /// ```
    ///
    /// The provider is built again from the same schedule for each read, as after a restart.
    #[test]
    fn fn_dsa_certificates_verify_under_the_keys_of_their_epoch() {
        let network = network();
        let schemes: Vec<_> = (0..4)
            .map(|seed| network.schemes(&Keys::from_seed(seed)))
            .collect();
        let fn_dsa: Vec<FnDsa> = schemes.iter().map(|s| s.fn_dsa.clone()).collect();
        let rekeyed: Vec<FnDsa> = schemes.iter().map(|s| s.rekeyed.clone()).collect();
        let mut rng = test_rng();

        // Store one finalization of each epoch under each set of keys, as its engine encodes it.
        let stored = [
            (3, &fn_dsa, true),
            (4, &rekeyed, true),
            (4, &fn_dsa, false),
            (3, &rekeyed, false),
        ]
        .map(|(epoch, signers, valid)| (epoch, finalization(signers, epoch).encode(), valid));
        assert_eq!(stored[0].1.len(), stored[2].1.len());

        for (epoch, bytes, valid) in stored {
            // Decode with the storage configuration of marshal, which knows only the schedule.
            let provider = network.schemes(&Keys::from_seed(0)).provider(schedule());
            let cfg = provider.certificate_codec_config_unbounded();
            let decoded = Finalization::<Verifier, Digest>::decode_cfg(bytes, &cfg)
                .expect("an FN-DSA certificate must decode in an FN-DSA epoch");
            match epoch {
                3 => assert!(matches!(decoded.certificate, Certificate::FnDsa(_))),
                _ => assert!(matches!(decoded.certificate, Certificate::Rekeyed(_))),
            }

            // Verify under the scheme of the epoch.
            let scheme = provider
                .verifier(Epoch::new(epoch))
                .expect("schedule must name the epoch");
            assert_eq!(
                decoded.verify(&mut rng, scheme.as_ref(), &Sequential),
                valid,
                "epoch {epoch}"
            );
        }
    }
}
