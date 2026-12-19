//! Size limits for the payloads [simplex](super) sends.

use super::{
    scheme::Scheme,
    types::{Certificate, Vote},
};
use commonware_codec::MaxEncodeSize;
use commonware_cryptography::Digest;
use commonware_resolver::p2p::max_message_size;
use commonware_utils::sequence::U64;

/// Returns an upper bound on the payloads simplex sends for committees of at most `participants`
/// members.
pub fn max_payload_size<S: Scheme<D>, D: Digest>(participants: u32) -> usize {
    // Votes and certificates go out without framing. The resolver requests a certificate by view
    // and returns one as a response value. The largest of their bounds, with every varint at its
    // widest, is the payload bound.
    let certificate = Certificate::<S, D>::max_encode_size(participants);
    let resolver = max_message_size::<U64>(certificate);
    Vote::<S, D>::MAX_ENCODE_SIZE.max(certificate).max(resolver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            scheme::{
                bls12381_multisig, bls12381_threshold, ed25519, faest, fn_dsa, ml_dsa, secp256r1,
                slh_dsa, wots_c,
            },
            types::{
                Certificate, Finalization, Finalize, Notarization, Notarize, Nullification,
                Nullify, Proposal, Vote,
            },
        },
        types::{Epoch, Participant, Round, View},
    };
    use commonware_codec::{Encode, FixedSize, MaxEncodeSize};
    use commonware_cryptography::{
        bls12381::primitives::variant::{MinPk, MinSig},
        certificate::{Attestation, mocks::Fixture},
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_faest::FaestEm128f;
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_cryptography_slh_dsa::SlhDsaBlake3_128f;
    use commonware_cryptography_wots_c::{TreeLayout, WotsCBlake3W16};
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_resolver::p2p::{MAX_RESPONSE_OVERHEAD, REQUEST_OVERHEAD};
    use commonware_utils::{non_empty, test_rng};

    /// Signing namespace for the votes and certificates these tests build.
    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_LIMITS";

    /// Committee sizes for schemes whose certificates grow with the committee. Committees of 127
    /// and 128 sit on either side of the one-byte varint limit on a signature list's length.
    const PARTICIPANTS: [u32; 4] = [1, 4, 127, 128];

    /// Checks encoded messages against their bounds and the bounds against their field types.
    fn check<S: Scheme<Sha256Digest>>(fixture: Fixture<S>) {
        let schemes = fixture.schemes;
        let participants = u32::try_from(schemes.len()).unwrap();
        let bound = max_payload_size::<S, Sha256Digest>(participants);

        // Use the widest round, parent view, and signer encodings.
        let round = Round::new(Epoch::new(u64::MAX), View::new(u64::MAX));
        let proposal = Proposal::new(
            round,
            View::new(u64::MAX - 1),
            Sha256Digest::random(test_rng()),
        );
        let widest = |attestation: &Attestation<S>| Attestation::<S> {
            signer: Participant::new(u32::MAX),
            signature: attestation.signature.clone(),
        };

        // Assembly checks signer bounds and decoding without verifying signatures, so replicating
        // one real signature per vote type across every participant tests the full certificate size.
        let notarize = Notarize::sign(&schemes[0], View::zero(), proposal.clone()).unwrap();
        let nullify = Nullify::sign::<Sha256Digest>(&schemes[0], View::zero(), round).unwrap();
        let finalize = Finalize::sign(&schemes[0], View::zero(), proposal.clone()).unwrap();
        let notarizes: Vec<_> = (0..participants)
            .map(|signer| Notarize {
                proposal: notarize.proposal.clone(),
                attestation: Attestation {
                    signer: Participant::new(signer),
                    signature: notarize.attestation.signature.clone(),
                },
            })
            .collect();
        let nullifies: Vec<_> = (0..participants)
            .map(|signer| Nullify {
                round: nullify.round,
                attestation: Attestation {
                    signer: Participant::new(signer),
                    signature: nullify.attestation.signature.clone(),
                },
            })
            .collect();
        let finalizes: Vec<_> = (0..participants)
            .map(|signer| Finalize {
                proposal: finalize.proposal.clone(),
                attestation: Attestation {
                    signer: Participant::new(signer),
                    signature: finalize.attestation.signature.clone(),
                },
            })
            .collect();

        // The largest vote has the widest signer.
        let votes = [
            Vote::Notarize(Notarize {
                proposal: proposal.clone(),
                attestation: widest(&notarizes[0].attestation),
            }),
            Vote::Nullify(Nullify {
                round,
                attestation: widest(&nullifies[0].attestation),
            }),
            Vote::Finalize(Finalize {
                proposal,
                attestation: widest(&finalizes[0].attestation),
            }),
        ];
        let sizes = votes.map(|vote| vote.encode().len());
        let vote = sizes.into_iter().max().unwrap();
        assert_eq!(vote, Vote::<S, Sha256Digest>::MAX_ENCODE_SIZE);

        // The largest certificate has every signer.
        let certificates = [
            Certificate::Notarization(
                Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes], &Sequential)
                    .unwrap(),
            ),
            Certificate::Nullification(
                Nullification::from_nullifies(&schemes[0], non_empty![@&nullifies], &Sequential)
                    .unwrap(),
            ),
            Certificate::Finalization(
                Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential)
                    .unwrap(),
            ),
        ];
        let sizes = certificates.map(|certificate| certificate.encode().len());
        let encoded_certificate = sizes.into_iter().max().unwrap();
        let certificate = Certificate::<S, Sha256Digest>::max_encode_size(participants);
        assert!(encoded_certificate <= certificate);
        assert_eq!(
            certificate,
            u8::SIZE
                + Proposal::<Sha256Digest>::MAX_ENCODE_SIZE
                + S::max_certificate_size(participants)
        );

        // A resolver response at the certificate bound outsizes both the largest vote and a
        // request for the largest view, so it sets the payload bound.
        let request = U64::from(u64::MAX).encode().len() + REQUEST_OVERHEAD;
        let response = certificate + MAX_RESPONSE_OVERHEAD;
        assert!(vote < response && request < response);
        assert!(encoded_certificate + MAX_RESPONSE_OVERHEAD <= bound);
        assert_eq!(bound, response);
    }

    #[test]
    fn widest_encodings_ed25519() {
        for participants in PARTICIPANTS {
            check(ed25519::fixture(&mut test_rng(), NAMESPACE, participants));
        }
    }

    #[test]
    fn widest_encodings_secp256r1() {
        for participants in PARTICIPANTS {
            check(secp256r1::fixture(&mut test_rng(), NAMESPACE, participants));
        }
    }

    #[test]
    fn widest_encodings_ml_dsa() {
        for participants in PARTICIPANTS {
            check(ml_dsa::fixture::<MlDsa65, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_fn_dsa() {
        for participants in PARTICIPANTS {
            check(fn_dsa::fixture::<FnDsa512, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_faest() {
        for participants in PARTICIPANTS {
            check(faest::fixture::<FaestEm128f, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_slh_dsa() {
        for participants in PARTICIPANTS {
            check(slh_dsa::fixture::<SlhDsaBlake3_128f, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_wots_c() {
        for participants in PARTICIPANTS {
            check(wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_bls12381_multisig() {
        for participants in PARTICIPANTS {
            check(bls12381_multisig::fixture::<MinPk, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
            check(bls12381_multisig::fixture::<MinSig, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }

    #[test]
    fn widest_encodings_bls12381_threshold() {
        // A threshold certificate has one size for every committee.
        for participants in [4, 33] {
            check(bls12381_threshold::standard::fixture::<MinPk, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
            check(bls12381_threshold::standard::fixture::<MinSig, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
            check(bls12381_threshold::vrf::fixture::<MinPk, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
            check(bls12381_threshold::vrf::fixture::<MinSig, _>(
                &mut test_rng(),
                NAMESPACE,
                participants,
            ));
        }
    }
}
