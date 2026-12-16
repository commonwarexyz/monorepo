//! Checkpoint certificates from a Multimmit committee.
//!
//! [`aggregation`](crate::aggregation) certifies checkpoints of deterministic execution over
//! Multimmit's finalized stream, such as the state roots it commits to. The committee uses
//! its `2f + 1` nullification quorum with threshold BLS [`Scheme`], [`fn_dsa`] or [`ml_dsa`].
//!
//! Each quorum contains at least `f + 1` honest validators when at most `f` are faulty.
//! Honest validators compute the same digest, so a checkpoint certificate authenticates that
//! digest. If a bug makes `f + 1` honest validators agree on a wrong digest, `f` faulty validators
//! can help them certify it.
//!
//! [`Generic::checkpoint`](crate::multimmit::scheme::Generic::checkpoint) derives a BLS checkpoint
//! scheme from the nullification sharing. [`CertificateVerifier`] needs only the group key.
//! Distinct namespace suffixes separate BLS checkpoint signatures from nullification
//! signatures made with the same key. For FN-DSA and ML-DSA, configure the signing keys
//! and the mapping from validator identities to public keys for each epoch. Size the
//! channel and proof storage for one signature per signer. All schemes sign the epoch.

use crate::{
    aggregation::types::{Item, Namespace},
    multimmit::faults::N5f1Nullification,
};
use commonware_cryptography::impl_certificate_bls12381_threshold;

impl_certificate_bls12381_threshold!(&'a Item<D>, Namespace, N5f1Nullification);

pub mod fn_dsa {
    //! FN-DSA checkpoint certificates with one signature per signer.

    use super::{Item, N5f1Nullification, Namespace};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;

    impl_certificate_fn_dsa!(&'a Item<D>, Namespace, N5f1Nullification);
}

pub mod ml_dsa {
    //! ML-DSA checkpoint certificates with one signature per signer.

    use super::{Item, N5f1Nullification, Namespace};
    use commonware_cryptography_ml_dsa::impl_certificate_ml_dsa;

    impl_certificate_ml_dsa!(&'a Item<D>, Namespace, N5f1Nullification);
}

#[cfg(test)]
mod tests {
    use super::{fn_dsa, ml_dsa};
    use crate::{
        Epochable as _,
        aggregation::{
            Aggregator,
            scheme::Scheme,
            types::{Ack, Activity, Certificate, Item},
        },
        multimmit::{
            faults::N5f1Nullification,
            mocks::{Bls, keys::test_config},
            types::PathLimits,
        },
        types::{Epoch, Height},
    };
    use commonware_cryptography::{
        Hasher as _, Sha256, Signer as _,
        bls12381::primitives::variant::{MinPk, MinSig, Variant},
        certificate::{Roster as _, mocks::Fixture},
        ed25519, sha256,
    };
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_parallel::Sequential;
    use commonware_utils::{Faults as _, Participant, non_empty, ordered::Set, test_rng};

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHECKPOINT_TEST";
    const OTHER_NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHECKPOINT_TEST_OTHER";

    #[test]
    fn post_quantum_checkpoints_require_five_votes_and_detect_three_dissenters() {
        let mut rng = test_rng();
        check_thresholds(fn_dsa::fixture::<FnDsa512, _>(&mut rng, NAMESPACE, 11));
        check_thresholds(ml_dsa::fixture::<MlDsa65, _>(&mut rng, NAMESPACE, 11));
    }

    fn check_thresholds<S: Scheme<sha256::Digest, Name = ed25519::PublicKey>>(fixture: Fixture<S>) {
        let item = Item {
            epoch: Epoch::new(7),
            height: Height::new(9),
            digest: Sha256::hash(&[b"state root"]),
        };
        let vote = |observer: &mut Aggregator<S, _>, index: usize| {
            let ack = Ack::sign(&fixture.schemes[index], item.clone()).unwrap();
            observer
                .ack(
                    &mut test_rng(),
                    &fixture.participants[index],
                    ack,
                    &Sequential,
                )
                .unwrap()
        };
        let mut observer = Aggregator::new(item.epoch, item.height, &fixture.verifier);
        assert!(observer.local(item.digest, &Sequential).is_none());
        for index in 0..4 {
            assert!(vote(&mut observer, index).is_none());
        }
        let Some(Activity::Certified(certificate)) = vote(&mut observer, 4) else {
            panic!("five votes must certify the checkpoint");
        };
        assert!(certificate.verify(&mut test_rng(), &fixture.verifier, &Sequential));

        let mut observer = Aggregator::new(item.epoch, item.height, &fixture.verifier);
        let other = Sha256::hash(&[b"other state root"]);
        assert!(observer.local(other, &Sequential).is_none());
        assert!(vote(&mut observer, 0).is_none());
        assert!(vote(&mut observer, 1).is_none());
        assert!(matches!(
            vote(&mut observer, 2),
            Some(Activity::Diverged(_))
        ));
    }

    #[test]
    fn committee_nullification_keys_certify_checkpoints() {
        certifies_checkpoints::<MinPk>();
        certifies_checkpoints::<MinSig>();
    }

    fn certifies_checkpoints<V: Variant>() {
        let identities = Set::try_from(
            (0..6)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let config = test_config(
            7,
            NAMESPACE,
            6,
            (0..6).map(Participant::new).collect(),
            PathLimits::new(1, 0),
        );
        let parameters = config.parameters();
        let committee = Bls::<V>::deal(&mut test_rng(), parameters, &identities).unwrap();
        let schemes = committee
            .signers
            .iter()
            .map(|signer| {
                let scheme = signer.checkpoint(NAMESPACE).unwrap();
                assert_eq!(scheme.me(), signer.nullify().unwrap().me());
                scheme
            })
            .collect::<Vec<_>>();
        let item = Item {
            epoch: parameters.epoch(),
            height: Height::new(9),
            digest: Sha256::hash(&[b"state root"]),
        };
        let acks = schemes
            .iter()
            .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
            .collect::<Vec<_>>();

        let quorum = N5f1Nullification::quorum(schemes.len()) as usize;
        assert_eq!(quorum, 3);
        let below = &acks[..quorum - 1];
        assert!(Certificate::from_acks(&schemes[0], non_empty![@below], &Sequential).is_err());
        let quorum = &acks[..quorum];
        let certificate =
            Certificate::from_acks(&schemes[0], non_empty![@quorum], &Sequential).unwrap();

        let verifier = committee.verifier.checkpoint(NAMESPACE).unwrap();
        assert!(acks[0].verify(&mut test_rng(), &verifier, &Sequential));
        assert!(certificate.verify(&mut test_rng(), &verifier, &Sequential));
        let observer = committee.verifier.checkpoint_verifier(NAMESPACE);
        assert!(certificate.verify(&mut test_rng(), &observer, &Sequential));

        let certs_only = Bls::<V>::certificate_verifier(
            parameters,
            committee.roster,
            *committee.da.public(),
            *committee.nullification.public(),
        )
        .unwrap();
        assert!(certs_only.checkpoint(NAMESPACE).is_none());
        let observer = certs_only.checkpoint_verifier(NAMESPACE);
        assert!(certificate.verify(&mut test_rng(), &observer, &Sequential));
        let mut relabeled = certificate.clone();
        relabeled.item.epoch = item.epoch.next();
        assert!(!relabeled.verify(&mut test_rng(), &observer, &Sequential));
        let other = certs_only.checkpoint_verifier(OTHER_NAMESPACE);
        assert!(!certificate.verify(&mut test_rng(), &other, &Sequential));
    }
}
