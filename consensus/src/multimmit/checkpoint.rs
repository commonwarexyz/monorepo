//! Checkpoint certificates from a Multimmit committee.
//!
//! [`aggregation`](crate::aggregation) certifies checkpoints of deterministic execution over
//! Multimmit's finalized stream, such as the state roots it commits to. [`Scheme`] lets the same
//! committee certify them with its `2f + 1` nullification sharing.
//!
//! Each quorum contains at least `f + 1` honest validators when at most `f` are faulty.
//! Honest validators compute the same digest, so a checkpoint certificate authenticates that
//! digest. If a bug makes `f + 1` honest validators agree on a wrong digest, `f` faulty validators
//! can help them certify it.
//!
//! [`Generic::checkpoint`](crate::multimmit::scheme::Generic::checkpoint) derives a checkpoint
//! scheme from the nullification sharing. [`CertificateVerifier`] needs only the group key.
//! Aggregation and Multimmit nullification use distinct namespace suffixes to separate
//! signatures made with the same key. Checkpoint signatures also bind the epoch, including
//! when a reshare preserves the group key.

use crate::{
    aggregation::types::{Item, Namespace},
    multimmit::faults::N5f1Nullification,
};
use commonware_cryptography::impl_certificate_bls12381_threshold;

impl_certificate_bls12381_threshold!(&'a Item<D>, Namespace, N5f1Nullification);

#[cfg(test)]
mod tests {
    use crate::{
        Epochable as _,
        aggregation::types::{Ack, Certificate, Item},
        multimmit::{
            faults::N5f1Nullification,
            mocks::{Bls, keys::test_config},
            types::PathLimits,
        },
        types::Height,
    };
    use commonware_cryptography::{
        Hasher as _, Sha256, Signer as _,
        bls12381::primitives::variant::{MinPk, MinSig, Variant},
        certificate::Roster as _,
        ed25519,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{Faults as _, Participant, non_empty, ordered::Set, test_rng};

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHECKPOINT_TEST";
    const OTHER_NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHECKPOINT_TEST_OTHER";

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
