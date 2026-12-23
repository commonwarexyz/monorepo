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
//! Configure the checkpoint keys and validator roster for each epoch. A threshold
//! [`CertificateVerifier`] needs only the namespace and group key. FN-DSA and ML-DSA
//! certificates include one signature per signer. All schemes sign the epoch.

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
        aggregation::{
            Aggregator,
            scheme::Scheme,
            types::{Ack, Activity, Item},
        },
        types::{Epoch, Height},
    };
    use commonware_cryptography::{
        Hasher as _, Sha256, certificate::mocks::Fixture, ed25519, sha256,
    };
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHECKPOINT_TEST";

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
                .0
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
}
