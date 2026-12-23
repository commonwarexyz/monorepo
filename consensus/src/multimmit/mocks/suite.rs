//! An in-memory signing ledger for protocol tests.
//!
//! [`Scheme`] uses [`certificate::mocks`] for all three roles. A signature or certificate is an
//! eight-byte ID. The committee's [`Ledger`] records the signer and subject of every signature
//! and the subject and signer set of every certificate.
//!
//! # Verification
//!
//! A signer gets the same ID each time it signs a subject. Verification checks the ledger
//! entry for that signer and subject, including the namespace. Certificate assembly requires
//! a quorum of distinct signers on one subject. Different signer sets yield different IDs.
//! Payment producers can count the signers of a DA certificate.
//!
//! V-QC and L-QC bundles list one signature per term, as in
//! [`fn_dsa`](crate::multimmit::scheme::fn_dsa). A verified attestation saves a lookup only
//! when it matches the listed signature.
//!
//! The ledger has no persistent signing keys. Use a cryptographic suite to exercise key
//! registration, verification costs, encoded sizes, or recovery across processes.

use crate::multimmit::{
    config::Parameters,
    scheme::{DaCertificateOf, Error, Generic},
};
use commonware_cryptography::{Hasher as _, Sha256, certificate, ed25519, sha256};
use commonware_utils::{Participant, TestRng, ordered::Set, union};
use core::fmt;
use rand_core::Rng as _;
use std::{cell::RefCell, collections::BTreeMap, sync::Arc};

/// Mock ordinary keys over [`OrdinarySubject`](crate::multimmit::scheme::OrdinarySubject)s.
pub mod ordinary {
    use crate::multimmit::scheme::{Namespace, OrdinarySubject};
    use commonware_cryptography::impl_certificate_mock;
    use commonware_utils::N5f1;

    impl_certificate_mock!(OrdinarySubject, Namespace, N5f1);
}

/// Mock data-availability certificates at `n - 2f` or more.
pub mod da {
    use crate::multimmit::scheme::{Available, DaSubject, Namespace};
    use commonware_cryptography::impl_certificate_mock;

    impl_certificate_mock!(&'a DaSubject, Namespace, Available);
}

/// Mock nullifications at `2f + 1`.
pub mod nullify {
    use crate::multimmit::scheme::{Namespace, NullifyFaults, NullifySubject};
    use commonware_cryptography::impl_certificate_mock;

    impl_certificate_mock!(&'a NullifySubject, Namespace, NullifyFaults);
}

/// The signatures and certificates one committee has issued.
///
/// The committee's signers and verifiers must share a ledger. Its tag is part of each signing
/// namespace. A numeric ID has meaning only within the ledger that issued it.
#[derive(Clone)]
pub struct Ledger {
    shared: certificate::mocks::Shared,
    tag: sha256::Digest,
}

impl fmt::Debug for Ledger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ledger")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

thread_local! {
    /// The ledgers [`Ledger::dealt`] has returned on this thread, by tag.
    static DEALT: RefCell<BTreeMap<sha256::Digest, Ledger>> = const { RefCell::new(BTreeMap::new()) };
}

impl Ledger {
    /// Returns an empty ledger whose artifacts are bound to `label`.
    pub fn new(label: &[u8]) -> Self {
        Self {
            shared: certificate::mocks::Shared::default(),
            tag: Sha256::hash(&[label]),
        }
    }

    /// Returns the ledger of the committee `rng` deals to `participants`.
    ///
    /// Dealing the same committee again on the same thread returns the same ledger, so a
    /// committee rebuilt from its seed verifies the artifacts of the original, as rebuilt real
    /// keys do.
    pub(super) fn dealt(rng: &mut TestRng, participants: &Set<ed25519::PublicKey>) -> Self {
        let seed = rng.next_u64().to_be_bytes();
        let parts = core::iter::once(seed.as_slice())
            .chain(participants.iter().map(AsRef::as_ref))
            .collect::<Vec<_>>();
        let tag = Sha256::hash(&parts);
        DEALT.with_borrow_mut(|dealt| {
            dealt
                .entry(tag)
                .or_insert_with(|| Self {
                    shared: certificate::mocks::Shared::default(),
                    tag,
                })
                .clone()
        })
    }

    /// Forgets the ledgers this thread dealt, so a run that shares its process with others signs as
    /// it would in a new one.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn forget_dealt() {
        DEALT.with_borrow_mut(BTreeMap::clear);
    }

    /// Binds the deployment namespace to this committee's tag.
    fn namespace(&self, namespace: &[u8]) -> Vec<u8> {
        union(namespace, self.tag.as_ref())
    }
}

/// The mock suite over Ed25519 identities.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Scheme;

impl fmt::Debug for Scheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("mocks::suite::Scheme")
    }
}

impl crate::multimmit::scheme::Scheme for Scheme {
    type Name = ed25519::PublicKey;
    type Ordinary = ordinary::Scheme<ed25519::PublicKey>;
    type Da = da::Scheme<ed25519::PublicKey>;
    type Nullify = nullify::Scheme<ed25519::PublicKey>;

    fn da_certificate_config(_: usize) {}

    fn nullification_config(_: usize) {}

    fn da_signers(da: &Self::Da, certificate: &DaCertificateOf<Self>) -> Option<usize> {
        da.certificate_signers(certificate)
            .map(|signers| signers.count())
    }

    fn write_suite_id(hasher: &mut commonware_cryptography::Sha256) {
        use commonware_cryptography::Hasher as _;
        hasher.update(b"mocks");
    }
}

impl Scheme {
    /// Creates a signer for participant `me` that records into `ledger`.
    ///
    /// Fails when `me` is not one of `participants` or the participants do not match the epoch
    /// configuration.
    pub fn signer(
        parameters: &Arc<Parameters>,
        participants: Set<ed25519::PublicKey>,
        me: Participant,
        ledger: &Ledger,
    ) -> Result<Generic<Self>, Error> {
        let namespace = ledger.namespace(parameters.namespace());
        let shared = &ledger.shared;
        let ordinary =
            ordinary::Scheme::signer(&namespace, participants.clone(), me, shared.clone())
                .ok_or(Error::UnknownKey)?;
        let da = da::Scheme::signer(&namespace, participants.clone(), me, shared.clone())
            .ok_or(Error::UnknownKey)?;
        let nullify = nullify::Scheme::signer(&namespace, participants, me, shared.clone())
            .ok_or(Error::UnknownKey)?;
        Generic::from_identities(parameters, ordinary, da, nullify)
    }

    /// Creates a verifier for `participants` that checks against `ledger`.
    pub fn verifier(
        parameters: &Arc<Parameters>,
        participants: Set<ed25519::PublicKey>,
        ledger: &Ledger,
    ) -> Result<Generic<Self>, Error> {
        let namespace = ledger.namespace(parameters.namespace());
        let shared = &ledger.shared;
        let ordinary = ordinary::Scheme::verifier(&namespace, participants.clone(), shared.clone());
        let da = da::Scheme::verifier(&namespace, participants.clone(), shared.clone());
        let nullify = nullify::Scheme::verifier(&namespace, participants, shared.clone());
        Generic::from_identities(parameters, ordinary, da, nullify)
    }

    /// Returns `signer` issuing a new signature each time it signs, even for one subject.
    ///
    /// Verification accepts every one of them. A faulty validator holds such a signer.
    pub fn randomized(signer: &Generic<Self>) -> Generic<Self> {
        Generic::from_identities(
            signer.parameters(),
            signer.ordinary().clone().randomized(),
            signer.da().clone().randomized(),
            signer.nullify().clone().randomized(),
        )
        .expect("the roles keep their committee")
    }
}

#[cfg(test)]
mod tests {
    use super::{Ledger, Scheme};
    use crate::{
        Epochable as _,
        multimmit::mocks::Committee,
        types::{Round, View},
    };
    use commonware_cryptography::Sha256;
    use commonware_parallel::Sequential;
    use commonware_utils::{ordered::Set, test_rng};

    #[test]
    fn a_randomized_signer_issues_distinct_valid_signatures() {
        let committee = Committee::<Scheme>::builder(7, 6).build();
        let signer = Scheme::randomized(&committee.signers[2]);
        let round = Round::new(committee.config.epoch(), View::new(3));
        let first = signer.sign_nullify(round).unwrap();
        let second = signer.sign_nullify(round).unwrap();
        assert_ne!(first, second);
        for share in [&first, &second] {
            assert!(
                committee
                    .verifier
                    .verify_nullify(&mut test_rng(), share, &Sequential)
            );
        }
        let honest = &committee.signers[1];
        assert_eq!(honest.sign_nullify(round), honest.sign_nullify(round));
    }

    #[test]
    fn rebuilt_committees_share_one_ledger_and_others_verify_nothing() {
        let committee = Committee::<Scheme>::builder(7, 6).build();
        let nullification = committee.nullification(View::new(3));
        let lqc = committee.lqc(View::new(4));

        // A committee dealt again from its seed verifies the original's artifacts.
        let rebuilt = Committee::<Scheme>::builder(7, 6).build();
        assert!(rebuilt.verifier.verify_nullification(
            &mut test_rng(),
            &nullification,
            &Sequential
        ));
        assert!(
            rebuilt
                .verifier
                .verify_lqc::<_, Sha256, _>(&mut test_rng(), &lqc, &Sequential)
                .is_some()
        );

        // Once forgotten, the same seed deals a new ledger.
        Ledger::forget_dealt();
        let forgetful = Committee::<Scheme>::builder(7, 6).build();
        assert!(!forgetful.verifier.verify_nullification(
            &mut test_rng(),
            &nullification,
            &Sequential
        ));

        // The same committee over another ledger verifies none of them.
        let participants = Set::try_from(committee.identities.clone()).unwrap();
        let other = Scheme::verifier(
            committee.config.parameters(),
            participants,
            &Ledger::new(b"other"),
        )
        .unwrap();
        assert!(!other.verify_nullification(&mut test_rng(), &nullification, &Sequential));
        assert!(
            other
                .verify_lqc::<_, Sha256, _>(&mut test_rng(), &lqc, &Sequential)
                .is_none()
        );
    }
}
