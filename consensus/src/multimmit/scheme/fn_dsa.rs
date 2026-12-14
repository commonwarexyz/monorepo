//! FN-DSA (Falcon) keys for every role.
//!
//! Each participant registers one FN-DSA key, bound to its identity, that signs for all three
//! roles, each under its own namespace. FN-DSA signatures do not aggregate: aggregates and
//! certificates list one signature per signer (666 bytes each with
//! [`FnDsa512`](commonware_cryptography_fn_dsa::FnDsa512)), so they grow linearly with the
//! committee, and each signature is verified on its own. The suite needs no key registration
//! proofs, trusted dealer, or pairing-friendly curve.

use super::{DaCertificateOf, Error, Generic, Marker, generic::commit_suite_keys};
use crate::multimmit::config::Parameters;
use commonware_codec::FixedSize;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_cryptography_fn_dsa::{PrivateKey, PublicKey as FnDsaPublicKey, Variant};
use commonware_utils::{Array, ordered::BiMap};
use core::{fmt, hash::Hash};
use std::sync::Arc;

/// FN-DSA ordinary keys over [`OrdinarySubject`](super::OrdinarySubject)s.
pub mod ordinary {
    use crate::multimmit::scheme::{Namespace, OrdinarySubject};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;
    use commonware_utils::N5f1;

    impl_certificate_fn_dsa!(OrdinarySubject, Namespace, N5f1);
}

/// FN-DSA data-availability certificates at `n-2f` or more, listing their signers.
pub mod da {
    use crate::multimmit::scheme::{Available, DaSubject, Namespace};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;

    impl_certificate_fn_dsa!(&'a DaSubject, Namespace, Available);
}

/// FN-DSA nullifications at `2f+1`.
pub mod nullify {
    use crate::multimmit::scheme::{Namespace, NullifyFaults, NullifySubject};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;

    impl_certificate_fn_dsa!(&'a NullifySubject, Namespace, NullifyFaults);
}

/// The FN-DSA suite over identities `P` and FN-DSA parameter set `V`.
///
/// Its DA certificates list their signers, so it can run payment chains.
pub struct Scheme<P, V>(Marker<(P, V)>);

impl<P, V> Clone for Scheme<P, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P, V> Copy for Scheme<P, V> {}

impl<P, V> Default for Scheme<P, V> {
    fn default() -> Self {
        Self(Marker::default())
    }
}

impl<P, V> PartialEq for Scheme<P, V> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<P, V> Eq for Scheme<P, V> {}

impl<P, V> Hash for Scheme<P, V> {
    fn hash<H: core::hash::Hasher>(&self, _: &mut H) {}
}

impl<P, V> fmt::Debug for Scheme<P, V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("fn_dsa::Scheme")
    }
}

impl<P: Array, V: Variant> super::Scheme for Scheme<P, V> {
    type Name = P;
    type Ordinary = ordinary::Scheme<P, V>;
    type Da = da::Scheme<P, V>;
    type Nullify = nullify::Scheme<P, V>;
    type DaVerifier = Self::Da;
    type NullifyVerifier = Self::Nullify;

    fn da_certificate_config(participants: usize) -> usize {
        participants
    }

    fn nullification_config(participants: usize) -> usize {
        participants
    }

    fn da_signers(_: Option<&Self::Da>, certificate: &DaCertificateOf<Self>) -> Option<usize> {
        Some(certificate.signers().count())
    }

    fn write_suite_id(hasher: &mut Sha256) {
        hasher
            .update(b"fn_dsa")
            .update(&[0u8])
            .update(&(<V::PublicKey as FixedSize>::SIZE as u64).to_be_bytes())
            .update(&(<V::Signature as FixedSize>::SIZE as u64).to_be_bytes());
    }
}

impl<P: Array, V: Variant> Scheme<P, V> {
    /// Creates a signer for the participant whose FN-DSA key is `private_key`.
    ///
    /// `participants` maps each identity to its FN-DSA public key. Fails when the key is not one of
    /// the participants' keys or the participants do not match the epoch configuration.
    pub fn signer(
        parameters: &Arc<Parameters>,
        participants: BiMap<P, FnDsaPublicKey<V>>,
        private_key: PrivateKey<V>,
    ) -> Result<Generic<Self>, Error> {
        let namespace = parameters.namespace();
        let suite_keys = commit_suite_keys::<Self, _, _, _>(
            participants.keys().iter(),
            participants.values().iter(),
            core::iter::empty::<&[u8]>(),
        );
        let ordinary =
            ordinary::Scheme::signer(namespace, participants.clone(), private_key.clone())
                .ok_or(Error::UnknownKey)?;
        let da = da::Scheme::signer(namespace, participants.clone(), private_key.clone())
            .ok_or(Error::UnknownKey)?;
        let nullify = nullify::Scheme::signer(namespace, participants, private_key)
            .ok_or(Error::UnknownKey)?;
        Generic::new(parameters, ordinary, da, nullify, suite_keys)
    }

    /// Creates a verifier for `participants`, which maps each identity to its FN-DSA public key.
    pub fn verifier(
        parameters: &Arc<Parameters>,
        participants: BiMap<P, FnDsaPublicKey<V>>,
    ) -> Result<Generic<Self>, Error> {
        let namespace = parameters.namespace();
        let suite_keys = commit_suite_keys::<Self, _, _, _>(
            participants.keys().iter(),
            participants.values().iter(),
            core::iter::empty::<&[u8]>(),
        );
        let ordinary = ordinary::Scheme::verifier(namespace, participants.clone());
        let da = da::Scheme::verifier(namespace, participants.clone());
        let nullify = nullify::Scheme::verifier(namespace, participants);
        Generic::new(parameters, ordinary, da, nullify, suite_keys)
    }
}
