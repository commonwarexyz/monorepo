//! Ed25519 implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**: individual signatures can be safely
//! presented to some third party as evidence of either liveness or of committing a fault.
//! Certificates contain signer indices alongside individual signatures, enabling secure
//! per-validator activity tracking and fault detection.
//!
//! Ed25519 benefits from batch verification, so the batcher defers vote verification to check
//! signatures in batches.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{Digest, impl_certificate_ed25519};
#[cfg(test)]
use commonware_cryptography::{certificate::mocks::Fixture, ed25519::PublicKey};
use commonware_utils::{Array, N3f1};

impl_certificate_ed25519!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array> CertificateVerifier<D> for Scheme<N> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: super::Transfer = super::Transfer::All;
}

/// Returns participant zero as a non-signing member of the fixture's committee.
#[cfg(test)]
pub(crate) fn first_member(
    fixture: &Fixture<Scheme<PublicKey>>,
    namespace: &[u8],
) -> Scheme<PublicKey> {
    let roster = fixture.verifier.generic.participants.clone();
    Scheme::member(namespace, roster, &fixture.participants[0])
        .expect("first participant must be a member")
}
