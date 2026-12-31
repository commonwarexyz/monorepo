//! BLS12-381 multi-signature implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**: individual signatures can be
//! used by an external observer as evidence of either liveness or of committing a fault.
//! Certificates contain signer indices alongside an aggregated signature,
//! enabling secure per-validator activity tracking and conflict detection.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{
    Digest, bls12381::primitives::variant::Variant, impl_certificate_bls12381_multisig,
};
use commonware_utils::{Array, N3f1};

impl_certificate_bls12381_multisig!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array, V: Variant> CertificateVerifier<D> for Scheme<N, V> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: super::Transfer = super::Transfer::All;
}
