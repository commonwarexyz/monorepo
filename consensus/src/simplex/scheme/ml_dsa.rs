//! ML-DSA implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! Like Secp256r1, ML-DSA does not benefit from batch verification, so the batcher verifies
//! signatures as they arrive. A certificate carries one signature per signer, 3309 bytes each with
//! ML-DSA-65.
//!
//! The deterministic mode of FIPS 204 produces the same signature for a given key and subject.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::Digest;
use commonware_cryptography_ml_dsa::{Variant, impl_certificate_ml_dsa};
use commonware_utils::{Array, N3f1};

impl_certificate_ml_dsa!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array, V: Variant> CertificateVerifier<D> for Scheme<N, V> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: super::Transfer = super::Transfer::All;
}
