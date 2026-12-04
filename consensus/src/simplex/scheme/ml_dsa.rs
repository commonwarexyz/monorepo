//! ML-DSA-65 implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! Like Secp256r1, ML-DSA-65 does not benefit from batch verification, so the batcher verifies
//! signatures as they arrive. A certificate carries one 3309 byte signature per signer.
//!
//! Simplex requires a scheme to produce the same signature encoding every time it signs the same
//! subject, and ML-DSA-65 does so by using the deterministic variant of FIPS 204.

use crate::simplex::{
    scheme::{Namespace, Native},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey, impl_certificate_ml_dsa};
use commonware_utils::N3f1;

impl_certificate_ml_dsa!(Subject<'a, D>, Namespace, N3f1);

impl<P: PublicKey> Native for Scheme<P> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}
