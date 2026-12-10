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
//! Simplex requires a scheme to produce the same signature encoding every time it signs the same
//! subject, and ML-DSA does so by using the deterministic variant of FIPS 204.

use crate::simplex::{
    scheme::{Namespace, Scheme as SimplexScheme, Transfer},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey};
use commonware_cryptography_ml_dsa::{Variant, impl_certificate_ml_dsa};
use commonware_utils::N3f1;

impl_certificate_ml_dsa!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, P: PublicKey, V: Variant> SimplexScheme<D> for Scheme<P, V> {
    const TRANSFER: Transfer = Transfer::All;
}
