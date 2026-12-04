//! Falcon implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! Like Secp256r1, Falcon does not benefit from batch verification, so the batcher verifies
//! signatures as they arrive. A certificate carries one signature per signer, 666 bytes each with
//! Falcon-512.
//!
//! Simplex requires a scheme to produce the same signature encoding every time it signs the same
//! subject. Falcon does so by signing without fresh randomness and with integer arithmetic that
//! is the same on every target. A validator signs a nullify again on every retry, so two
//! versions of the signer must also sign alike (see `commonware_cryptography::falcon`).

use crate::simplex::{
    scheme::{Namespace, Native},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey, falcon::Variant, impl_certificate_falcon};
use commonware_utils::N3f1;

impl_certificate_falcon!(Subject<'a, D>, Namespace, N3f1);

impl<P: PublicKey, V: Variant> Native for Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}
