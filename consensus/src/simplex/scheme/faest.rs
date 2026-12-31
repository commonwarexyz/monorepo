//! FAEST v3.0 implementation of the [`Scheme`] trait for `simplex`.
//!
//! Votes are attributable. The batcher checks each signature on arrival. A certificate carries one
//! signature per set bit in the signer bitmap. A `FaestEm128s` signature occupies 3,466 bytes.
//!
//! Signing is deterministic. Each variant uses a distinct fixed `rho` in `H3` to separate signing
//! randomness even if two variants share key bytes.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::Digest;
use commonware_cryptography_faest::{Variant, impl_certificate_faest};
use commonware_utils::{Array, N3f1};

impl_certificate_faest!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array, V: Variant> CertificateVerifier<D> for Scheme<N, V> {
    const TRANSFER: super::Transfer = super::Transfer::All;
}
