//! SLH-DSA implementation of the [`Scheme`] trait for `simplex`.
//!
//! Votes are attributable. The batcher checks each signature on arrival. A certificate carries one
//! signature per set bit in the signer bitmap. A `SlhDsaBlake3_128s` signature occupies 7,856
//! bytes.
//!
//! Signing uses the public seed for `opt_rand` so the same key and subject produce identical
//! signatures.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::Digest;
use commonware_cryptography_slh_dsa::{Variant, impl_certificate_slh_dsa};
use commonware_utils::{Array, N3f1};

impl_certificate_slh_dsa!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array, V: Variant> CertificateVerifier<D> for Scheme<N, V> {
    const TRANSFER: super::Transfer = super::Transfer::All;
}
