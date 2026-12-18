//! SLH-DSA implementation of the [`Scheme`] trait for `simplex`.
//!
//! Votes are attributable. The batcher checks each signature on arrival. A certificate carries one
//! signature per set bit in the signer bitmap. A `SlhDsaBlake3_128s` signature occupies 7,856
//! bytes.
//!
//! Signing uses the public seed for `opt_rand` so the same key and subject produce identical
//! signatures.

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography::slh_dsa::impl_certificate_slh_dsa;
use commonware_utils::N3f1;

impl_certificate_slh_dsa!(Subject<'a, D>, Namespace, N3f1);
