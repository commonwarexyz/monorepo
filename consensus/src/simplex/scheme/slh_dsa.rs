//! SLH-DSA implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! SLH-DSA does not benefit from batch verification, so the batcher verifies signatures as they
//! arrive. A certificate carries one signature per signer, 7,856 bytes each with
//! `SlhDsaBlake3_128s`.
//!
//! Simplex requires a scheme to produce the same signature encoding every time it signs the same
//! subject, and SLH-DSA does so by using the deterministic pure variant of FIPS 205.

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_slh_dsa::impl_certificate_slh_dsa;
use commonware_utils::N3f1;

impl_certificate_slh_dsa!(Subject<'a, D>, Namespace, N3f1);
