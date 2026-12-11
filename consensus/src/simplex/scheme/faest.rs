//! FAEST v3.0 implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! FAEST does not benefit from batch verification, so the batcher verifies signatures as they
//! arrive. A certificate carries one signature per signer, 3,466 bytes each with `FaestEm128s`.
//!
//! Simplex requires a scheme to produce the same signature encoding every time it signs the same
//! subject, and FAEST does so by passing a fixed variant-specific `rho` to `H3`. Two releases
//! must produce the same signature for the same key and subject (see `commonware_cryptography_faest`).

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_faest::impl_certificate_faest;
use commonware_utils::N3f1;

impl_certificate_faest!(Subject<'a, D>, Namespace, N3f1);
