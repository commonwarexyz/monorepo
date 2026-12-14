//! FN-DSA (Falcon) implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**. Individual signatures can be safely presented to a third party
//! as evidence of liveness or of committing a fault. Certificates contain signer indices alongside
//! individual signatures, enabling secure per-validator activity tracking and fault detection.
//!
//! Like Secp256r1, FN-DSA does not benefit from batch verification, so the batcher verifies
//! signatures as they arrive. A certificate carries one signature per signer, 666 bytes each with
//! FN-DSA-512.
//!
//! FN-DSA signs deterministically without fresh randomness and with integer arithmetic that
//! matches across targets and signer versions (see `commonware_cryptography_fn_dsa`).

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;
use commonware_utils::N3f1;

impl_certificate_fn_dsa!(Subject<'a, D>, Namespace, N3f1);
