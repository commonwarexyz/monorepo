//! Signature-free Simplex.
//!
//! [`Verifier`] checks the certificates of signature-free Simplex. A certificate is the bitmap of
//! the participants that a node counted itself. Verification rejects every certificate, so no
//! certificate verifies for another node.

pub mod verifier;

pub use verifier::{Certificate, Verifier};
