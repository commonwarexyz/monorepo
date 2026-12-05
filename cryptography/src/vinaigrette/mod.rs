//! Vinaigrette post-quantum threshold signature scheme on top of MAYO.
//!
//! Implements the Vinaigrette threshold framework (Celi-Escudero-Niot PQCrypto 2025;
//! Aranha-Borin-Celi-Niot TCHES 2026) over the homogeneous MAYO Round-2 signature scheme
//! in pure Rust using `commonware-simd` and `commonware-parallel`:
//!
//! - **Pure-Rust MAYO (`mayo1`, `mayo2`, `mayo3`, `mayo5`)**: NIST security levels 1, 3, and 5
//!   with Commonware `Signer`, `PrivateKey`, `Verifier`, `PublicKey`, `Signature`, and
//!   `BatchVerifier` traits, plus pre-expanded [`ExpandedPublicKey`] and tiled SIMD + parallel
//!   batch verification.
//! - **Threshold MPC (`threshold`, `mpc`, `solver`)**: `(t, n)` threshold signing for up to
//!   `n = 255` parties via `GF(256)` Shamir key sharing with zero-communication `GF(16)`
//!   additive projection, 128-bit SPDZ active security MACs over `GF(2^128)`, interactive DKG
//!   (`pi_KeyGen`), 4-round oblivious linear system solving (`Pi_Solve`), all three Vinaigrette
//!   variants (`ExplicitStandard`, `ExplicitDepthReduced`, `Standard`), and oblivious
//!   threshold verification (`verify_oblivious`).
//!
//! Verification of threshold-produced signatures uses the exact standard single-party MAYO
//! verification algorithm and public key format.

use thiserror::Error;

pub mod aes;
pub mod field;
pub mod mayo;
pub mod mpc;
pub mod params;
pub mod simd_ops;
pub mod solver;
pub mod threshold;

pub use field::{Gf16, Gf128, Gf256};
pub use mayo::{ExpandedPublicKey, ExpandedSecretKey, mayo1, mayo2, mayo3, mayo5};
pub use mpc::{ProtocolStats, SecurityMode};
pub use params::{Mayo1, Mayo2, Mayo3, Mayo5, Params};
pub use threshold::{
    KeyShare, PartialSignatureShare, Presignature, QuorumSession, ThresholdVariant, deal, dkg,
};

/// Errors returned by Vinaigrette threshold operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// Invalid `(t, n)` threshold parameters (must satisfy `1 <= t <= n <= 255`).
    #[error("invalid threshold parameters: t={t}, n={n} (require 1 <= t <= n <= 255)")]
    InvalidThreshold { t: usize, n: usize },
    /// Quorum size does not match threshold `t`.
    #[error("invalid quorum size: expected {expected}, got {actual}")]
    InvalidQuorumSize { expected: usize, actual: usize },
    /// Participant index is out of bounds.
    #[error("invalid participant index: {0}")] 
    InvalidParticipant(usize),
    /// Duplicate participant index supplied in quorum or partial signatures.
    #[error("duplicate participant index: {0}")] 
    DuplicateParticipant(usize),
    /// Shares disagree on `(n, t, mode)` or are missing MAC material.
    #[error("inconsistent key or signature shares")]
    InconsistentShares,
    /// Compact public key encoding is invalid.
    #[error("invalid compact public key")]
    InvalidPublicKey,
    /// SPDZ MAC check detected malicious modification or inconsistent opening.
    #[error("SPDZ MAC check failed: malicious party detected")]
    MacCheckFailed,
    /// Oblivious linear system solver exceeded maximum rank-deficiency retries.
    #[error("oblivious linear solver exceeded maximum retries")]
    MaxRetriesExceeded,
}
