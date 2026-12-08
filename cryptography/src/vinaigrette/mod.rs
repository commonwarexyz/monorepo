//! Vinaigrette post-quantum threshold signature scheme over Classic UOV (GF(256)).
//!
//! Implements pure-Rust Unbalanced Oil and Vinegar (UOV) signatures ([uov_ip] NIST Round 3
//! Level 1, 135 B signature; [uov_iii] NIST Round 3 Level 3, 209 B signature) and Vinaigrette
//! two-phase
//! (offline/online) threshold signing using commonware-simd and commonware-parallel:
//!
//! - Pure-Rust UOV (uov_ip, uov_iii): Native GF(256) with Commonware Signer, PrivateKey,
//!   Verifier, PublicKey, Signature, and BatchVerifier traits, plus [ExpandedPublicKey] and
//!   tiled SIMD batch verification.
//! - Distributed MPC Core (distributed): Precomputed Reed-Solomon / Berlekamp-Welch decoding,
//!   PRG-seeded Shamir & Vandermonde double-sharing / zero-sharing (O(1) per-party egress in n),
//!   local UOV linear maps, and exact GF(256)-linear Carter-Wegman MACs.
//! - Certificate Scheme & Durable Slot-Burn (certificate): PresignedScheme + MacScheme
//!   integration with crash-safe BLAKE3-checksummed FileSlotStore WAL.
//!
//! Recovered threshold certificates are standard single-party UOV signatures (135 B or 209 B).

use thiserror::Error;

pub mod aes;
#[cfg(feature = "std")]
pub mod certificate;
pub mod distributed;
pub mod dkg;
pub mod field;
pub mod params;
pub mod presign;
pub mod simd_ops;
pub mod threshold;
pub mod uov;

#[cfg(feature = "std")]
pub use distributed::{FileKeyStore, PersistedKeyState};
pub use field::{Gf32, Gf64, Gf128, Gf256};
pub use params::{Params, UovIII, UovIp};
pub use threshold::{
    CommitteeSession, KeyShare, MacKeySize, MacTag, MacTagConfig, ShamirPresignatureShare,
    VerifierMacKey, combine_shamir_partials, combine_shamir_partials_with_blame, deal,
    partial_sign_shamir_raw, verify_partial_mac_raw,
};
pub use uov::{ExpandedPublicKey, ExpandedSecretKey, uov_iii, uov_ip};

/// Errors returned by Vinaigrette threshold operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// Invalid (t, n) threshold parameters (must satisfy 1 <= t <= n <= 255).
    #[error("invalid threshold parameters: t={t}, n={n} (require 1 <= t <= n <= 255)")]
    InvalidThreshold { t: usize, n: usize },
    /// Quorum size does not match threshold t.
    #[error("invalid quorum size: expected {expected}, got {actual}")]
    InvalidQuorumSize { expected: usize, actual: usize },
    /// Participant index is out of bounds.
    #[error("invalid participant index: {0}")]
    InvalidParticipant(usize),
    /// Duplicate participant index supplied in quorum or partial signatures.
    #[error("duplicate participant index: {0}")]
    DuplicateParticipant(usize),
    /// Shares disagree on (n, t, mode) or are missing MAC material.
    #[error("inconsistent key or signature shares")]
    InconsistentShares,
    /// Compact public key encoding is invalid.
    #[error("invalid compact public key")]
    InvalidPublicKey,
    /// Active verification or MAC check detected a malicious party.
    #[error("active MPC / MAC check failed: malicious party detected")]
    MacCheckFailed,
    /// Oblivious linear system solver exceeded maximum rank-deficiency retries.
    #[error("oblivious linear solver exceeded maximum retries")]
    MaxRetriesExceeded,
}
