//! Modular Direct King-DN + PRG-seeded Vandermonde MPC primitives and single-epoch
//! presignature factory for Classic UOV Vinaigrette over `commonware-p2p`.
//!
//! Exploits Simplex's honest-supermajority assumption (`n >= 3f + 1` or `n >= 5f + 1`) so
//! every validator runs isolated with zero shared in-memory secrets:
//!
//! - [`transport`]: DoS-hardened framed P2P transport, timed exchanges, and Direct King-DN
//!   star openings (`O(1)` per validator in `n`).
//! - [`prg`]: PRG-seeded Shamir + Vandermonde extraction helpers and commit-reveal randomness.
//! - [`audit`]: Always-on zero-leakage 128-bit RLC audits, per-King equivocation detection
//!   with majority repair, and zero-leakage dispute resolution.
//! - [`batch`]: Decomposed 4-step Direct King-DN presignature factory supporting both
//!   [`MacMode::OptimisticNoMac`] and [`MacMode::PerVerifier`].
//!
//! # Fault-Model Attribution Guarantees
//!
//! - Under `N5f1` (`m > 4 * degree`), Reed-Solomon Berlekamp-Welch decoding provides full
//!   identifiable abort and peer exclusion on every degree-`f` and degree-`2f` dispute.
//! - Under `N3f1` (`m <= 4 * degree`), King equivocation, offline timeouts, and degree-`f`
//!   share faults are attributed and excluded, while degree-`2f` disputes safely abort and
//!   retry without risking rushing false blames (degree-`2f` RS parity `n - (2f + 1) = f < 2f`
//!   detects corruption with soundness `1 - 2^-128` but cannot decode `f` Byzantine errors).
//!
//! Epoch DKG and proactive constant-`cpk` resharing ceremonies live in `commonware-glue`.

pub mod audit;
pub mod batch;
pub mod prg;
pub mod transport;

#[cfg(test)]
mod tests;

pub use batch::preprocess_batch;
pub use commonware_cryptography::vinaigrette::dkg::validate_committee;
use commonware_cryptography::{Hasher as _, Sha256, vinaigrette::Error as VinaigretteError};
use std::time::Duration;
use thiserror::Error;

pub(crate) const P2P_CHUNK_BYTES: usize = 256 * 1024;
pub(crate) const P2P_HEADER_BYTES: usize = 17;
/// Maximum legal chunk count per P2P message (64 MiB), bounding untrusted allocations.
pub(crate) const MAX_P2P_CHUNKS: u16 = 256;
/// Maximum in-flight multi-chunk reassemblies buffered per remote sender.
pub(crate) const MAX_PARTIALS_PER_SENDER: usize = 32;
/// Maximum completed unread messages buffered per remote sender.
pub(crate) const MAX_COMPLETED_PER_SENDER: usize = 64;
/// Maximum total buffered bytes (partials + completed) per remote sender (64 MiB).
pub(crate) const MAX_BUFFERED_BYTES_PER_SENDER: usize = 64 * 1024 * 1024;
/// Default timeout for a single synchronous MPC P2P round.
pub const ROUND_TIMEOUT: Duration = Duration::from_secs(2);
/// Default timeout waiting for a King broadcast.
pub const KING_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum protocol retry attempts per batch or ceremony session.
pub const MAX_PROTOCOL_RETRIES: usize = 16;

/// Domain separator for commit-reveal public seeds.
pub const SEED_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_SEED_COMMIT";
/// Domain separator for piggybacked per-batch salt commitments.
pub const SALT_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_SALT_COMMIT";
/// Domain separator for PRG-seeded random degree-`f` sharings.
pub const PRG_RAND_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_PRG_RAND";
/// Domain separator for PRG-seeded degree-`f` double-sharings.
pub const PRG_DBL_LO_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_PRG_DBL_LO";
/// Domain separator for PRG-seeded degree-`2f` double-sharings.
pub const PRG_DBL_HI_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_PRG_DBL_HI";
/// Domain separator for PRG-seeded degree-`2f` zero-sharings.
pub const PRG_ZERO_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_PRG_ZERO";
/// Domain separator for PRG-seeded degree-`d_sign` zero-sharings.
pub const PRG_SIG_ZERO_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_PRG_SIG_ZERO";
/// Domain separator for post-step active RLC audit seed commitments.
pub const AUDIT_COMMIT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_AUDIT_COMMIT";
/// Domain separator for active 128-bit RLC audit challenges.
pub const AUDIT_CHAL_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_VINAIGRETTE_UOV_AUDIT_CHAL";

pub(crate) const KING_OK: u8 = 0;
pub(crate) const KING_DISPUTE: u8 = 1;

/// Zeroizes a byte slice with a compiler fence.
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Zeroizes every buffer in `vecs`.
pub fn wipe_vecs(vecs: &mut [Vec<u8>]) {
    for v in vecs {
        wipe_bytes(v);
    }
}

/// Domain-separated SHA-256 hash over length-prefixed slices.
pub fn hash32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::default();
    h.update(domain);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let (_, d) = h.finalize();
    d.as_ref().try_into().expect("sha256 is 32 bytes")
}

/// Errors returned by networked P2P Vinaigrette MPC protocols.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Invalid committee parameters (require `4 <= n <= 255` and `n >= 3f + 1`).
    #[error(
        "invalid P2P committee parameters: n={n}, degree={degree}, signing_threshold={signing_threshold}"
    )]
    InvalidCommittee {
        /// Committee size.
        n: usize,
        /// Shamir MPC polynomial degree `f`.
        degree: usize,
        /// Online signing threshold `t = (n + f) / 2 + 1`.
        signing_threshold: usize,
    },
    /// Local validator index is out of bounds.
    #[error("local validator index {0} is out of bounds")]
    InvalidParticipant(usize),
    /// Underlying P2P receiver closed or errored.
    #[error("P2P transport closed")]
    TransportClosed,
    /// Too many Byzantine peers were excluded to maintain the required honest threshold.
    #[error("insufficient honest participants remaining: have {remaining}, need {required}")]
    InsufficientHonest {
        /// Remaining active participants.
        remaining: usize,
        /// Minimum active participants required.
        required: usize,
    },
    /// Cryptographic verification failed.
    #[error("cryptographic verification failed: {0}")]
    Crypto(#[from] VinaigretteError),
    /// Reshared key `P3` failed verification against the constant compact public key.
    #[error("reshared key P3 did not match constant compact public key")]
    ReshareKeyMismatch,
}

/// Per-verifier MAC delivery mode for Direct King-DN presignature generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacMode {
    /// Pure Direct King-DN `O(1)`-in-`n` mode: Step 4 computes degree-`(t_sign - 1)`
    /// presignatures 100% locally with zero per-verifier MAC delivery.
    OptimisticNoMac,
    /// Full synchronous Simplex `verify_attestation` mode: delivers per-verifier BDOZ MAC
    /// columns sized by [`commonware_cryptography::vinaigrette::MacTagConfig`].
    PerVerifier(commonware_cryptography::vinaigrette::MacTagConfig),
}

impl Default for MacMode {
    fn default() -> Self {
        Self::PerVerifier(commonware_cryptography::vinaigrette::MacTagConfig::Compact64)
    }
}

/// Summary metrics and blamed peers from a completed P2P MPC protocol execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2pProtocolReport<Pk> {
    /// Sequential network rounds executed.
    pub rounds: usize,
    /// Total wire bytes transmitted by this validator.
    pub bytes_sent: usize,
    /// Number of King rotations triggered by Byzantine King faults or timeouts.
    pub king_rotations: usize,
    /// Byzantine peers mathematically identified and blocked via [`commonware_p2p::Blocker`].
    pub blamed: Vec<Pk>,
}

impl<Pk> Default for P2pProtocolReport<Pk> {
    fn default() -> Self {
        Self {
            rounds: 0,
            bytes_sent: 0,
            king_rotations: 0,
            blamed: Vec::new(),
        }
    }
}

/// Fault classification returned by individual P2P MPC sub-rounds.
pub enum RoundFault {
    /// One or more peers cryptographically proved to be Byzantine (should be blocked).
    Blamed(Vec<usize>),
    /// Temporarily offline/lagging or disputed peer(s) excluded for this attempt without banning.
    TimedOut(Vec<usize>),
    /// Degree-`2f` opening dispute involving `king_id` (never blindly bans `king_id`).
    KingDispute {
        /// Participant index of the King for this opening.
        king_id: usize,
    },
    /// Round 1 / audit polynomial check failed; caller should run per-dealer attribution.
    Round1AuditFailed,
    /// Retry attempt with rotated Kings without banning any peer.
    Retry,
    /// Unrecoverable transport or configuration error.
    Fatal(P2pError),
}

impl From<P2pError> for RoundFault {
    fn from(err: P2pError) -> Self {
        Self::Fatal(err)
    }
}

/// Optional Byzantine fault-injection hook used only in deterministic adversarial tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TestFaultConfig {
    /// Corrupt King's broadcast output by XORing byte 0 with 0x55 when this peer is King.
    pub corrupt_king_broadcast: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 1.
    pub corrupt_step1_share: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 2.
    pub corrupt_step2_share: bool,
    /// Corrupt this peer's degree-`2f` share sent to the King in Step 3.
    pub corrupt_step3_share: bool,
    /// Flip 1 bit of the first King's opening hash in `p2p_active_audit` (attempts to frame Kings).
    pub flip_audit_king_hash: bool,
    /// Corrupt 1 byte of `zeros_sig` sent to the last active peer in Round 1 (attempts to frame online).
    pub corrupt_zeros_sig_for_last: bool,
    /// Corrupt 1 byte of `dbl_hi` (breaking `dbl_lo(0) == dbl_hi(0)`) dealt by this peer in Round 1.
    pub corrupt_dbl_hi_secret: bool,
}
