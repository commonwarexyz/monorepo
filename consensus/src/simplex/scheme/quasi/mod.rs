//! Post-quantum Simplex signing suites pairing view-assigned one-time keys with a stateless
//! fallback key.
//!
//! Each validator registers a mandatory stateless fallback key `K` (for example, SLH-DSA) and
//! optional one-time epoch roots for `Notarize` and for `Finalize`/`Nullify`. Within each tree's
//! slot capacity, votes use the assigned one-time key. Later views, and validators without that
//! role's tree, use `K`.
//!
//! # Choosing a Suite
//!
//! ```text
//! suite       Notarize            Finalize / Nullify   fallback  committee rule
//! ----------  ------------------  -------------------  --------  ------------------------------
//! Wots        WOTS+C              Deterministic QUASI  K         Det-QUASI-sound N3f1
//! Sugar       Salted Sugar-QUASI  Deterministic QUASI  K         Det-QUASI-sound and g >= g_min
//! ```
//!
//! Both suites require the committee to pass Deterministic QUASI soundness for `Finalize` and
//! `Nullify`.
//!
//! - Use [Wots] when committees can have `n = 3f + 1` (for example `n = 4, 64, 100`) or when
//!   `Notarize` must keep full 128-bit unforgeability per signer.
//! - Use [Sugar] for smaller `Notarize` certificates when every committee satisfies the profile's
//!   `g_min`. `S2*` profiles require `g = n - 3f >= 2` (`n = 3f + 2` or `3f + 3`) and `S3*`
//!   profiles require `g = 3` (`n = 3f + 3`, such as `n = 96`).
//!
//! Committees that can reach `n = 3f + 1` must quantize committee sizes to use [Sugar], or switch
//! those epochs to [Wots] with `impl_certificate_indexed!`. Call [Suite::validate] before
//! provisioning epoch keys.
//!
//! # Signing Schedule
//!
//! Let `EN` be the `Notarize` tree layout (1 slot per view) and `EQ` be the Deterministic QUASI
//! layout (2 slots per view, so `EQ::SLOTS >= 2` is needed to cover view 1).
//!
//! ```text
//! views             vote            signer path                           certificates
//! ----------------  --------------  ------------------------------------  ----------------
//! 1..=EN::SLOTS     Notarize(v, B)  WOTS+C / Sugar slot v - 1, else K     N, F, HybridN
//! 1..=EQ::SLOTS/2   Finalize(v, B)  Det-QUASI slot 2*(v - 1), else K      D, F, HybridD
//! 1..=EQ::SLOTS/2   Nullify(v)      Det-QUASI slot 2*(v - 1) + 1, else K  D, F, HybridD
//! past role window  any vote        stateless fallback K                  F
//!
//! N = Notarize, D = Decision, F = Fallback, HybridN = HybridNotarize, HybridD = HybridDecision
//! ```
//!
//! Any validator may omit either one-time root set at epoch start, or restart with `None` for a
//! tree it lost. Unregistered positions hash to empty chunk leaves so both super-roots and the
//! 100-byte [Checkpoint] remain defined for any `0..=n` registration subset.
//!
//! Within a role's window, a signer holding that role's full tree signs only from the tree and
//! returns `None` for a spent slot or the partner of a spent `Finalize`/`Nullify` pair. Never
//! share epoch tree seeds or roots across roles or epochs.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer with the
//! same trees and replay the journal. If a one-time tree is lost, open a signer with `None` for
//! that tree. Direct callers must also persist and replay vote decisions because fallback signing
//! is stateless.
//!
//! # Certificate Assembly and Shrinking
//!
//! Let `q = N3f1::quorum(n) = n - f` with `f = (n - 1) / 3`. Assembly selects `q` distinct votes
//! from verified inputs, preferring one-time votes over fallback votes. Shrinking applies the same
//! rule to a verified certificate carrying fallback or surplus votes using matching local votes.
//!
//! ```text
//! valid one-time votes, at most q = n - f
//!   |-- q votes --> pure Notarize / Decision (light proof omits fallback::Proof roster)
//!   +-- fewer ----> all valid one-time votes + fewest fallback votes to reach q
//! ```
//!
//! # Namespaces
//!
//! ```text
//! ROSTER   + ordered (identity, fallback key) pairs -> roster digest
//! NOTARIZE + epoch context -> WOTS+C or Salted Sugar-QUASI namespace
//! DECISION + epoch context -> Deterministic QUASI namespace
//! FALLBACK + epoch context -> stateless fallback namespace
//!
//! epoch context = epoch | engine tag | Notarize params | Decision params | roster digest | app ns
//! ```
//!
//! Use a fresh tree and voter partition each epoch. The application namespace must identify the
//! network, hash family, and fallback suite. Both one-time and fallback suites must be secure
//! because verifiers accept fallback votes at any nonzero view.
//!
//! # Attributability
//!
//! Both [Wots] and [Sugar] use Deterministic QUASI for `Finalize` and `Nullify`, where an
//! individual share opens too few codeword coordinates to authenticate a statement outside a
//! quorum. Because `Attester::is_attributable` is scheme-wide, it returns `false` for both suites.
//! [AttributableReporter] therefore drops per-vote activity and fault proofs and forwards
//! certificates.
//!
//! [AttributableReporter]: crate::simplex::scheme::reporter::AttributableReporter

mod light;
#[cfg(feature = "mocks")]
mod mocks;
mod proof;
mod route;
mod scheme;
mod suite;
#[cfg(test)]
mod tests;

use crate::simplex::scheme::fallback;
use commonware_cryptography::PublicKey;
use commonware_utils::ordered::BiMap;
pub use light::{Checkpoint, FullCertificate, LightCertificate, LightVerifier, Prover};
#[cfg(feature = "mocks")]
pub use mocks::fixture;
pub use proof::{Certificate, Proof};
pub use route::{Keys, Registration};
pub use scheme::Scheme;
pub use suite::{Sugar, Suite, Wots};

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_ROSTER";

/// Derives the namespace for `Notarize` votes signed by one-time keys.
const NOTARIZE_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_NOTARIZE";

/// Derives the namespace for `Finalize` and `Nullify` votes signed by QUASI keys.
const DECISION_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_DECISION";

/// Derives the namespace for votes signed by stateless fallback keys.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FALLBACK";

/// Commits to the ordered `(identity, fallback key)` pairs for a Simplex QUASI epoch.
pub fn roster_commitment<S: Suite>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> S::Digest {
    fallback::roster_commitment::<S::Hasher>(ROSTER_DOMAIN, roster)
}

/// Errors returned when configuring a Simplex QUASI [Scheme] or [LightVerifier].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The committee is empty or exceeds `u32::MAX` participants.
    #[error("committee size must be between 1 and u32::MAX")]
    InvalidCommitteeSize,
    /// The committee size fails the `Notarize` soundness check.
    #[error("committee of size {participants} is not sound for Notarize over {slots} slots")]
    UnsupportedNotarizeCommittee {
        /// Number of validators in the committee.
        participants: u32,
        /// Number of `Notarize` slots configured by the suite layout.
        slots: usize,
    },
    /// The committee size fails the Deterministic QUASI soundness check.
    #[error(
        "committee of size {participants} is not sound for Deterministic QUASI over {slots} slots"
    )]
    UnsupportedDecisionCommittee {
        /// Number of validators in the committee.
        participants: u32,
        /// Number of decision slots configured by the suite layout.
        slots: usize,
    },
    /// Two validators registered identical epoch roots or fallback public keys.
    ///
    /// Applications must resolve colliding registrations deterministically before constructing a
    /// committee (for example, by clearing a later registrant's duplicate one-time roots or
    /// excluding a duplicate fallback registrant).
    #[error("duplicate epoch roots or fallback key across validators")]
    DuplicateRegistration,
    /// The local keys do not all belong to one registered participant, or a tree is a prefix tree.
    #[error("local keys must belong to one registered participant and full trees")]
    InvalidKeys,
}
