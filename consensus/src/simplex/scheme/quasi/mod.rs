//! Slot-major Salted Sugar-QUASI notarizations paired with Deterministic QUASI finalizations
//! and nullifications, with stateless fallback beyond the one-time view horizon.
//!
//! # Per-Role Key Assignment
//!
//! Within the epoch's one-time view horizon (`1 <= view <= ES::SLOTS`), each Simplex role uses a
//! dedicated slot so honest validators never mix keys or secret salts across roles:
//!
//! ```text
//!   view v (1 <= v <= ES::SLOTS)               view v > ES::SLOTS
//!   -----------------------------------------  ------------------
//!   Notarize(v, B)  Sugar-QUASI  slot v - 1    stateless fallback K
//!   Finalize(v, B)  Det-QUASI    slot 2*(v-1)  stateless fallback K
//!   Nullify(v)      Det-QUASI    slot 2*(v-1)+1 stateless fallback K
//! ```
//!
//! - `Notarize` uses Salted Sugar-QUASI with counter-free constant-sum unranking, root-committed
//!   secret salts and optional shared proposal digest stretching. Security relies on the `N3f1`
//!   honest quorum intersection `g = n - 3f >= S::MIN_OVERLAP` (`n = 3f + 2` or `n = 3f + 3`,
//!   such as `n = 63` or `n = 96`). Committees with `g = 1` (square `n = 3f + 1`) are rejected
//!   at construction.
//! - `Finalize` and `Nullify` use Deterministic QUASI over `GF(2^8)` Reed-Solomon codes on
//!   disjoint even/odd slots with atomic local mutual exclusion and crash/journal replay.
//! - Keeping the `Notarize` Sugar-QUASI tree completely separate from the `Finalize`/`Nullify`
//!   tree ensures that signing `Nullify(v)` never discloses the `Notarize(v)` salt.
//! - Pure slot-major layouts (`HEIGHT = 0`) eliminate per-signer lower Merkle paths while
//!   chunk-major `EpochSuperTree` multiproofs keep light-client proofs compact.
//!
//! # Attributability
//!
//! Because both Salted Sugar-QUASI and Deterministic QUASI authenticate quorum-level statements,
//! `Attester::is_attributable()` returns `false`.
//!
//! # Epoch Context and Namespaces
//!
//! The application namespace identifies the network, hash families and fallback suite. If several
//! hash families share an identity key, give each a distinct application namespace.
//!
//! ```text
//!   ROSTER    + ordered (identity, fallback key) pairs -> roster digest
//!   SUGAR     + epoch context -> Salted Sugar-QUASI namespace
//!   QUASI     + epoch context -> Deterministic QUASI namespace
//!   FALLBACK  + epoch context -> fallback namespace
//!
//!   epoch context = epoch | Sugar parameters | QUASI parameters | roster digest | app namespace
//! ```

mod light;
#[cfg(feature = "mocks")]
mod mocks;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher, PublicKey, Signer};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig},
    sugar::{self, Variant as SugarVariant},
};
use commonware_utils::{N3f1, ordered::BiMap};
pub use light::{Checkpoint, FallbackProof, LightVerifier, Prover};
#[cfg(feature = "mocks")]
pub use mocks::fixture;
pub use proof::{Certificate, Proof};
use quorum_quasi::{LightVerifier as QuorumLightVerifier, Scheme as QuorumScheme};
pub use scheme::Scheme;
use stateless::Scheme as Fallback;

mod quorum_quasi {
    use super::{N3f1, Namespace, Subject};

    commonware_cryptography_quasi::impl_certificate_quasi!(Subject<'a, D>, Namespace, N3f1);
}

mod stateless {
    use super::{N3f1, Namespace, Signer, Subject};
    use commonware_utils::{Array, ordered::BiMap};

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, N3f1, K, K: Signer
    );

    impl<P: Array, K: Signer> Scheme<P, K> {
        pub(super) const fn roster(&self) -> &BiMap<P, K::PublicKey> {
            &self.generic.participants
        }

        pub(super) const fn namespace(&self) -> &Namespace {
            &self.generic.namespace
        }
    }
}

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_ROSTER";

/// Derives the namespace for Salted Sugar-QUASI notarization votes.
const SUGAR_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_SUGAR";

/// Derives the namespace for Deterministic QUASI finalization and nullification votes.
const QUASI_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_QUASI";

/// Derives the namespace for stateless fallback votes beyond the one-time view horizon.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FALLBACK";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    H::hash(&[ROSTER_DOMAIN, &roster.encode()])
}

/// Checks that the Sugar-QUASI and Deterministic QUASI layouts form a valid view horizon
/// (`ES::SLOTS >= 1` and `EQ::SLOTS >= 2 * ES::SLOTS`).
#[inline(always)]
const fn layouts_compatible<ES: EpochConfig, EQ: EpochConfig>() -> bool {
    ES::SLOTS >= 1
        && match ES::SLOTS.checked_mul(2) {
            Some(need) => EQ::SLOTS >= need,
            None => false,
        }
}

/// Derives the three domain-separated signing namespaces for one epoch.
/// Only the application base namespace has variable length, so it comes last.
fn namespaces<S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    roster: &S::Digest,
) -> (S::Digest, S::Digest, S::Digest) {
    let derive = |domain: &[u8]| {
        S::Hasher::hash(&[
            domain,
            &epoch.get().to_be_bytes(),
            &sugar::parameters::<S, ES>(),
            &quasi_consensus::parameters::<Q, EQ>(),
            roster,
            base,
        ])
    };
    (
        derive(SUGAR_DOMAIN),
        derive(QUASI_DOMAIN),
        derive(FALLBACK_DOMAIN),
    )
}

/// Deterministic role-and-view route determining the exact required signature scheme and slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// `Notarize(v, B)` within `1 <= v <= ES::SLOTS`: Salted Sugar-QUASI slot `v - 1`.
    Sugar(u32),
    /// `Finalize(v, B)` (even slot `2*(v - 1)`) or `Nullify(v)` (odd slot `2*(v - 1) + 1`)
    /// within `1 <= v <= ES::SLOTS`.
    Quasi(u32),
    /// Any vote strictly beyond the one-time view horizon (`v > ES::SLOTS`).
    Fallback,
}

impl Route {
    fn new<ES: EpochConfig, EQ: EpochConfig, D: Digest>(
        epoch: Epoch,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        debug_assert!(layouts_compatible::<ES, EQ>());
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }
        let index = round.view().get().checked_sub(1)?;
        if index >= ES::SLOTS as u64 {
            return Some(Self::Fallback);
        }
        let idx = index as u32;
        match subject {
            Subject::Notarize { .. } => Some(Self::Sugar(idx)),
            Subject::Finalize { .. } => Some(Self::Quasi(2 * idx)),
            Subject::Nullify { .. } => Some(Self::Quasi(2 * idx + 1)),
        }
    }
}
