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
    simplex::scheme::composite::{
        derive_namespaces, layouts_compatible,
        quorum_quasi::{LightVerifier as QuorumLightVerifier, Scheme as QuorumScheme},
        roster_commitment as shared_roster_commitment,
        stateless::Scheme as Fallback,
    },
    types::Epoch,
};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig},
    sugar::{self, Variant as SugarVariant},
};
use commonware_utils::ordered::BiMap;
pub use light::{Checkpoint, FallbackProof, LightVerifier, Prover};
#[cfg(feature = "mocks")]
pub use mocks::fixture;
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_ROSTER";

/// Derives the namespace for Salted Sugar-QUASI notarization votes.
const SUGAR_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_SUGAR";

/// Derives the namespace for Deterministic QUASI finalization and nullification votes.
const QUASI_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_QUASI";

/// Derives the namespace for stateless fallback votes beyond the one-time view horizon.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FALLBACK";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    shared_roster_commitment::<H>(ROSTER_DOMAIN, roster)
}

fn namespaces<S: SugarVariant, ES: EpochConfig, Q: QuasiVariant, EQ: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    roster: &S::Digest,
) -> (S::Digest, S::Digest, S::Digest) {
    derive_namespaces::<S::Hasher>(
        SUGAR_DOMAIN,
        QUASI_DOMAIN,
        FALLBACK_DOMAIN,
        base,
        epoch,
        &sugar::parameters::<S, ES>(),
        &quasi_consensus::parameters::<Q, EQ>(),
        roster,
    )
}
