//! Slot-major WOTS+C notarizations paired with Deterministic QUASI finalizations and
//! nullifications, with stateless fallback beyond the one-time view horizon.
//!
//! # Per-Role Key Assignment
//!
//! Within the epoch's one-time view horizon (`1 <= view <= EW::SLOTS`), each Simplex role uses a
//! dedicated slot so honest validators can never mix keys across roles:
//!
//! ```text
//!   view v (1 <= v <= EW::SLOTS)             view v > EW::SLOTS
//!   ---------------------------------------  ------------------
//!   Notarize(v, B)  WOTS+C slot v - 1        stateless fallback K
//!   Finalize(v, B)  QUASI  slot 2*(v - 1)    stateless fallback K
//!   Nullify(v)      QUASI  slot 2*(v - 1)+1  stateless fallback K
//! ```
//!
//! - `Notarize` retains WOTS+C's full 128-bit single-signer unforgeability against equivocating
//!   Byzantine leaders.
//! - `Finalize` and `Nullify` use Deterministic QUASI over `GF(2^8)` Reed-Solomon codes on
//!   disjoint even/odd slots so an adversary cannot mix honest `Nullify` shares into a forged
//!   `Finalize` certificate (or vice versa).
//! - Signing `Finalize(v)` or `Nullify(v)` atomically marks **both** `2*(v - 1)` and
//!   `2*(v - 1) + 1` spent locally (and crash/journal replay marks both `slot` and `slot ^ 1`
//!   spent), preserving view mutual exclusion.
//! - Using pure slot-major layouts (`HEIGHT = 0`, e.g. `TreeLayout<VIEWS, 0>` for WOTS+C and
//!   `TreeLayout<2 * VIEWS, 0>` for QUASI) eliminates per-signer lower Merkle paths completely while
//!   chunk-major `EpochSuperTree` multiproofs keep light-client proofs compact.
//!
//! # Attributability
//!
//! Because `Finalize` and `Nullify` attestations carry quorum-only QUASI shares,
//! `Attester::is_attributable()` returns `false`. `AttributableReporter` therefore filters
//! individual votes and forwards certificates.
//!
//! # Epoch Context and Namespaces
//!
//! The application namespace identifies the network, hash families and fallback suite. If several
//! hash families share an identity key, give each a distinct application namespace.
//!
//! The WOTS+C hasher commits to the ordered fallback roster and derives three domain-separated
//! namespaces binding the epoch, both tree parameter sets, the fallback roster commitment and the
//! application namespace:
//!
//! ```text
//!   ROSTER    + ordered (identity, fallback key) pairs -> roster digest
//!   WOTS      + epoch context -> WOTS+C namespace
//!   QUASI     + epoch context -> QUASI namespace
//!   FALLBACK  + epoch context -> fallback namespace
//!
//!   epoch context = epoch | WOTS+C parameters | QUASI parameters | roster digest | app namespace
//! ```

mod light;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

#[cfg(feature = "mocks")]
pub use super::mocks::quasi as fixture;
use crate::{
    simplex::scheme::composite::{
        derive_namespaces, layouts_compatible,
        quorum_quasi::{LightVerifier as QuasiLightVerifier, Scheme as QuasiScheme},
        roster_commitment as shared_roster_commitment,
        stateless::Scheme as Fallback,
    },
    types::Epoch,
};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig},
};
use commonware_cryptography_wots_c::{Variant as WotsVariant, consensus as wots_consensus};
use commonware_utils::ordered::BiMap;
pub use light::{Checkpoint, FallbackProof, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_ROSTER";

/// Derives the namespace for WOTS+C notarization votes.
const WOTS_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_WOTS";

/// Derives the namespace for Deterministic QUASI finalization and nullification votes.
const QUASI_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_QUASI";

/// Derives the namespace for stateless fallback votes beyond the one-time view horizon.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_FALLBACK";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    shared_roster_commitment::<H>(ROSTER_DOMAIN, roster)
}

fn namespaces<V: WotsVariant, EW: EpochConfig, Q: QuasiVariant, EQ: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    roster: &V::Digest,
) -> (V::Digest, V::Digest, V::Digest) {
    derive_namespaces::<V::Hasher>(
        WOTS_DOMAIN,
        QUASI_DOMAIN,
        FALLBACK_DOMAIN,
        base,
        epoch,
        &wots_consensus::parameters::<V, EW>(),
        &quasi_consensus::parameters::<Q, EQ>(),
        roster,
    )
}
