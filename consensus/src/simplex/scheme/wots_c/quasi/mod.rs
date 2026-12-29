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
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher, PublicKey, Signer};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig as QuasiEpochConfig},
};
use commonware_cryptography_wots_c::{
    Variant as WotsVariant,
    consensus::{self as wots_consensus, EpochConfig as WotsEpochConfig},
};
use commonware_utils::{N3f1, ordered::BiMap};
pub use light::{Checkpoint, FallbackProof, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
use quorum_quasi::{LightVerifier as QuasiLightVerifier, Scheme as QuasiScheme};
pub use scheme::Scheme;
use stateless::Scheme as Fallback;

mod quorum_quasi {
    use super::{N3f1, Namespace, Subject};

    commonware_cryptography_quasi::impl_certificate_quasi!(Subject<'a, D>, Namespace, N3f1);
}

mod stateless {
    use super::{N3f1, Namespace, Signer, Subject};

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, N3f1, K, K: Signer
    );

    impl<P: commonware_utils::Array, K: Signer> Scheme<P, K> {
        pub(super) const fn roster(&self) -> &commonware_utils::ordered::BiMap<P, K::PublicKey> {
            &self.generic.participants
        }

        pub(super) const fn namespace(&self) -> &Namespace {
            &self.generic.namespace
        }
    }
}

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_ROSTER";

/// Derives the namespace for WOTS+C notarization votes.
const WOTS_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_WOTS";

/// Derives the namespace for Deterministic QUASI finalization and nullification votes.
const QUASI_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_QUASI";

/// Derives the namespace for stateless fallback votes beyond the one-time view horizon.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_FALLBACK";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    H::hash(&[ROSTER_DOMAIN, &roster.encode()])
}

/// Checks that the WOTS+C and QUASI layouts form a valid view horizon (`EW::SLOTS >= 1` and
/// `EQ::SLOTS >= 2 * EW::SLOTS`).
#[inline(always)]
const fn layouts_compatible<EW: WotsEpochConfig, EQ: QuasiEpochConfig>() -> bool {
    EW::SLOTS >= 1
        && match EW::SLOTS.checked_mul(2) {
            Some(need) => EQ::SLOTS >= need,
            None => false,
        }
}

/// Derives the three domain-separated signing namespaces for one epoch.
/// Only the application base namespace has variable length, so it comes last.
fn namespaces<V: WotsVariant, EW: WotsEpochConfig, Q: QuasiVariant, EQ: QuasiEpochConfig>(
    base: &[u8],
    epoch: Epoch,
    roster: &V::Digest,
) -> (V::Digest, V::Digest, V::Digest) {
    let derive = |domain: &[u8]| {
        V::Hasher::hash(&[
            domain,
            &epoch.get().to_be_bytes(),
            &wots_consensus::parameters::<V, EW>(),
            &quasi_consensus::parameters::<Q, EQ>(),
            roster,
            base,
        ])
    };
    (
        derive(WOTS_DOMAIN),
        derive(QUASI_DOMAIN),
        derive(FALLBACK_DOMAIN),
    )
}

/// Deterministic role-and-view route determining the exact required signature scheme and slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// `Notarize(v, B)` within `1 <= v <= EW::SLOTS`: WOTS+C slot `v - 1`.
    Wots(u32),
    /// `Finalize(v, B)` (even slot `2*(v - 1)`) or `Nullify(v)` (odd slot `2*(v - 1) + 1`)
    /// within `1 <= v <= EW::SLOTS`.
    Quasi(u32),
    /// Any vote strictly beyond the one-time view horizon (`v > EW::SLOTS`).
    Fallback,
}

impl Route {
    fn new<EW: WotsEpochConfig, EQ: QuasiEpochConfig, D: Digest>(
        epoch: Epoch,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        debug_assert!(layouts_compatible::<EW, EQ>());
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }
        let index = round.view().get().checked_sub(1)?;
        if index >= EW::SLOTS as u64 {
            return Some(Self::Fallback);
        }
        let idx = index as u32;
        match subject {
            Subject::Notarize { .. } => Some(Self::Wots(idx)),
            Subject::Finalize { .. } => Some(Self::Quasi(2 * idx)),
            Subject::Nullify { .. } => Some(Self::Quasi(2 * idx + 1)),
        }
    }
}
