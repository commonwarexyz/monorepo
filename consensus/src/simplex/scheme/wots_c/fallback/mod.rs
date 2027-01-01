//! WOTS+C one-time keys combined with a stateless fallback key.
//!
//! Each validator registers a fallback public key (for example, SLH-DSA) and, optionally, WOTS+C
//! epoch roots. A validator that registered no roots or lost its WOTS+C signing state signs with
//! its fallback key at any view.
//!
//! ```text
//! TreeLayout<2, 3>             view 1     ...    view 8      view 9 and later
//! Assigned   Notarize          slot 0            slot 14     fallback
//! Assigned   Finalize/Nullify  slot 1            slot 15     fallback
//! Counter    any vote          next WOTS+C slot until exhausted, then fallback
//! Verifier   Assigned          assigned WOTS+C slot (views 1 to 8) or fallback (any view)
//! Verifier   Counter           any WOTS+C slot or fallback (any view)
//! ```
//!
//! [Policy::Assigned] fixes the WOTS+C slots of each view. An assigned signer that holds its tree
//! returns `None` for a slot it has spent instead of falling back. [Policy::Counter] spends
//! one-time keys in signing order and falls back once they are exhausted. A quorum can mix both
//! signature types from distinct signers.
//!
//! Assembling or shrinking a certificate prefers WOTS+C signatures. A light proof carries the
//! fallback roster only when the certificate includes a fallback signature.
//!
//! ```text
//! valid WOTS+C votes, at most q = n - f
//!   |-- q votes --> WOTS+C signatures only
//!   +-- fewer ----> all of them + the fewest fallback votes that reach q
//! ```
//!
//! The WOTS+C hasher commits to the ordered fallback roster and derives two namespaces. Both
//! schemes sign the encoded proposal or round under their own namespace.
//!
//! ```text
//! ROSTER     + ordered (identity, fallback key) pairs -> roster digest
//! PRIMARY    + epoch context -> WOTS+C namespace
//! SECONDARY  + epoch context -> fallback namespace
//!
//! epoch context = epoch | policy | WOTS+C parameters | roster digest | app namespace
//! ```
//!
//! Use a fresh tree and voter partition each epoch. The application namespace must identify the
//! network, WOTS+C hash family and fallback suite. Both suites must be secure because verifiers
//! accept a fallback vote at any view.
//!
//! With `TreeLayout<4096, 5>`, a full tree has 4,096 roots and 131,072 slots.
//! A W512 attestation carries 324 signature bytes plus a tag and the signer index. Use
//! `simplex::max_payload_size` to allow for a full fallback certificate.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer with the same
//! tree and replay the journal. If the WOTS+C state was lost, open a signer without a tree under
//! the rules of [Scheme::signer]. Direct callers must recover retained signatures before signing.

mod light;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

#[cfg(feature = "mocks")]
pub use super::mocks::fallback as fixture;
use crate::{
    Roundable,
    simplex::{
        scheme::fallback::{
            self as shared,
            stateless::{Part, Scheme as Fallback},
        },
        types::Subject,
    },
    types::Epoch,
};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, EpochRoots},
};
use commonware_utils::{Widen, ordered::BiMap};
pub use light::{FullCertificate, LightCertificate, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_ROSTER";

/// Derives the namespace for votes signed by one-time keys.
const PRIMARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_PRIMARY";

/// Derives the namespace for votes signed by fallback keys.
const SECONDARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_SECONDARY";

/// Commits to the ordered `(identity, fallback key)` pairs for a WOTS+C fallback epoch.
pub fn roster_commitment<V: Variant>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> V::Digest {
    shared::roster_commitment::<V::Hasher>(ROSTER_DOMAIN, roster)
}

/// Derives the WOTS+C and fallback namespaces for one epoch.
fn namespaces<V: Variant, E: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    policy: Policy,
    roster: &V::Digest,
) -> (V::Digest, V::Digest) {
    // Only the application namespace has variable length, so it comes last.
    let derive = |domain: &[u8]| {
        V::Hasher::hash(&[
            domain,
            &epoch.get().to_be_bytes(),
            &[policy as u8],
            &consensus::parameters::<V, E>(),
            roster,
            base,
        ])
    };
    (derive(PRIMARY_DOMAIN), derive(SECONDARY_DOMAIN))
}

/// One validator's registration for an epoch.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Registration<V: Variant, E: EpochConfig, F: PublicKey> {
    /// WOTS+C epoch roots, or `None` if the validator signs only with `fallback`.
    pub wots: Option<EpochRoots<V, E>>,
    /// Public key for the stateless fallback scheme.
    pub fallback: F,
}

/// The epoch's authenticated rule for allocating one-time keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    /// Assign two slots per view through view `SLOTS / 2`. Skipped views leave their keys unused.
    Assigned = 0,
    /// Spend one-time keys in signing order at any view until exhausted.
    Counter = 1,
}

/// The signed view fixes the slot for an assigned WOTS+C vote. Fallback is valid at any view.
#[derive(Clone, Copy)]
struct Route {
    policy: Policy,
    assigned: Option<u32>,
}

impl Route {
    /// Routes `subject`, or returns `None` for another epoch or view 0.
    fn new<E: EpochConfig, D: Digest>(
        policy: Policy,
        epoch: Epoch,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        let round = subject.round();
        if round.epoch() != epoch {
            return None;
        }

        // Compare before doubling so even the last u64 view is safe.
        let index = round.view().get().checked_sub(1)?;
        let assigned = u32::try_from(index)
            .ok()
            .filter(|&slot| Widen::widen(slot) < E::SLOTS / 2)
            .map(|slot| {
                let second = !matches!(subject, Subject::Notarize { .. });
                2 * slot + u32::from(second)
            });
        Some(Self { policy, assigned })
    }

    /// Returns whether `slot` is valid for a WOTS+C vote under this route.
    fn accepts_wots(self, slot: u32) -> bool {
        self.policy == Policy::Counter || self.assigned == Some(slot)
    }
}
