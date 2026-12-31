//! Combine WOTS+C one-time keys with an always-available stateless fallback key.
//!
//! Each validator registers a mandatory fallback public key (for example, SLH-DSA) and an
//! optional set of WOTS+C epoch roots. Validators without registered roots, or validators that
//! lose their WOTS+C signing state mid-epoch, sign directly with their fallback key at any view.
//!
//! ```text
//! TreeLayout<2, 3>             view 1     ...    view 8      view 9 and later
//! Assigned   Notarize          slot 0            slot 14     fallback
//! Assigned   Finalize/Nullify  slot 1            slot 15     fallback
//! Counter    any vote          next WOTS+C slot until exhausted, then fallback
//! Verifier   Assigned          accepts assigned WOTS+C (1..=8) or fallback (>= 1)
//! Verifier   Counter           accepts valid WOTS+C or fallback at any view >= 1
//! ```
//!
//! [Policy::Assigned] fixes each view's WOTS+C slots and never falls back after spending a slot.
//! [Policy::Counter] spends one-time keys in signing order across any view until exhausted, then
//! switches to the fallback key. A quorum can mix both signature types from distinct signers.
//!
//! Local certificate assembly and batcher-delivered inbound certificate shrinking prefer WOTS+C
//! signatures up to quorum and drop unneeded fallback signatures without waiting for extra votes.
//! Resolver repair delivers verified certificates directly to the voter without shrinking.
//!
//! ```text
//!   local votes + verified/inbound cert (zero delay, exact q = n - f):
//!
//!   optimistic_assemble / shrink_certificate
//!     |-- verify WOTS+C first -> WOTS+C >= q?
//!     |     |-- yes -> pure WOTS+C cert (skip pending fallback, drop light-client roster)
//!     |     +-- no  -> all valid WOTS+C + minimum fallback to reach q
//!     +-- bad pending candidate -> returned to caller for peer blocking
//! ```
//!
//! The WOTS+C hasher commits to the ordered fallback roster and derives two namespaces.
//! Both schemes sign the encoded proposal or round under their own namespace.
//!
//! ```text
//! ROSTER     + ordered (identity, fallback key) pairs -> roster digest
//! PRIMARY    + epoch context -> WOTS+C namespace
//! SECONDARY  + epoch context -> fallback namespace
//!
//! epoch context = epoch | policy | WOTS+C parameters | roster digest | app namespace
//! ```
//!
//! With `TreeLayout<4096, 5>`, each signer registers 4,096 roots and has 131,072 slots.
//! A W512 attestation carries 324 signature bytes plus a tag and the signer index. Use
//! `simplex::max_payload_size` to allow for a full fallback certificate.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer with
//! the same tree and replay the journal, or open a fallback-only signer (`tree: None`) if the
//! WOTS+C tree was lost. Under [Policy::Counter], restarting with `tree: None` stops pinning
//! spent WOTS+C journal sections, which permanently retires that tree for the epoch unless the
//! highest spent slot is recovered independently. Direct callers must recover retained signatures
//! before signing.

mod light;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

#[cfg(feature = "mocks")]
pub use super::mocks::{fallback as fixture, fallback_with_roots as fixture_with_roots};
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher, PublicKey, Signer};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, EpochRoots},
};
use commonware_utils::ordered::BiMap;
pub use light::{FallbackProof, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;
use stateless::{Part, Scheme as Fallback};

pub(crate) mod stateless {
    use super::{Namespace, Signer, Subject};
    use commonware_utils::Faults;
    use core::num::NonZeroU32;

    // Each part needs at least one signature. The enclosing scheme requires
    // a single N3f1 quorum across both disjoint signer sets.
    pub struct Part;

    impl Faults for Part {
        fn max_faults(n: NonZeroU32) -> u32 {
            n.get() - 1
        }
    }

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, Part, K, K: Signer
    );

    impl<P: commonware_utils::Array, K: Signer> Scheme<P, K> {
        pub(crate) const fn roster(&self) -> &commonware_utils::ordered::BiMap<P, K::PublicKey> {
            &self.generic.participants
        }
    }
}

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_ROSTER";

/// Derives the namespace for votes signed by one-time keys.
const PRIMARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_PRIMARY";

/// Derives the namespace for votes signed by fallback keys.
const SECONDARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_SECONDARY";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    H::hash(&[ROSTER_DOMAIN, &roster.encode()])
}

// Only the application namespace has variable length, so it comes last.
fn namespaces<V: Variant, E: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    policy: Policy,
    roster: &V::Digest,
) -> (V::Digest, V::Digest) {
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

/// Per-validator epoch registration with optional WOTS+C roots and a mandatory fallback key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Registration<V: Variant, E: EpochConfig, F: PublicKey> {
    /// Registered WOTS+C epoch roots, or `None` if this validator signs only with `fallback`.
    pub wots: Option<EpochRoots<V, E>>,
    /// Mandatory fallback signing public key (for example, SLH-DSA).
    pub fallback: F,
}

/// The epoch's authenticated rule for allocating one-time keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    /// Assign two slots per view through `SLOTS / 2`. Skipped views leave their keys unused.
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
    fn new<E: EpochConfig, D: Digest>(
        policy: Policy,
        epoch: Epoch,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }

        // Compare before doubling so even the last u64 view is safe.
        let index = round.view().get().checked_sub(1)?;
        let assigned = (index < (E::SLOTS / 2) as u64).then(|| {
            let second = !matches!(subject, Subject::Notarize { .. });
            2 * index as u32 + u32::from(second)
        });
        Some(Self { policy, assigned })
    }

    fn accepts_wots(self, slot: u32) -> bool {
        self.policy == Policy::Counter || self.assigned == Some(slot)
    }
}
