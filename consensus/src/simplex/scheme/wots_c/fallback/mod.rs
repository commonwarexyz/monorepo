//! Gate a stateless fallback by the signed view and choose how to spend WOTS+C keys.
//!
//! ```text
//! TreeLayout<2, 3>     view 1      ...    view 8       view 9 and later
//! Assigned Notarize    slot 0             slot 14      fallback
//!          other vote  slot 1             slot 15      fallback
//! Counter  any vote    next slot          next slot    next slot or fallback
//! ```
//!
//! [Policy::Assigned] fixes the key for each vote. [Policy::Counter] saves
//! keys across skipped views. Once fallback is eligible, a counter quorum can
//! contain both kinds of signature. Until finalization covers the last
//! WOTS+C-only view, counter signers use fallback for later views. This
//! reserves keys for timeouts and delayed certifications in the window.
//!
//! Register both keys for each identity before the epoch. Use a fresh tree and
//! voter partition per epoch. The application namespace identifies the network
//! and fallback suite. Both suites must be secure from the start because a node
//! catching up can accept a certificate from a future view.
//!
//! With `TreeLayout<4096, 5>`, each signer registers 4,096 roots and has
//! 131,072 slots. A W512 attestation carries 324 signature bytes plus a tag
//! and the signer index. Size network messages for a full fallback certificate
//! with `simplex::max_payload_size`.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer
//! with the same tree and replay the journal. Direct callers must recover retained
//! signatures before signing.
//!
//! The voter passes its last finalized view to
//! [`sign_after`](commonware_cryptography::certificate::Scheme::sign_after)
//! to spend saved counter keys beyond the window. Calling `Notarize::sign`,
//! `Nullify::sign` or `Finalize::sign` directly assumes no finalization, so
//! those calls always use fallback beyond the window.
//!
//! # Counter votes across a stable leader change
//!
//! Suppose each leader serves eight views and each signer has 16 keys
//! (`TreeLayout<2, 3>`). A nullification certificate for view 1 skips views
//! 2 through 8. Peers now accept fallback in view 9 even though this signer
//! has cast just one vote.
//!
//! ```text
//!              Nullification(1)               Finalization(9)
//!  Nullify(1)  --------------->  Notarize(9)  --------------->  Notarize(10)
//!    slot 0                       fallback                         slot 1
//! 15 keys left                  15 keys left                    14 keys left
//! ```
//!
//! The signer uses fallback in view 9 and resumes spending one-time keys
//! after seeing `Finalization(9)`. Peers can check the signed view, but
//! cannot tell how many keys the signer has left or which finalizations it
//! has seen. A Byzantine signer can keep choosing SLH-DSA from view 9 onward.
//!
//! Excluding certificate framing, a W512 vote with this tree takes 292 bytes
//! (4 for the slot, 240 for the signature and 48 for the path). The default
//! SLH-DSA signature takes 7,856 bytes. Even one fallback vote adds the full
//! fallback key roster to a light proof.

mod light;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

#[cfg(feature = "mocks")]
pub use super::mocks::fallback as fixture;
use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::Epoch,
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher as _, PublicKey, Sha256, Signer};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig},
};
use commonware_utils::ordered::BiMap;
pub use light::{FallbackProof, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;
use stateless::{Part, Scheme as Fallback};
use std::fmt::Debug;

mod stateless {
    use super::{Debug, Namespace, Signer, Subject};
    use commonware_utils::Faults;
    use num_traits::ToPrimitive;

    // Each part needs at least one signature. The enclosing scheme requires
    // a single N3f1 quorum across both disjoint signer sets.
    pub struct Part;

    impl Faults for Part {
        fn max_faults(n: impl ToPrimitive) -> u32 {
            n.to_u32()
                .expect("committee size fits u32")
                .checked_sub(1)
                .expect("empty committee")
        }
    }

    pub trait Key: Signer + Debug {}
    impl<T: Signer + Debug> Key for T {}

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, Part, K, K: Key
    );

    impl<P: commonware_utils::Array, K: Key> Scheme<P, K> {
        pub(super) const fn keys(&self) -> &commonware_utils::ordered::BiMap<P, K::PublicKey> {
            &self.generic.participants
        }
    }
}

const DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK";

/// The fallback key commitment follows the same identity order as the WOTS+C roots.
fn key_commitment<P: PublicKey, F: PublicKey>(keys: &BiMap<P, F>) -> [u8; 32] {
    Sha256::hash(&[
        b"_COMMONWARE_CONSENSUS_SIMPLEX_FALLBACK_KEYS",
        &keys.encode(),
    ])
    .0
}

fn namespace<V: Variant, E: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    policy: Policy,
    keys: &[u8; 32],
) -> [u8; 32] {
    Sha256::hash(&[
        DOMAIN,
        &epoch.get().to_be_bytes(),
        &[policy as u8],
        &consensus::consensus_suite_id::<V, E>(),
        keys,
        base,
    ])
    .0
}

/// The epoch's authenticated rule for allocating one-time keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    /// The protocol assigns two slots per view. Skipped views leave their keys unused.
    Assigned = 0,
    /// Spend a key per vote. After the window, accept either key type.
    Counter = 1,
}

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

    const fn accepts_fallback(self) -> bool {
        self.assigned.is_none()
    }
}
