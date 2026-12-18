//! Gate a stateless fallback by the signed view and choose how to spend WOTS+C keys.
//!
//! ```text
//! TreeLayout<2, 3>     view 1      ...    view 8       view 9 and later
//! ByView   Notarize    slot 0             slot 14      fallback
//!          other vote  slot 1             slot 15      fallback
//! Counter  any vote    next slot          next slot    next slot or fallback
//! ```
//!
//! [Policy::ByView] fixes the key for each vote. [Policy::Counter] saves
//! keys across skipped views. Once fallback is eligible, a counter quorum can
//! contain both kinds of signature. A peer can check the view but cannot tell
//! how many one-time keys another signer has spent. An optimistic vote beyond
//! the cutoff uses fallback while the voter is still inside the window. This
//! keeps the last keys available for the current vote and timeout.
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
//! Simplex persists each WOTS+C choice before using its key. On restart,
//! open a fresh signer with the same tree and replay the journal. Direct
//! users must call [commonware_cryptography::certificate::Scheme::prepare_signing]
//! with their current view and restore retained choices before reserving new keys.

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
        pub(super) fn keys(&self) -> &commonware_utils::ordered::BiMap<P, K::PublicKey> {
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
    /// Reserve two slots per view. Skipped views leave their keys unused.
    ByView = 0,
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

    const fn reserved_slot(self, counter: Option<u32>) -> Option<u32> {
        match (self.policy, counter) {
            (Policy::ByView, None) => self.assigned,
            (Policy::Counter, Some(slot)) => Some(slot),
            _ => None,
        }
    }
}
