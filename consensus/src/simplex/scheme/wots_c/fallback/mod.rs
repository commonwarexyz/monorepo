//! Assign two WOTS+C slots to each view, then switch to a stateless key.
//!
//! ```text
//! TreeLayout<2, 3>     view 1      ...    view 8       view 9 and later
//! Notarize             slot 0             slot 14      fallback
//! Finalize or Nullify  slot 1             slot 15      fallback
//! ```
//!
//! Finalize and Nullify share a slot because a validator can cast only one.
//! Every verifier checks the signed view, even when its own view differs.
//! A leader change can skip views and leave their keys unused.
//!
//! ```text
//! leader term      views 1 through 8       views 9 through 16
//! Nullification(1) ---------------------> Notarize(9)
//!                  skip views 2 through 8    fallback
//! ```
//!
//! The vote in view 9 uses fallback even if the signer has 15 keys left.
//! Each certificate needs a full quorum of the type its view requires.
//!
//! Register both keys for each identity before the epoch. Use a fresh tree and
//! voter partition per epoch. The application namespace identifies the network,
//! WOTS+C hash family and fallback suite. Both suites must be secure from the
//! start because a node catching up can accept a certificate from a future view.
//!
//! The WOTS+C hasher commits to one fallback public key per validator. Both
//! schemes sign the encoded proposal or round under separate namespaces.
//!
//! ```text
//! ROSTER     + ordered (identity, fallback key) pairs -> roster digest
//! PRIMARY    + epoch context -> WOTS+C namespace
//! SECONDARY  + epoch context -> fallback namespace
//!
//! epoch context = epoch | policy | WOTS+C parameters | roster digest | app namespace
//! ```
//!
//! With `TreeLayout<4096, 5>`, each signer registers 4,096 roots and has
//! 131,072 slots. A W512 attestation carries 324 signature bytes plus a tag
//! and the signer index. Size network messages for a full fallback certificate
//! with `simplex::max_payload_size`.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer
//! with the same tree and replay the journal. Direct callers must recover retained
//! signatures before signing.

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
use commonware_cryptography::{Digest, Hasher, PublicKey, Signer};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig},
};
use commonware_utils::ordered::BiMap;
pub use light::{FallbackProof, LightVerifier, Prover};
pub use proof::{Certificate, Proof};
pub use scheme::Scheme;
use stateless::Scheme as Fallback;
use std::fmt::Debug;

mod stateless {
    use super::{Debug, Namespace, Signer, Subject};
    use commonware_utils::N3f1;

    pub trait Key: Signer + Debug {}
    impl<T: Signer + Debug> Key for T {}

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, N3f1, K, K: Key
    );

    impl<P: commonware_utils::Array, K: Key> Scheme<P, K> {
        pub(super) const fn roster(&self) -> &commonware_utils::ordered::BiMap<P, K::PublicKey> {
            &self.generic.participants
        }
    }
}

const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_ROSTER";
const PRIMARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_PRIMARY";
const SECONDARY_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_FALLBACK_SECONDARY";

fn roster_commitment<H: Hasher>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> H::Digest {
    H::hash(&[ROSTER_DOMAIN, &roster.encode()])
}

// Bind the signing namespace to the two-slot schedule.
const ASSIGNED: u8 = 0;

// Only the application namespace has variable length, so it comes last.
fn namespaces<V: Variant, E: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    roster: &V::Digest,
) -> (V::Digest, V::Digest) {
    let derive = |domain: &[u8]| {
        V::Hasher::hash(&[
            domain,
            &epoch.get().to_be_bytes(),
            &[ASSIGNED],
            &consensus::parameters::<V, E>(),
            roster,
            base,
        ])
    };
    (derive(PRIMARY_DOMAIN), derive(SECONDARY_DOMAIN))
}

#[derive(Clone, Copy)]
enum Route {
    Wots(u32),
    Fallback,
}

impl Route {
    fn new<E: EpochConfig, D: Digest>(epoch: Epoch, subject: Subject<'_, D>) -> Option<Self> {
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }

        // Compare before doubling so even the last u64 view is safe.
        let index = round.view().get().checked_sub(1)?;
        if index >= (E::SLOTS / 2) as u64 {
            return Some(Self::Fallback);
        }
        let second = !matches!(subject, Subject::Notarize { .. });
        Some(Self::Wots(2 * index as u32 + u32::from(second)))
    }
}
