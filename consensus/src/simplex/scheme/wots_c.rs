//! WOTS+C implementation of the [`Scheme`] trait for `simplex`.
//!
//! Votes are attributable and support batch verification. Each validator registers `E::NUM_ROOTS`
//! Merkle roots for an epoch. The full tree covers `E::SLOTS` one-time keys. Each new vote spends
//! the next slot and carries a path of `E::SUBTREE_HEIGHT` hashes to one registered root.
//!
//! Budget slots for all signing attempts, including slots spent before a crash. A retry of a
//! journaled nullify vote reuses its signature. Timeouts can advance views without advancing
//! height, so the number of blocks in an epoch cannot bound the number of votes.
//!
//! An exhausted signer cannot vote. If too few signers remain, the committee cannot finalize the
//! next epoch boundary. Bound the number of attempts or provide a way to authenticate new trees
//! independently of progress in the current epoch.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig, impl_certificate_wots_c};
use commonware_utils::N3f1;

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: PublicKey, V: Variant, E: EpochConfig> CertificateVerifier<D>
    for Scheme<N, V, E>
{
    const TRANSFERABLE: bool = true;
}

#[cfg(feature = "mocks")]
pub use mocks::fixture;

#[cfg(feature = "mocks")]
mod mocks {
    use super::Scheme;
    use commonware_cryptography::{
        Signer as _,
        certificate::mocks::Fixture,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_cryptography_wots_c::{
        LABEL_LEN, SEED_LEN, Variant,
        consensus::{EpochConfig, EpochTree},
    };
    use commonware_math::algebra::Random;
    use commonware_utils::ordered::BiMap;
    use rand_core::CryptoRng;

    /// Builds `n` validators with `E::SLOTS` one-time keys each.
    pub fn fixture<V: Variant, E: EpochConfig, R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Scheme<PublicKey, V, E>> {
        let count = n as usize;
        let mut identities = Vec::with_capacity(count);
        let mut sks = Vec::with_capacity(count);
        let mut pairs = Vec::with_capacity(count);
        let mut trees = Vec::with_capacity(count);

        // Each identity registers a separate tree for the epoch.
        for _ in 0..count {
            let sk = PrivateKey::random(&mut *rng);
            let pk = sk.public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build(seed, label);
            identities.push(pk.clone());
            sks.push(sk);
            pairs.push((pk, tree.roots()));
            trees.push(tree);
        }

        // Keep keys and signing trees in the same identity order as the committee map.
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_by(|&a, &b| identities[a].cmp(&identities[b]));

        let ordered_participants: Vec<PublicKey> =
            order.iter().map(|&i| identities[i].clone()).collect();
        let ordered_private_keys: Vec<PrivateKey> = order.iter().map(|&i| sks[i].clone()).collect();
        let participants =
            BiMap::try_from(pairs).expect("identity keys and epoch roots must be distinct");

        // Move each tree into exactly one signer. The verifier needs only the registered roots.
        let mut tree_opts: Vec<Option<EpochTree<V, E>>> = trees.into_iter().map(Some).collect();
        let schemes = order
            .into_iter()
            .map(|i| {
                Scheme::signer(
                    namespace,
                    participants.clone(),
                    tree_opts[i].take().unwrap(),
                )
                .expect("tree roots must match participant")
            })
            .collect();
        let verifier = Scheme::verifier(namespace, participants);

        Fixture {
            participants: ordered_participants,
            private_keys: ordered_private_keys,
            schemes,
            verifier,
        }
    }
}
