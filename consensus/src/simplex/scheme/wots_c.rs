//! Consensus WOTS+C implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable** and **batchable**. Each validator registers an epoch Merkle
//! tree (`EpochRoots<V, E>`) covering `E::SLOTS` one-time WOTS+C keys partitioned across
//! `E::NUM_ROOTS` subtrees. Each vote (`Notarize`, `Nullify`, or `Finalize`) signs with the
//! next monotonic slot and includes its `E::SUBTREE_HEIGHT`-hash authentication path.
//!
//! Budget `E::SLOTS` for all signing attempts, including slots spent before a crash.
//! Retrying a journaled nullify reuses its signature. A timeout can advance the view
//! without advancing the height, so an epoch length in blocks gives no finite bound.
//! If too many signers run out, a quorum cannot finalize the next epoch boundary.
//! Use this scheme only with a bound on attempts or a way to authenticate new trees
//! independently of progress in the current epoch.

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_wots_c::impl_certificate_wots_c;
use commonware_utils::N3f1;

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);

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

    /// Builds a test fixture of `n` consensus WOTS+C validators covering `E::SLOTS` slots.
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

        // Order participants by identity public key (matching `BiMap` ordering).
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_by(|&a, &b| identities[a].cmp(&identities[b]));

        let ordered_participants: Vec<PublicKey> =
            order.iter().map(|&i| identities[i].clone()).collect();
        let ordered_private_keys: Vec<PrivateKey> = order.iter().map(|&i| sks[i].clone()).collect();
        let participants = BiMap::try_from(pairs).expect("random identity keys are distinct");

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
