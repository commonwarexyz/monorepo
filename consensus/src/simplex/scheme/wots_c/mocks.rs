//! Reproducible WOTS+C committees for Simplex simulations.

use super::{
    Scheme,
    fallback::{Policy, Scheme as WithFallback},
    quasi::Scheme as WithQuasi,
};
use crate::types::Epoch;
use commonware_cryptography::{
    Signer,
    certificate::mocks::Fixture,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_cryptography_wots_c::{
    LABEL_LEN, SEED_LEN, Variant,
    consensus::{EpochConfig, EpochRoots, EpochTree},
};
use commonware_math::algebra::Random;
use commonware_utils::ordered::BiMap;
use rand_core::CryptoRng;

struct Committee<V: Variant, E: EpochConfig> {
    identities: Vec<PrivateKey>,
    roots: BiMap<PublicKey, EpochRoots<V, E>>,
    trees: Vec<EpochTree<V, E>>,
}

impl<V: Variant, E: EpochConfig> Committee<V, E> {
    fn new(rng: &mut impl CryptoRng, n: u32) -> Self {
        // Each identity registers a separate tree for the epoch.
        let mut entries: Vec<_> = (0..n)
            .map(|_| {
                let sk = PrivateKey::random(&mut *rng);
                let mut seed = [0u8; SEED_LEN];
                let mut label = [0u8; LABEL_LEN];
                rng.fill_bytes(&mut seed);
                rng.fill_bytes(&mut label);
                (sk.public_key(), sk, EpochTree::<V, E>::build(seed, label))
            })
            .collect();

        // Keep the local secrets in the same order as the registered identities.
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let roots = entries
            .iter()
            .map(|(pk, _, tree)| (pk.clone(), tree.roots()))
            .collect::<Vec<_>>();
        let (identities, trees) = entries.into_iter().map(|(_, sk, tree)| (sk, tree)).unzip();
        Self {
            identities,
            roots: BiMap::try_from(roots).expect("identities and roots must each be unique"),
            trees,
        }
    }
}

/// Builds `n` validators with `E::SLOTS` one-time keys each.
pub fn fixture<V: Variant, E: EpochConfig, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
) -> Fixture<Scheme<PublicKey, V, E>> {
    let Committee {
        identities,
        roots,
        trees,
    } = Committee::new(rng, n);
    let schemes = trees
        .into_iter()
        .map(|tree| {
            Scheme::signer(namespace, roots.clone(), tree)
                .expect("the tree must match its registered roots")
        })
        .collect();
    Fixture {
        participants: roots.keys().iter().cloned().collect(),
        private_keys: identities,
        schemes,
        verifier: Scheme::verifier(namespace, roots),
    }
}

/// Builds a committee with distinct identity, one-time and fallback keys.
pub fn fallback<V: Variant, E: EpochConfig, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    policy: Policy,
    n: u32,
) -> Fixture<WithFallback<PublicKey, V, E, K>> {
    let Committee {
        identities,
        roots,
        trees,
    } = Committee::new(rng, n);
    let secrets: Vec<_> = (0..n).map(|_| K::random(&mut *rng)).collect();
    let keys = BiMap::try_from(
        roots
            .keys()
            .iter()
            .cloned()
            .zip(secrets.iter().map(Signer::public_key))
            .collect::<Vec<_>>(),
    )
    .unwrap();

    // Move each matched pair into exactly one signer.
    let schemes = trees
        .into_iter()
        .zip(secrets)
        .map(|(tree, key)| {
            WithFallback::signer(
                namespace,
                epoch,
                policy,
                roots.clone(),
                keys.clone(),
                tree,
                key,
            )
            .expect("both keys must belong to the same participant")
        })
        .collect();
    Fixture {
        participants: roots.keys().iter().cloned().collect(),
        private_keys: identities,
        schemes,
        verifier: WithFallback::verifier(namespace, epoch, policy, roots, keys)
            .expect("the two rosters must contain the same identities"),
    }
}

/// Builds a committee with distinct identity, WOTS+C, Deterministic QUASI and fallback keys.
pub fn quasi<
    V: Variant,
    EW: EpochConfig,
    Q: commonware_cryptography_quasi::Variant,
    EQ: commonware_cryptography_quasi::consensus::EpochConfig,
    K: Signer,
    R: CryptoRng,
>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    n: u32,
) -> Fixture<WithQuasi<PublicKey, V, EW, Q, EQ, K>> {
    let Committee {
        identities,
        roots: wots_roots,
        trees: wots_trees,
    } = Committee::<V, EW>::new(rng, n);

    let quasi_trees: Vec<_> = (0..n)
        .map(|_| {
            let mut seed = [0u8; commonware_cryptography_quasi::SEED_LEN];
            let mut label = [0u8; commonware_cryptography_quasi::LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            commonware_cryptography_quasi::consensus::EpochTree::<Q, EQ>::build(seed, label)
        })
        .collect();
    let quasi_roots = BiMap::try_from(
        wots_roots
            .keys()
            .iter()
            .cloned()
            .zip(quasi_trees.iter().map(|t| t.roots()))
            .collect::<Vec<_>>(),
    )
    .expect("identities and QUASI roots must each be unique");

    let secrets: Vec<_> = (0..n).map(|_| K::random(&mut *rng)).collect();
    let keys = BiMap::try_from(
        wots_roots
            .keys()
            .iter()
            .cloned()
            .zip(secrets.iter().map(Signer::public_key))
            .collect::<Vec<_>>(),
    )
    .expect("identities and fallback keys must each be unique");

    let schemes = wots_trees
        .into_iter()
        .zip(quasi_trees)
        .zip(secrets)
        .map(|((wots_tree, quasi_tree), key)| {
            WithQuasi::signer(
                namespace,
                epoch,
                wots_roots.clone(),
                quasi_roots.clone(),
                keys.clone(),
                wots_tree,
                quasi_tree,
                key,
            )
            .expect("all three keys must belong to the same participant in a sound committee")
        })
        .collect();
    let participants = wots_roots.keys().iter().cloned().collect();
    Fixture {
        participants,
        private_keys: identities,
        schemes,
        verifier: WithQuasi::verifier(namespace, epoch, wots_roots, quasi_roots, keys)
            .expect("all three rosters must match in a sound committee"),
    }
}
