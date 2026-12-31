//! Reproducible WOTS+C committees for Simplex simulations.

use super::{
    Scheme,
    fallback::{Policy, Registration, Scheme as WithFallback},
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
use commonware_utils::ordered::{BiMap, Map};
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
        verifier: Scheme::verifier(namespace, roots).expect("fixture committee must be non-empty"),
    }
}

/// Builds a committee where all `n` validators register both WOTS+C roots and fallback keys.
pub fn fallback<V: Variant, E: EpochConfig, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    policy: Policy,
    n: u32,
) -> Fixture<WithFallback<PublicKey, V, E, K>> {
    fallback_with_roots(rng, namespace, epoch, policy, n, n)
}

/// Builds a committee of `n` validators where the first `registered` validators register
/// WOTS+C roots alongside fallback keys and the remaining `n - registered` register only
/// fallback keys.
pub fn fallback_with_roots<V: Variant, E: EpochConfig, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    policy: Policy,
    n: u32,
    registered: u32,
) -> Fixture<WithFallback<PublicKey, V, E, K>> {
    assert!(registered <= n);
    let Committee {
        identities,
        roots,
        trees,
    } = Committee::new(rng, n);
    let secrets: Vec<_> = (0..n).map(|_| K::random(&mut *rng)).collect();
    let registrations = Map::try_from(
        roots
            .keys()
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, id)| {
                let wots = (i < registered as usize).then(|| trees[i].roots());
                let fallback = secrets[i].public_key();
                (id, Registration { wots, fallback })
            })
            .collect::<Vec<_>>(),
    )
    .expect("identities must be unique");

    // Move each matched pair into exactly one signer.
    let schemes = trees
        .into_iter()
        .zip(secrets)
        .enumerate()
        .map(|(i, (tree, key))| {
            let local_tree = (i < registered as usize).then_some(tree);
            WithFallback::signer(
                namespace,
                epoch,
                policy,
                registrations.clone(),
                local_tree,
                key,
            )
            .expect("local keys must match their registration")
        })
        .collect();
    Fixture {
        participants: roots.keys().iter().cloned().collect(),
        private_keys: identities,
        schemes,
        verifier: WithFallback::verifier(namespace, epoch, policy, registrations)
            .expect("registrations must form a valid committee"),
    }
}
