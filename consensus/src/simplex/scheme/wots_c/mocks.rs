//! Reproducible WOTS+C committees for Simplex simulations.

use super::{
    Scheme,
    fallback::{Policy, Scheme as WithFallback},
    quasi::{Config, Scheme as Quasi},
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
use commonware_parallel::Sequential;
use commonware_utils::ordered::{BiMap, Map};
use rand_core::CryptoRng;
use std::fmt::Debug;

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
            roots: BiMap::try_from(roots).expect("distinct identities and roots"),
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
        .map(|tree| Scheme::signer(namespace, roots.clone(), tree).expect("registered tree"))
        .collect();
    Fixture {
        participants: roots.keys().iter().cloned().collect(),
        private_keys: identities,
        schemes,
        verifier: Scheme::verifier(namespace, roots),
    }
}

/// Builds a committee with distinct identity, one-time and fallback keys.
pub fn fallback<V: Variant, E: EpochConfig, K: Signer + Debug, R: CryptoRng>(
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
            .expect("registered keys")
        })
        .collect();
    Fixture {
        participants: roots.keys().iter().cloned().collect(),
        private_keys: identities,
        schemes,
        verifier: WithFallback::verifier(namespace, epoch, policy, roots, keys)
            .expect("matching committee"),
    }
}

/// Builds an assigned QUASI committee with one decision key per view.
///
/// Use small layouts for simulations. The fixture prepares every validator's
/// private trees and authenticates the complete registration before signing.
pub fn quasi<V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    n: u32,
) -> Fixture<Quasi<PublicKey, V, E, Q, K>> {
    // Freeze the identity order before deriving either family of one-time keys.
    let mut private_keys: Vec<_> = (0..n).map(|_| PrivateKey::random(&mut *rng)).collect();
    private_keys.sort_by_key(Signer::public_key);
    let participants: Vec<_> = private_keys.iter().map(Signer::public_key).collect();
    let secrets: Vec<_> = (0..n).map(|_| K::random(&mut *rng)).collect();
    let keys = BiMap::try_from(
        participants
            .iter()
            .cloned()
            .zip(secrets.iter().map(Signer::public_key))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let config = Config::<PublicKey, V, E, Q, K>::new(namespace, epoch, keys)
        .expect("compatible layouts and committee size");

    // Each member signs only its own registration.
    let mut registrations = Vec::new();
    let mut trees = Vec::new();
    for (identity, name) in private_keys.iter().zip(&participants) {
        let mut seed = [0; SEED_LEN];
        rng.fill_bytes(&mut seed);
        let local = config.prepare(name, seed, &Sequential).unwrap();
        registrations.push((name.clone(), config.register(identity, &local).unwrap()));
        trees.push(local);
    }

    // Install all local keys against the same public registry.
    let committee = config
        .committee(Map::try_from(registrations).unwrap(), &Sequential)
        .unwrap();
    let schemes = trees
        .into_iter()
        .zip(secrets)
        .map(|(local, key)| committee.clone().signer(local, key).unwrap())
        .collect();
    Fixture {
        participants,
        private_keys,
        schemes,
        verifier: committee.verifier(),
    }
}
