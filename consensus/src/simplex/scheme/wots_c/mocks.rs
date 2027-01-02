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
use commonware_utils::{Widen, ordered::Map};
use rand_core::CryptoRng;

/// Deterministically sampled committee identities, optional WOTS+C roots, and local epoch trees.
struct Committee<V: Variant, E: EpochConfig> {
    /// Validator identity private keys in canonical public-key order.
    identities: Vec<PrivateKey>,
    /// Ordered map from validator identity to optional registered WOTS+C roots.
    roots: Map<PublicKey, Option<EpochRoots<V, E>>>,
    /// Local signing trees aligned with `identities`.
    trees: Vec<Option<EpochTree<V, E>>>,
}

impl<V: Variant, E: EpochConfig> Committee<V, E> {
    /// Samples `n` validators and builds WOTS+C epoch trees for the first `registered` of them.
    fn new(rng: &mut impl CryptoRng, n: u32, registered: u32) -> Self {
        // Sample all identities and tree inputs up front so partial and full committees share the
        // same RNG sequence, then build trees only for registered participants.
        let mut entries: Vec<_> = (0..n)
            .map(|_| {
                let sk = PrivateKey::random(&mut *rng);
                let mut seed = [0u8; SEED_LEN];
                let mut label = [0u8; LABEL_LEN];
                rng.fill_bytes(&mut seed);
                rng.fill_bytes(&mut label);
                (sk.public_key(), sk, seed, label)
            })
            .collect();

        // Keep the local secrets in the same order as the registered identities.
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut identities = Vec::with_capacity(entries.len());
        let mut roots = Vec::with_capacity(entries.len());
        let mut trees = Vec::with_capacity(entries.len());
        for (i, (pk, sk, seed, label)) in entries.into_iter().enumerate() {
            let tree =
                (i < Widen::widen(registered)).then(|| EpochTree::<V, E>::build(&seed, label));
            let epoch_roots = tree.as_ref().map(EpochTree::roots);
            identities.push(sk);
            roots.push((pk, epoch_roots));
            trees.push(tree);
        }
        Self {
            identities,
            roots: Map::try_from(roots).expect("identities must be unique"),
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
    // Register a WOTS+C tree for every validator.
    let Committee {
        identities,
        roots,
        trees,
    } = Committee::new(rng, n, n);

    // Give each signer its own tree and the same public registrations.
    let schemes = trees
        .into_iter()
        .map(|tree| {
            Scheme::signer(
                namespace,
                roots.clone(),
                tree.expect("every validator must have a tree"),
            )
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

/// Builds a committee of `n` validators that all register fallback keys. Only the first
/// `registered` validators also register WOTS+C roots. Requires `E::SLOTS >= 2`.
///
/// # Panics
///
/// Panics if `registered` exceeds `n`, `n` is zero, or the RNG produces duplicate identities or
/// fallback keys.
pub fn fallback<V: Variant, E: EpochConfig, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    policy: Policy,
    n: u32,
    registered: u32,
) -> Fixture<WithFallback<PublicKey, V, E, K>> {
    // Build the ordered identities and optional WOTS+C trees.
    assert!(registered <= n, "registered must not exceed n");
    let Committee {
        identities,
        roots,
        trees,
    } = Committee::new(rng, n, registered);

    // Pair each ordered identity with one independent fallback key.
    let secrets: Vec<_> = (0..n).map(|_| K::random(&mut *rng)).collect();
    let mut fallback_keys = secrets.iter().map(Signer::public_key);
    let registrations = roots.map_values_into(|_, wots| Registration {
        wots,
        fallback: fallback_keys
            .next()
            .expect("fallback keys must match committee size"),
    });
    let participants = registrations.keys().iter().cloned().collect();

    // Move each matched pair into exactly one signer.
    let schemes = trees
        .into_iter()
        .zip(secrets)
        .map(|(local_tree, key)| {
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
        participants,
        private_keys: identities,
        schemes,
        verifier: WithFallback::verifier(namespace, epoch, policy, registrations)
            .expect("registrations must form a valid committee"),
    }
}
