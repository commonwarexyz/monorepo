//! Reproducible Salted Sugar-QUASI + Deterministic QUASI committees for Simplex simulations.

use super::Scheme;
use crate::types::Epoch;
use commonware_cryptography::{
    Signer,
    certificate::mocks::Fixture,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_cryptography_quasi::{
    LABEL_LEN, SEED_LEN, Variant as QuasiVariant,
    consensus::{EpochConfig, EpochTree},
    sugar::Variant as SugarVariant,
};
use commonware_math::algebra::Random;
use commonware_utils::ordered::BiMap;
use rand_core::CryptoRng;

/// Builds a committee with distinct identity, Salted Sugar-QUASI, Deterministic QUASI and
/// fallback keys.
pub fn fixture<
    S: SugarVariant,
    ES: EpochConfig,
    Q: QuasiVariant,
    EQ: EpochConfig,
    K: Signer,
    R: CryptoRng,
>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    n: u32,
) -> Fixture<Scheme<PublicKey, S, ES, Q, EQ, K>> {
    let mut entries: Vec<_> = (0..n)
        .map(|_| {
            let id = PrivateKey::random(&mut *rng);
            let mut s_seed = [0u8; SEED_LEN];
            let mut s_label = [0u8; LABEL_LEN];
            let mut q_seed = [0u8; SEED_LEN];
            let mut q_label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut s_seed);
            rng.fill_bytes(&mut s_label);
            rng.fill_bytes(&mut q_seed);
            rng.fill_bytes(&mut q_label);
            let fb = K::random(&mut *rng);
            (
                id.public_key(),
                id,
                EpochTree::<S, ES>::build(s_seed, s_label),
                EpochTree::<Q, EQ>::build(q_seed, q_label),
                fb,
            )
        })
        .collect();

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let participants: Vec<PublicKey> = entries.iter().map(|(pk, ..)| pk.clone()).collect();
    let sugar_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, st, _, _)| (pk.clone(), st.roots()))
            .collect::<Vec<_>>(),
    )
    .expect("identities and Sugar-QUASI roots must each be unique");
    let quasi_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, _, qt, _)| (pk.clone(), qt.roots()))
            .collect::<Vec<_>>(),
    )
    .expect("identities and QUASI roots must each be unique");
    let fallback_keys = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, _, _, fb)| (pk.clone(), fb.public_key()))
            .collect::<Vec<_>>(),
    )
    .expect("identities and fallback keys must each be unique");

    let mut private_keys = Vec::with_capacity(entries.len());
    let mut schemes = Vec::with_capacity(entries.len());
    for (_, id, sugar_tree, quasi_tree, fb) in entries {
        private_keys.push(id);
        schemes.push(
            Scheme::signer(
                namespace,
                epoch,
                sugar_roots.clone(),
                quasi_roots.clone(),
                fallback_keys.clone(),
                sugar_tree,
                quasi_tree,
                fb,
            )
            .expect("all three keys must belong to the same participant in a sound committee"),
        );
    }

    let verifier = Scheme::verifier(namespace, epoch, sugar_roots, quasi_roots, fallback_keys)
        .expect("all three rosters must match in a sound committee");

    Fixture {
        participants,
        private_keys,
        schemes,
        verifier,
    }
}
