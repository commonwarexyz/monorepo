//! Reproducible three-tier Simplex QUASI committees for simulations and tests.

use super::{
    Keys, Notarizer, Registration, Scheme, Suite, ViewHorizon,
    private::{NotarizeEngine as _, SealedNotarizer},
};
use crate::types::Epoch;
use commonware_cryptography::{
    Signer,
    certificate::mocks::Fixture,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_cryptography_quasi::consensus::EpochTree as QuasiEpochTree;
use commonware_cryptography_wots_c::{LABEL_LEN, SEED_LEN, consensus::EpochTree as WotsEpochTree};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{TryFromIterator as _, ordered::Map};
use rand_core::CryptoRng;

/// Builds a committee where every validator registers Tier-1 Notarize, Tier-1 Deterministic QUASI,
/// Tier-2 Counter WOTS+C, and Tier-3 fallback keys covering `horizon` aligned views.
///
/// Tier-1 trees are prefix-built to the exact active roots covering `horizon`.
pub fn fixture<S: Suite, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    horizon: ViewHorizon,
    n: u32,
) -> Fixture<Scheme<PublicKey, S, K>> {
    let flags = vec![(true, true, true); n as usize];
    fixture_with_registrations(rng, namespace, epoch, horizon, &flags)
}

/// Builds a committee where validator `i` registers `(notarize, quasi, counter)` roots
/// according to `registrations[i]` in sorted identity order, plus a mandatory fallback key.
pub fn fixture_with_registrations<S: Suite, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    horizon: ViewHorizon,
    registrations: &[(bool, bool, bool)],
) -> Fixture<Scheme<PublicKey, S, K>> {
    let notarize_active = horizon
        .notarize_active_roots::<<S::Notarize as Notarizer>::Layout>()
        .expect("horizon must fit in Tier-1 Notarize layout");
    let quasi_active = horizon
        .quasi_active_roots::<S::QuasiLayout>()
        .expect("2 * horizon must fit in Tier-1 QUASI layout");

    let mut ids: Vec<PrivateKey> = (0..registrations.len())
        .map(|_| PrivateKey::random(&mut *rng))
        .collect();
    ids.sort_by_key(Signer::public_key);

    let mut entries = Vec::with_capacity(ids.len());
    for (id, &(has_notarize, has_quasi, has_counter)) in ids.into_iter().zip(registrations) {
        let mut n_seed = [0u8; SEED_LEN];
        let mut n_label = [0u8; LABEL_LEN];
        let mut q_seed = [0u8; SEED_LEN];
        let mut q_label = [0u8; LABEL_LEN];
        let mut c_seed = [0u8; SEED_LEN];
        let mut c_label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut n_seed);
        rng.fill_bytes(&mut n_label);
        rng.fill_bytes(&mut q_seed);
        rng.fill_bytes(&mut q_label);
        rng.fill_bytes(&mut c_seed);
        rng.fill_bytes(&mut c_label);
        let fb = K::random(&mut *rng);

        let (n_tree, n_roots) = if has_notarize {
            let (tree, roots) = <S::Notarize as SealedNotarizer>::Engine::build_mock_tree(
                n_seed,
                n_label,
                notarize_active,
                &Sequential,
            );
            (Some(tree), Some(roots))
        } else {
            (None, None)
        };
        let (q_tree, q_roots) = if has_quasi {
            let tree = QuasiEpochTree::<S::Quasi, S::QuasiLayout>::build_prefix(
                q_seed,
                q_label,
                quasi_active,
                &Sequential,
            );
            let roots = tree.roots();
            (Some(tree), Some(roots))
        } else {
            (None, None)
        };
        let (c_tree, c_roots) = if has_counter {
            let tree = WotsEpochTree::<S::Counter, S::CounterLayout>::build(c_seed, c_label);
            let roots = tree.roots();
            (Some(tree), Some(roots))
        } else {
            (None, None)
        };

        let reg = Registration::<S, K::PublicKey> {
            notarize: n_roots,
            quasi: q_roots,
            counter: c_roots,
            fallback: fb.public_key(),
        };
        entries.push((
            id.public_key(),
            id,
            reg,
            Keys::<S, K> {
                notarize: n_tree,
                quasi: q_tree,
                counter: c_tree,
                fallback: fb,
            },
        ));
    }

    let participants: Vec<PublicKey> = entries.iter().map(|(pk, ..)| pk.clone()).collect();
    let committee = Map::try_from_iter(
        entries
            .iter()
            .map(|(pk, _, reg, _)| (pk.clone(), reg.clone())),
    )
    .expect("sorted identities must be unique");

    let mut private_keys = Vec::with_capacity(entries.len());
    let mut schemes = Vec::with_capacity(entries.len());
    for (_, id, _, keys) in entries {
        private_keys.push(id);
        schemes.push(
            Scheme::signer(namespace, epoch, horizon, committee.clone(), keys)
                .expect("keys must match their registered participant in a sound committee"),
        );
    }

    let verifier = Scheme::verifier(namespace, epoch, horizon, committee)
        .expect("committee must satisfy suite soundness");

    Fixture {
        participants,
        private_keys,
        schemes,
        verifier,
    }
}
