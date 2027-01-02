//! Reproducible Simplex QUASI committees for simulations and tests.

use super::{
    Keys, Registration, Scheme, Suite,
    suite::{EngineOf, private::Engine as _},
};
use crate::types::Epoch;
use commonware_cryptography::{
    Signer,
    certificate::mocks::Fixture,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_cryptography_quasi::consensus::EpochTree as QuasiEpochTree;
use commonware_cryptography_wots_c::{LABEL_LEN, SEED_LEN};
use commonware_math::algebra::Random;
use commonware_utils::{
    Widen,
    ordered::{Map, Set},
};
use rand_core::CryptoRng;

/// Raw committee keys and registrations before opening [Scheme] instances.
pub(super) struct Committee<S: Suite, K: Signer> {
    /// Identity private keys in sorted public-key order.
    pub(super) private_keys: Vec<PrivateKey>,
    /// Public epoch registrations keyed by validator identity.
    pub(super) registrations: Map<PublicKey, Registration<S, K::PublicKey>>,
    /// Local signing keys aligned with `private_keys`.
    pub(super) keys: Vec<Keys<S, K>>,
}

impl<S: Suite, K: Signer> Committee<S, K> {
    /// Generates sorted identities, full one-time trees, and registrations.
    ///
    /// The first `notarize` validators register `Notarize` roots, the first `decision` register
    /// Deterministic QUASI roots, and every validator registers a fallback key.
    pub(super) fn new<R: CryptoRng>(rng: &mut R, n: u32, notarize: u32, decision: u32) -> Self {
        // Validate registration counts against the committee size.
        assert!(notarize <= n, "notarize count must not exceed n");
        assert!(decision <= n, "decision count must not exceed n");
        let n_usize: usize = Widen::widen(n);
        let notarize_usize: usize = Widen::widen(notarize);
        let decision_usize: usize = Widen::widen(decision);

        // Sort identities so registrations follow committee order.
        let mut private_keys: Vec<PrivateKey> = (0..n_usize)
            .map(|_| PrivateKey::random(&mut *rng))
            .collect();
        private_keys.sort_by_key(Signer::public_key);

        // Draw randomness for every role even when omitted, so a validator's registrations do not
        // change the keys of the others.
        let mut participants = Vec::with_capacity(n_usize);
        let mut regs = Vec::with_capacity(n_usize);
        let mut keys = Vec::with_capacity(n_usize);
        for (i, id) in private_keys.iter().enumerate() {
            let mut n_seed = [0u8; SEED_LEN];
            let mut n_label = [0u8; LABEL_LEN];
            let mut d_seed = [0u8; SEED_LEN];
            let mut d_label = [0u8; LABEL_LEN];
            rng.fill_bytes(&mut n_seed);
            rng.fill_bytes(&mut n_label);
            rng.fill_bytes(&mut d_seed);
            rng.fill_bytes(&mut d_label);
            let fb = K::random(&mut *rng);

            // Build trees only for validators that register each role.
            let (n_tree, n_roots) = if i < notarize_usize {
                let (tree, roots) = EngineOf::<S>::mock_tree(n_seed, n_label);
                (Some(tree), Some(roots))
            } else {
                (None, None)
            };
            let (d_tree, d_roots) = if i < decision_usize {
                let tree =
                    QuasiEpochTree::<S::Decision, S::DecisionLayout>::build(&d_seed, d_label);
                let roots = tree.roots();
                (Some(tree), Some(roots))
            } else {
                (None, None)
            };
            participants.push(id.public_key());
            regs.push(Registration::<S, K::PublicKey> {
                notarize: n_roots,
                decision: d_roots,
                fallback: fb.public_key(),
            });
            keys.push(Keys::<S, K> {
                notarize: n_tree,
                decision: d_tree,
                fallback: fb,
            });
        }

        // Pair the sorted identities with their registrations.
        let ordered = Set::try_from(participants).expect("sorted identities must be unique");
        let registrations =
            Map::from_parts(ordered, regs).expect("registrations must match key count");
        Self {
            private_keys,
            registrations,
            keys,
        }
    }
}

/// Builds a committee of `n` validators in sorted identity order.
///
/// The first `notarize` validators register `Notarize` epoch roots, the first `decision` register
/// Deterministic QUASI epoch roots, and every validator registers a fallback key.
///
/// # Panics
///
/// Panics if `n` is zero, if `notarize > n` or `decision > n`, or if the committee fails
/// [Suite::validate].
pub fn fixture<S: Suite, K: Signer, R: CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    epoch: Epoch,
    n: u32,
    notarize: u32,
    decision: u32,
) -> Fixture<Scheme<PublicKey, S, K>> {
    let committee = Committee::<S, K>::new(rng, n, notarize, decision);
    let participants = committee.registrations.keys().iter().cloned().collect();
    let schemes = committee
        .keys
        .into_iter()
        .map(|keys| {
            Scheme::signer(namespace, epoch, committee.registrations.clone(), keys)
                .expect("keys must match their registered participant in a sound committee")
        })
        .collect();
    let verifier = Scheme::verifier(namespace, epoch, committee.registrations)
        .expect("committee must satisfy suite soundness");

    Fixture {
        participants,
        private_keys: committee.private_keys,
        schemes,
        verifier,
    }
}
