//! Consensus WOTS+C implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable** and **batchable**. Each validator registers an epoch Merkle
//! tree (`EpochRoots<V, E>`) covering `E::VIEWS` views with two leaves per view:
//!
//! - `Notarize` signs with a one-time WOTS+C key committed at leaf `2*v`.
//! - `Nullify` reveals a secret preimage committed at leaf `2*v + 1` (zero WOTS+C hashes).
//! - `Finalize` reveals a secret preimage and signs with `K_fin(v)` at leaf `2*v + 1`;
//!   recovered certificates compact `f` of the `2f + 1` signers to reveal-only entries.

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography::Digest;
use commonware_cryptography_wots_c::{
    consensus::{ViewSubject, VoteKind},
    impl_certificate_wots_c,
};
use commonware_utils::N3f1;

impl<D: Digest> ViewSubject for Subject<'_, D> {
    fn view(&self) -> u64 {
        match self {
            Self::Notarize { proposal } => proposal.round.view().get(),
            Self::Nullify { round } => round.view().get(),
            Self::Finalize { proposal } => proposal.round.view().get(),
        }
    }

    fn vote_kind(&self) -> VoteKind {
        match self {
            Self::Notarize { .. } => VoteKind::Notarize,
            Self::Nullify { .. } => VoteKind::Nullify,
            Self::Finalize { .. } => VoteKind::Finalize,
        }
    }

    fn nullify_namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        &derived.nullify
    }
}

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);

#[cfg(feature = "mocks")]
pub use mocks::{fixture, fixture_at};

#[cfg(feature = "mocks")]
mod mocks {
    use super::Scheme;
    use crate::simplex::scheme::Namespace;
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
    use rand_core::{CryptoRng, Rng};

    /// Builds a test fixture of `n` consensus WOTS+C validators covering views `0..E::VIEWS`.
    pub fn fixture<V: Variant, E: EpochConfig, R: Rng + CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Scheme<PublicKey, V, E>> {
        fixture_at::<V, E, R>(rng, namespace, n, 0)
    }

    /// Builds a test fixture of `n` consensus WOTS+C validators covering
    /// `start_view..start_view + E::VIEWS`.
    pub fn fixture_at<V: Variant, E: EpochConfig, R: Rng + CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
        start_view: u64,
    ) -> Fixture<Scheme<PublicKey, V, E>> {
        let count = n as usize;
        let derived = Namespace::new(namespace);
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
            let tree = EpochTree::<V, E>::build(seed, label, start_view, derived.nullify.clone());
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
        let ordered_private_keys: Vec<PrivateKey> =
            order.iter().map(|&i| sks[i].clone()).collect();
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
