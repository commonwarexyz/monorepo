//! Test helpers for Ed25519 identity participants.

use crate::{
    Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_math::algebra::Random;
use commonware_utils::{TryCollect as _, ordered::Map};
use rand_core::CryptoRng;

/// Generates ed25519 identity participants.
pub fn participants<R>(rng: &mut R, n: u32) -> Map<PublicKey, PrivateKey>
where
    R: CryptoRng,
{
    (0..n)
        .map(|_| {
            let private_key = PrivateKey::random(&mut *rng);
            let public_key = private_key.public_key();
            (public_key, private_key)
        })
        .try_collect()
        .expect("ed25519 public keys are unique")
}
