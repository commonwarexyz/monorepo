//! A many-time signature scheme for tests.

use commonware_codec::{Encode as _, FixedSize as _};
use commonware_cryptography::{
    Signer as _, Verifier as _,
    ed25519::{PrivateKey, PublicKey, Signature},
    handshake::sake::authentication::Keys,
};
use commonware_math::algebra::Random as _;
use rand_core::CryptoRng;

/// Signs the position of each message with one Ed25519 key.
pub struct Counted;

/// A key and the position of its next message.
#[derive(Clone)]
pub struct At<K> {
    pub key: K,
    pub next: u64,
}

fn message(position: u64, parts: &[&[u8]]) -> Vec<u8> {
    let mut message = Vec::with_capacity(u64::SIZE);
    message.extend_from_slice(&position.encode());
    for part in parts {
        message.extend_from_slice(part);
    }
    message
}

impl Keys for Counted {
    const DOMAIN: &'static [u8] = b"_COMMONWARE_STREAM_SIPS_TEST";
    const PARAMETERS: &'static [u8] = &[];
    type Signer = At<PrivateKey>;
    type Verifier = At<PublicKey>;
    type Key = PublicKey;
    type Signature = Signature;

    fn generate(rng: &mut impl CryptoRng) -> (Self::Signer, PublicKey) {
        let key = PrivateKey::random(rng);
        let public = key.public_key();
        (At { key, next: 0 }, public)
    }

    fn verifier(key: PublicKey) -> Self::Verifier {
        At { key, next: 0 }
    }

    fn sign(
        At { key, next }: Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Signature)> {
        let signature = key.sign(namespace, &message(next, parts));
        let next = next.checked_add(1)?;
        Some((At { key, next }, signature))
    }

    fn verify(
        At { key, next }: Self::Verifier,
        namespace: &[u8],
        body: &[u8],
        signature: &Signature,
    ) -> Option<Self::Verifier> {
        key.verify(namespace, &message(next, &[body]), signature)
            .then_some(())?;
        let next = next.checked_add(1)?;
        Some(At { key, next })
    }
}
