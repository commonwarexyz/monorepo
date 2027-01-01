//! Checks the keys and signatures of FAEST.
//!
//! The working values on the stack are not seen here. The unit tests of the crate check those.

use crate::{
    owners::{assert_clean, case},
    recorder::freed,
    residue::{Seed, bytes, residue_beside},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_faest::{
    Faest128f, Faest128s, Faest192f, Faest192s, Faest256f, Faest256s, FaestEm128f, FaestEm128s,
    FaestEm192f, FaestEm192s, FaestEm256f, FaestEm256s, PrivateKey, PublicKey, Signature, Variant,
};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use std::hint::black_box;
use zeroize::Zeroizing;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// Returns the encoded public key.
fn public_key<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
    vec![PrivateKey::<V>::random(seed).public_key().encode().to_vec()]
}

/// Returns the public key and the blocks that a verifier frees. A signature makes them public.
fn verified<V: Variant>(
    key: PublicKey<V>,
    message: &[u8],
    signature: &Signature<V>,
) -> Vec<Vec<u8>> {
    let mut public = freed(|| assert!(key.verify(NAMESPACE, message, signature)));
    public.push(key.encode().to_vec());
    public
}

/// Signs with a secret key.
fn secret_key<V: Variant>(seed: Seed) -> (PublicKey<V>, Signature<V>) {
    let key = PrivateKey::<V>::random(seed);
    (key.public_key(), key.sign(NAMESPACE, MESSAGE))
}

/// Signs a secret message.
fn secret_message<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(TestRng::new(0)).sign(NAMESPACE, &bytes(seed)[..])
}

/// Checks a key with its encoding and a clone, and signatures.
///
/// A signature is published, but a counter in it takes too few values for a list of public values
/// to excuse it. The check therefore takes out one block that equals the signature.
fn operations<V: Variant>(name: &'static str) {
    assert_clean([
        case(name, public_key::<V>, |seed| {
            let key = PrivateKey::<V>::random(seed);
            let mut encoded = Zeroizing::new([0u8; 64]);
            key.write(&mut &mut encoded[..]);
            let size = PrivateKey::<V>::SIZE;
            let decoded = PrivateKey::<V>::decode(Copying(&encoded[..size])).unwrap();
            [key.clone(), key, decoded]
        }),
        (
            name,
            residue_beside(
                |seed| vec![secret_key::<V>(seed).1.to_vec()],
                |seed| {
                    let (key, signature) = secret_key::<V>(seed);
                    verified(key, MESSAGE, &signature)
                },
                |seed| {
                    black_box(secret_key::<V>(seed));
                },
            ),
        ),
        (
            name,
            residue_beside(
                |seed| vec![secret_message::<V>(seed).to_vec()],
                |seed| {
                    let message = bytes(seed);
                    let key = PrivateKey::<V>::random(TestRng::new(0));
                    let signature = key.sign(NAMESPACE, &message[..]);
                    verified(key.public_key(), &message[..], &signature)
                },
                |seed| {
                    black_box(secret_message::<V>(seed));
                },
            ),
        ),
    ]);
}

#[test]
fn faest_128s() {
    operations::<Faest128s>("Faest128s");
}

#[test]
fn faest_128f() {
    operations::<Faest128f>("Faest128f");
}

#[test]
fn faest_192s() {
    operations::<Faest192s>("Faest192s");
}

#[test]
fn faest_192f() {
    operations::<Faest192f>("Faest192f");
}

#[test]
fn faest_256s() {
    operations::<Faest256s>("Faest256s");
}

#[test]
fn faest_256f() {
    operations::<Faest256f>("Faest256f");
}

#[test]
fn faest_em_128s() {
    operations::<FaestEm128s>("FaestEm128s");
}

#[test]
fn faest_em_128f() {
    operations::<FaestEm128f>("FaestEm128f");
}

#[test]
fn faest_em_192s() {
    operations::<FaestEm192s>("FaestEm192s");
}

#[test]
fn faest_em_192f() {
    operations::<FaestEm192f>("FaestEm192f");
}

#[test]
fn faest_em_256s() {
    operations::<FaestEm256s>("FaestEm256s");
}

#[test]
fn faest_em_256f() {
    operations::<FaestEm256f>("FaestEm256f");
}
