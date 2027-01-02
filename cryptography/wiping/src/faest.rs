//! Checks the keys and signatures of FAEST.
//!
//! The working values on the stack are not seen here. The unit tests of the crate check those.

use crate::{
    owners::{assert_clean, case},
    residue::{Seed, bytes, nothing, residue_beside, residue_in_few_runs},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::Signer as _;
use commonware_cryptography_faest::{
    Faest128f, Faest128s, Faest192f, Faest192s, Faest256f, Faest256s, FaestEm128f, FaestEm128s,
    FaestEm192f, FaestEm192s, FaestEm256f, FaestEm256s, PrivateKey, Signature, Variant,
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

/// Signs a secret message.
fn secret_message<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(TestRng::new(0)).sign(NAMESPACE, &bytes(seed)[..])
}

/// Signs with a secret key.
fn secret_key<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(seed).sign(NAMESPACE, MESSAGE)
}

/// Checks a key with its encoding and a clone.
fn keys<V: Variant>(name: &'static str) {
    assert_clean([case(name, public_key::<V>, |seed| {
        let key = PrivateKey::<V>::random(seed);
        let mut encoded = Zeroizing::new([0u8; 64]);
        key.write(&mut &mut encoded[..]);
        let size = PrivateKey::<V>::SIZE;
        let decoded = PrivateKey::<V>::decode(Copying(&encoded[..size])).unwrap();
        [key.clone(), key, decoded]
    })]);
}

/// Checks a key and signatures.
///
/// The signer frees one block that equals the signature, and the check takes that one out. Nothing
/// else that follows from a signature is excused. A verifier can free a copy of a secret message
/// too, so its blocks do not show that a block of the signer is public.
fn operations<V: Variant>(name: &'static str) {
    keys::<V>(name);
    assert_clean([
        (
            name,
            residue_beside(
                |seed| vec![secret_key::<V>(seed).to_vec()],
                public_key::<V>,
                |seed| {
                    black_box(secret_key::<V>(seed));
                },
            ),
        ),
        (
            name,
            residue_beside(
                |seed| vec![secret_message::<V>(seed).to_vec()],
                nothing,
                |seed| {
                    black_box(secret_message::<V>(seed));
                },
            ),
        ),
    ]);
}

/// Works like [operations] for a parameter set whose signatures take longer. It signs a secret
/// message with a secret key, and each of the two takes the given number of values.
fn slow_operations<V: Variant>(name: &'static str, secrets: u64) {
    keys::<V>(name);
    let found = residue_in_few_runs(secrets, |key, message| {
        let key = PrivateKey::<V>::random(key);
        let signature = key.sign(NAMESPACE, &bytes(message)[..]).to_vec();

        // The block of a key also holds the public key, and [keys] checks it.
        (signature, key)
    });
    assert_clean([(name, found)]);
}

#[test]
fn faest_128s() {
    slow_operations::<Faest128s>("Faest128s", 2);
}

#[test]
fn faest_128f() {
    operations::<Faest128f>("Faest128f");
}

#[test]
fn faest_192s() {
    slow_operations::<Faest192s>("Faest192s", 2);
}

#[test]
fn faest_192f() {
    operations::<Faest192f>("Faest192f");
}

#[test]
fn faest_256s() {
    slow_operations::<Faest256s>("Faest256s", 2);
}

/// No set of 256 bits has the check of [operations], so the two fast ones take more values.
#[test]
fn faest_256f() {
    slow_operations::<Faest256f>("Faest256f", 8);
}

#[test]
fn faest_em_128s() {
    slow_operations::<FaestEm128s>("FaestEm128s", 2);
}

#[test]
fn faest_em_128f() {
    operations::<FaestEm128f>("FaestEm128f");
}

#[test]
fn faest_em_192s() {
    slow_operations::<FaestEm192s>("FaestEm192s", 2);
}

#[test]
fn faest_em_192f() {
    operations::<FaestEm192f>("FaestEm192f");
}

#[test]
fn faest_em_256s() {
    slow_operations::<FaestEm256s>("FaestEm256s", 2);
}

#[test]
fn faest_em_256f() {
    slow_operations::<FaestEm256f>("FaestEm256f", 8);
}
