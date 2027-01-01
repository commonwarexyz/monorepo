//! Checks the keys and signatures of SLH-DSA with each hash family.
//!
//! The working values on the stack are not seen here. The unit tests of the crate check those.

use crate::{
    owners::{assert_clean, case},
    recorder::freed,
    residue::{Residue, Seed, bytes, nothing, residue, residue_beside},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::Signer as _;
use commonware_cryptography_slh_dsa::{
    PrivateKey, Signature, SlhDsaBlake3_128f, SlhDsaBlake3_192f, SlhDsaSha2_128f, SlhDsaSha2_192f,
    SlhDsaShake128f, SlhDsaShake192f, Variant,
};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use std::hint::black_box;
use zeroize::Zeroizing;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// Signs with a secret key.
fn secret_key<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(seed).sign(NAMESPACE, MESSAGE)
}

/// Signs a secret message.
fn secret_message<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(TestRng::new(0)).sign(NAMESPACE, &bytes(seed)[..])
}

/// Checks a key with its encoding and a clone, and signatures.
///
/// Signing frees one block that equals the signature. No list excuses it anywhere else, because a
/// signature holds secret values of the trees that may not appear beside others.
fn check<V: Variant>(name: &'static str) {
    fn public_key<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
        vec![PrivateKey::<V>::random(seed).public_key().encode().to_vec()]
    }

    assert_clean([
        case(name, public_key::<V>, |seed| {
            let key = PrivateKey::<V>::random(seed);
            let mut encoded = Zeroizing::new(vec![0u8; PrivateKey::<V>::SIZE]);
            key.write(&mut &mut encoded[..]);
            let decoded = PrivateKey::<V>::decode(Copying(&encoded[..])).unwrap();
            [key.clone(), key, decoded]
        }),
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

/// The smaller profile uses SHA-256 alone. The larger one uses SHA-512 for messages and nodes.
#[test]
fn sha2() {
    check::<SlhDsaSha2_128f>("SlhDsaSha2_128f");
    check::<SlhDsaSha2_192f>("SlhDsaSha2_192f");
}

#[test]
fn shake() {
    check::<SlhDsaShake128f>("SlhDsaShake128f");
    check::<SlhDsaShake192f>("SlhDsaShake192f");
}

#[test]
fn blake3() {
    check::<SlhDsaBlake3_128f>("SlhDsaBlake3_128f");
    check::<SlhDsaBlake3_192f>("SlhDsaBlake3_192f");
}

/// An operation keeps the nodes of its trees in one block, and wipes it.
#[test]
fn nodes() {
    /// Counts the blocks of zeros with space for a tree of `height` and half as many parents.
    fn wiped(blocks: &[Vec<u8>], height: u32) -> usize {
        let zeros = vec![0; 3 * 2usize.pow(height - 1) * 32];
        blocks.iter().filter(|block| **block == zeros).count()
    }

    // The trees of this profile have a height of 3 in the hypertree and of 6 in FORS.
    let blocks = freed(|| {
        black_box(PrivateKey::<SlhDsaBlake3_128f>::random(TestRng::new(0)));
    });
    assert_eq!(wiped(&blocks, 3), 1);
    let key = PrivateKey::<SlhDsaBlake3_128f>::random(TestRng::new(0));
    let blocks = freed(|| {
        black_box(key.sign(NAMESPACE, MESSAGE));
    });
    assert_eq!(wiped(&blocks, 6), 1);
}

/// A copy of the message that is not wiped is found.
#[test]
fn check_finds_a_message() {
    let found = residue(nothing, |seed| {
        black_box([NAMESPACE, &bytes(seed)[..]].concat());
    });
    let size = NAMESPACE.len() + 64;
    assert_eq!(found, Ok(vec![Residue { size, bytes: 64 }]));
}
