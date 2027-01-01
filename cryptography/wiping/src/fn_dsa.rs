//! Checks the keys and signatures of FN-DSA.
//!
//! The working values of an operation live on the stack, where these cases do not see them. The unit
//! tests of the crate check those.

use crate::{
    owners::{assert_clean, case},
    recorder::freed,
    residue::{Seed, bytes, nothing, residue_beside},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{
    FnDsa512, FnDsa1024, PrivateKey, PublicKey, Signature, Variant,
};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use std::hint::black_box;
use zeroize::Zeroizing;

/// Size of the seed that a private key encodes as.
const SEED: usize = PrivateKey::<FnDsa512>::SIZE;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// Returns the public key and the blocks of a verifier that decodes it.
fn public_key<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
    let encoded = PrivateKey::<V>::random(seed).public_key().encode().to_vec();
    let decoded = PublicKey::<V>::decode(Copying(&encoded)).unwrap();
    let mut public = freed(|| drop(decoded));
    public.push(encoded);
    public
}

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
/// A signature is published, but some of its bytes take too few values for a list of public values
/// to excuse them. The check therefore takes out one block that equals the signature.
fn operations<V: Variant>(name: &'static str) {
    assert_clean([
        case(name, public_key::<V>, |seed| {
            let key = PrivateKey::<V>::random(seed);
            let mut encoded = Zeroizing::new([0u8; SEED]);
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

/// The cases above do not see a block that leaks, so check that a key frees its expansion and its
/// seed once and full of zeros.
#[test]
fn keys_free_wiped_blocks() {
    fn check<V: Variant>() {
        let key = PrivateKey::<V>::random(TestRng::new(0));
        let blocks = freed(|| drop(key));
        let expansions: Vec<_> = blocks.iter().filter(|block| block.len() > 60_000).collect();
        assert_eq!(expansions, [&vec![0; expansions[0].len()]]);
        let seeds = blocks.iter().filter(|block| **block == [0; SEED]);
        assert_eq!(seeds.count(), 1);
    }
    check::<FnDsa512>();
    check::<FnDsa1024>();
}

#[test]
fn fn_dsa_512_operations() {
    operations::<FnDsa512>("FnDsa512");
}

#[test]
fn fn_dsa_1024_operations() {
    operations::<FnDsa1024>("FnDsa1024");
}
