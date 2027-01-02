//! Checks the operations of the eVRF key of the Golden DKG.

use crate::{
    recorder::freed,
    residue::{Seed, nothing, residue},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::{
    Signer as _,
    banderwagon::F,
    bls12381::{
        dkg::golden::{PrivateKey, fuzz},
        primitives::group::Scalar,
    },
    transcript::Summary,
    zk::circuit::BoolVar,
};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use std::hint::black_box;
use zeroize::Zeroizing;

/// Returns the encoded public key.
fn public_key(seed: Seed) -> Vec<Vec<u8>> {
    vec![PrivateKey::random(seed).public().encode().to_vec()]
}

#[test]
fn key() {
    let found = residue(nothing, |seed| {
        let key = PrivateKey::random(seed);
        let mut encoded = Zeroizing::new([0u8; PrivateKey::SIZE]);
        key.write(&mut &mut encoded[..]);
        let decoded = PrivateKey::decode(Copying(&encoded[..])).unwrap();

        // Growing the vector frees the block that held the first two keys.
        let mut keys = Vec::with_capacity(2);
        keys.push(key.clone());
        keys.push(decoded);
        keys.reserve_exact(1);
        keys.push(key);
        black_box(&keys);
    });
    assert_eq!(found, Ok(vec![]));
}

#[test]
fn signature() {
    let sign = |key: &PrivateKey| key.sign(b"wiping", b"message").encode().to_vec();
    let found = residue(
        |seed| {
            let key = PrivateKey::random(seed);
            let signature = key.sign(b"wiping", b"message");
            vec![key.public().encode().to_vec(), signature.encode().to_vec()]
        },
        |seed| {
            black_box(sign(&PrivateKey::random(seed)));
        },
    );
    assert_eq!(found, Ok(vec![]));
}

/// The number of attempts that hashing the public keys takes depends on them, and stays in a block.
/// An evaluation leaves that and nothing else.
#[test]
fn evaluation() {
    let mut rng = TestRng::new(100);
    let other = PrivateKey::random(&mut rng).public();
    let message = Summary::random(&mut rng);
    let public = |seed| PrivateKey::random(seed).public();

    // Deriving the public key leaves nothing, so a comparison below cannot hide a block of it on both
    // of its sides.
    let derived = residue(public_key, |seed| {
        black_box(public(seed));
    });
    assert_eq!(derived, Ok(vec![]));

    let sent = residue(public_key, |seed| {
        black_box(fuzz::send(&PrivateKey::random(seed), &other, &message));
    });
    let hashed = residue(public_key, |seed| {
        fuzz::hash(&public(seed), &other, &message);
    });
    assert!(sent.is_ok());
    assert_eq!(sent, hashed);

    let received = residue(public_key, |seed| {
        black_box(fuzz::receive(&PrivateKey::random(seed), &other, &message));
    });
    let hashed = residue(public_key, |seed| {
        fuzz::hash(&other, &public(seed), &message);
    });
    assert!(received.is_ok());
    assert_eq!(received, hashed);
}

/// Returns the sizes of the blocks that the circuit builder frees while it records the bits of a key.
///
/// The builder keeps the witness in two vectors of [Scalar]s that double from four elements, and
/// each of them outgrows six blocks.
fn builder_blocks() -> Vec<usize> {
    let outgrown = [4, 8, 16, 32, 64, 128].map(|scalars| scalars * size_of::<Scalar>());
    outgrown.into_iter().flat_map(|size| [size, size]).collect()
}

/// Returns the sorted sizes of the blocks that hold part of the secret of `run`.
fn sizes(run: impl Fn(Seed) + Sync) -> Vec<usize> {
    let mut sizes: Vec<_> = residue(nothing, run)
        .unwrap()
        .into_iter()
        .map(|block| block.size)
        .collect();
    sizes.sort_unstable();
    sizes
}

/// Recording the bits of the key frees the blocks of the builder and no other block that holds them.
#[test]
fn witness() {
    let found = sizes(|seed| fuzz::witness(&PrivateKey::random(seed)));
    assert_eq!(found, builder_blocks());
}

/// The block of the bit variables is zero when the prover frees it.
///
/// A variable only refers to its value, so the bytes of this block depend on the key in some builds
/// and not in others. Zeros hold in all of them.
#[test]
fn witness_wipes_the_bit_variables() {
    let blocks = freed(|| fuzz::witness(&PrivateKey::random(TestRng::new(0))));
    let size = F::BITS * size_of::<BoolVar<'_, Scalar>>();
    let variables: Vec<_> = blocks.iter().filter(|block| block.len() == size).collect();
    assert_eq!(variables.len(), 1);
    assert!(variables[0].iter().all(|&byte| byte == 0));
}

/// A copy of the key in a block of its own does not pass as a block of the builder.
#[test]
fn witness_check_finds_a_copy_of_the_key() {
    let found = sizes(|seed| {
        let key = PrivateKey::random(seed);
        let mut copy = Box::new([0u8; PrivateKey::SIZE]);
        key.write(&mut &mut copy[..]);
        drop(black_box(copy));
        fuzz::witness(&key);
    });
    let mut expected = builder_blocks();
    expected.insert(0, PrivateKey::SIZE);
    assert_eq!(found, expected);
}
