//! Checks the operations of the eVRF key of the Golden DKG.

use crate::residue::{Seed, nothing, residue};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _, Write as _};
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        dkg::golden::{PrivateKey, fuzz},
        primitives::group::Scalar,
    },
    transcript::Summary,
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

/// The circuit builder keeps the witness in vectors of [Scalar]s that grow. This case leaves those
/// blocks out and looks for any other block that holds bits of the key.
#[test]
fn witness() {
    let mut found = residue(public_key, |seed| {
        fuzz::witness(&PrivateKey::random(seed));
    })
    .unwrap();
    found.retain(|block| block.size % size_of::<Scalar>() != 0);
    assert_eq!(found, []);
}
