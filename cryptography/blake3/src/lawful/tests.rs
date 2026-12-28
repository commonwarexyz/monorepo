//! Tests that run the laws on production, and the model on the official implementation.

use super::{
    environment::model,
    laws::{
        hash_is_blake3,
        inputs::{
            HashIsBlake3, KeyedHashIsBlake3, MergeIsBlake3, StreamingIsBlake3, SubtreeIsBlake3,
        },
        keyed_hash_is_blake3, merge_is_blake3, streaming_is_blake3, subtree_is_blake3,
    },
};

/// Lengths on both sides of every block, chunk and batch boundary.
const LENGTHS: [usize; 21] = [
    0, 1, 31, 32, 40, 63, 64, 65, 128, 1023, 1024, 1025, 2048, 2049, 4096, 5121, 8192, 16384,
    16385, 32769, 70000,
];

fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn model_matches_the_official_implementation() {
    let key = [0x42; 32];
    let context = "commonware-cryptography-blake3 formal model";
    for len in LENGTHS {
        let message = message(len);
        assert_eq!(&model::hash(&message), blake3::hash(&message).as_bytes());
        assert_eq!(
            &model::keyed_hash(&key, &message),
            blake3::keyed_hash(&key, &message).as_bytes()
        );
        assert_eq!(
            model::derive_key(context.as_bytes(), &message),
            blake3::derive_key(context, &message)
        );
    }
}

#[test]
fn laws_hold() {
    for len in LENGTHS {
        let message = message(len);
        assert!(hash_is_blake3(&HashIsBlake3 {
            message: message.clone()
        }));
        assert!(keyed_hash_is_blake3(&KeyedHashIsBlake3 {
            key: [7; 32],
            message: message.clone()
        }));
        for step in [1, 32, 1000, 1024, 5000] {
            let parts: Vec<_> = message.chunks(step).map(<[u8]>::to_vec).collect();
            assert!(streaming_is_blake3(&StreamingIsBlake3 { updates: parts }));
        }
    }
}

#[test]
fn subtree_laws_hold() {
    for len in LENGTHS {
        for chunk in [0, 1, 2, 8, 64, 1 << 32, 1 << 40, (1 << 54) - 128] {
            assert!(subtree_is_blake3(&SubtreeIsBlake3 {
                bytes: message(len),
                offset: chunk * 1024,
            }));
        }
    }
    assert!(merge_is_blake3(&MergeIsBlake3 {
        left: [3; 32],
        right: [5; 32]
    }));
}
