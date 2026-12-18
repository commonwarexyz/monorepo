mod strided;

use super::*;
use commonware_codec::{DecodeExt, FixedSize};
use commonware_cryptography_traits::hash_batches;
use commonware_parallel::mocks::{Explorer, pooled};
use commonware_utils::{NZUsize, test_rng};
use std::collections::HashSet;

fn test_validate<C: PrivateKey>() {
    let mut rng = test_rng();
    let private_key = C::random(&mut rng);
    let public_key = private_key.public_key();
    let decoded = C::PublicKey::decode(commonware_codec::Copying(public_key.as_ref())).unwrap();
    assert_eq!(public_key, decoded);
    assert_eq!(public_key.cmp(&decoded), core::cmp::Ordering::Equal);

    let other = C::random(&mut rng).public_key();
    assert_ne!(public_key, other);
    let mut keys = HashSet::from([public_key]);
    assert!(!keys.insert(decoded));
    assert!(keys.insert(other));
}

fn test_public_key_order<C: PrivateKey>() {
    let mut rng = test_rng();
    let mut keys = Vec::new();
    for _ in 0..16 {
        let key = C::random(&mut rng).public_key();
        let decoded = C::PublicKey::decode(commonware_codec::Copying(key.as_ref())).unwrap();
        keys.extend([key, decoded]);
    }

    for a in &keys {
        for b in &keys {
            let expected = a.as_ref().cmp(b.as_ref());
            assert_eq!(a.cmp(b), expected);
            assert_eq!(a.partial_cmp(b), Some(expected));
            assert_eq!(a == b, expected.is_eq());
        }
    }
}

fn test_validate_invalid_public_key<C: Signer>() {
    let result = C::PublicKey::decode(vec![0; 1024]);
    assert!(result.is_err());
}

fn test_sign_and_verify<C: PrivateKey>() {
    let private_key = C::from_seed(0);
    let namespace = b"test_namespace";
    let message = b"test_message";
    let signature = private_key.sign(namespace, message);
    let public_key = private_key.public_key();
    assert!(public_key.verify(namespace, message, &signature));
}

fn test_sign_and_verify_wrong_message<C: PrivateKey>() {
    let private_key = C::from_seed(0);
    let namespace = b"test_namespace";
    let message = b"test_message";
    let wrong_message = b"wrong_message";
    let signature = private_key.sign(namespace, message);
    let public_key = private_key.public_key();
    assert!(!public_key.verify(namespace, wrong_message, &signature));
}

fn test_sign_and_verify_wrong_namespace<C: PrivateKey>() {
    let private_key = C::from_seed(0);
    let namespace = b"test_namespace";
    let wrong_namespace = b"wrong_namespace";
    let message = b"test_message";
    let signature = private_key.sign(namespace, message);
    let public_key = private_key.public_key();
    assert!(!public_key.verify(wrong_namespace, message, &signature));
}

fn test_empty_namespace<C: PrivateKey>() {
    let private_key = C::from_seed(0);
    let empty_namespace = b"";
    let message = b"test_message";
    let signature = private_key.sign(empty_namespace, message);
    let public_key = private_key.public_key();
    assert!(public_key.verify(empty_namespace, message, &signature));
}

fn test_signature_determinism<C: PrivateKey>() {
    let private_key_1 = C::from_seed(0);
    let private_key_2 = C::from_seed(0);
    let namespace = b"test_namespace";
    let message = b"test_message";
    let signature_1 = private_key_1.sign(namespace, message);
    let signature_2 = private_key_2.sign(namespace, message);
    assert_eq!(private_key_1.public_key(), private_key_2.public_key());
    assert_eq!(signature_1, signature_2);
}

fn test_invalid_signature_publickey_pair<C: PrivateKey>() {
    let private_key = C::from_seed(0);
    let private_key_2 = C::from_seed(1);
    let namespace = b"test_namespace";
    let message = b"test_message";
    let signature = private_key.sign(namespace, message);
    let public_key = private_key_2.public_key();
    assert!(!public_key.verify(namespace, message, &signature));
}

#[test]
fn test_ed25519_validate() {
    test_validate::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_validate_invalid_public_key() {
    test_validate_invalid_public_key::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_sign_and_verify() {
    test_sign_and_verify::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_sign_and_verify_wrong_message() {
    test_sign_and_verify_wrong_message::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_sign_and_verify_wrong_namespace() {
    test_sign_and_verify_wrong_namespace::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_empty_namespace() {
    test_empty_namespace::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_signature_determinism() {
    test_signature_determinism::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_invalid_signature_publickey_pair() {
    test_invalid_signature_publickey_pair::<ed25519::PrivateKey>();
}

#[test]
fn test_ed25519_len() {
    assert_eq!(ed25519::PublicKey::SIZE, 32);
    assert_eq!(ed25519::Signature::SIZE, 64);
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_validate() {
    test_validate::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_validate_invalid_public_key() {
    test_validate_invalid_public_key::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_sign_and_verify() {
    test_sign_and_verify::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_sign_and_verify_wrong_message() {
    test_sign_and_verify_wrong_message::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_sign_and_verify_wrong_namespace() {
    test_sign_and_verify_wrong_namespace::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_empty_namespace() {
    test_empty_namespace::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_signature_determinism() {
    test_signature_determinism::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_invalid_signature_publickey_pair() {
    test_invalid_signature_publickey_pair::<bls12381::PrivateKey>();
}

#[test]
#[cfg(feature = "bls12381")]
fn test_bls12381_len() {
    assert_eq!(bls12381::PublicKey::SIZE, 48);
    assert_eq!(bls12381::Signature::SIZE, 96);
}

#[test]
fn test_secp256r1_standard_validate() {
    test_validate::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_public_key_order() {
    test_public_key_order::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_validate_invalid_public_key() {
    test_validate_invalid_public_key::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_sign_and_verify() {
    test_sign_and_verify::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_sign_and_verify_wrong_message() {
    test_sign_and_verify_wrong_message::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_sign_and_verify_wrong_namespace() {
    test_sign_and_verify_wrong_namespace::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_empty_namespace() {
    test_empty_namespace::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_signature_determinism() {
    test_signature_determinism::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_invalid_signature_publickey_pair() {
    test_invalid_signature_publickey_pair::<secp256r1::standard::PrivateKey>();
}

#[test]
fn test_secp256r1_standard_len() {
    assert_eq!(secp256r1::standard::PublicKey::SIZE, 33);
    assert_eq!(secp256r1::standard::Signature::SIZE, 64);
}

#[test]
fn test_secp256r1_recoverable_validate() {
    test_validate::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_public_key_order() {
    test_public_key_order::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_validate_invalid_public_key() {
    test_validate_invalid_public_key::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_sign_and_verify() {
    test_sign_and_verify::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_sign_and_verify_wrong_message() {
    test_sign_and_verify_wrong_message::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_sign_and_verify_wrong_namespace() {
    test_sign_and_verify_wrong_namespace::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_empty_namespace() {
    test_empty_namespace::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_signature_determinism() {
    test_signature_determinism::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_invalid_signature_publickey_pair() {
    test_invalid_signature_publickey_pair::<secp256r1::recoverable::PrivateKey>();
}

#[test]
fn test_secp256r1_recoverable_len() {
    assert_eq!(secp256r1::recoverable::PublicKey::SIZE, 33);
    assert_eq!(secp256r1::recoverable::Signature::SIZE, 65);
}

fn test_hasher_multiple_runs<H: Hasher>() {
    // Generate initial hash
    let mut hasher = H::default();
    hasher.update(b"hello world");
    let (hasher, digest) = hasher.finalize();
    assert!(H::Digest::decode(commonware_codec::Copying(digest.as_ref())).is_ok());
    assert_eq!(digest.as_ref().len(), H::Digest::SIZE);

    // Reuse the reset hasher returned by finalize
    let mut hasher = hasher;
    hasher.update(b"hello world");
    let (hasher, digest_again) = hasher.finalize();
    assert!(H::Digest::decode(commonware_codec::Copying(digest_again.as_ref())).is_ok());
    assert_eq!(digest, digest_again);

    // Hash via the one-shot API
    let digest_oneshot = H::hash(&[b"hello world"]);
    assert!(H::Digest::decode(commonware_codec::Copying(digest_oneshot.as_ref())).is_ok());
    assert_eq!(digest, digest_oneshot);

    // Hash different data
    let mut hasher = hasher;
    hasher.update(b"hello mars");
    let (_, digest_mars) = hasher.finalize();
    assert!(H::Digest::decode(commonware_codec::Copying(digest_mars.as_ref())).is_ok());
    assert_ne!(digest, digest_mars);
}

#[test]
fn test_keccak256_hasher_multiple_runs() {
    test_hasher_multiple_runs::<Keccak256>();
}

#[test]
fn test_sha256_hasher_multiple_runs() {
    test_hasher_multiple_runs::<Sha256>();
}

#[test]
fn test_sha3_256_hasher_multiple_runs() {
    test_hasher_multiple_runs::<Sha3_256>();
}

#[test]
fn test_sha512_hasher_multiple_runs() {
    test_hasher_multiple_runs::<Sha512>();
}

/// Compare packed and padded slots across kernel widths, padding boundaries and the
/// BLAKE3 chunk limit. Distinct messages expose lane swaps and stale output slots.
fn check_hash_strided<H: Hasher>() {
    assert!(H::strided_layout(usize::MAX).is_none());
    for len in [
        0, 1, 8, 32, 40, 63, 64, 65, 72, 105, 111, 112, 127, 128, 135, 136, 137, 272, 1024, 1025,
    ] {
        for stride in [len, len + 9] {
            for count in [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33] {
                let mut buffer: Vec<u8> = (0..count * stride).map(|i| (i % 251) as u8).collect();
                let original = buffer.clone();
                let mut out = vec![H::Digest::EMPTY; count];
                H::hash_strided(&mut buffer, stride, len, &mut out);
                for (i, digest) in out.iter().enumerate() {
                    let slot = i * stride..i * stride + len;
                    assert_eq!(buffer[slot.clone()], original[slot.clone()]);
                    assert_eq!(
                        *digest,
                        H::hash(&[&original[slot]]),
                        "slot={i} count={count} stride={stride} len={len}"
                    );
                }
            }
        }
    }
}

#[test]
fn test_hash_strided() {
    check_hash_strided::<Blake3>();
    check_hash_strided::<Keccak256>();
    check_hash_strided::<Sha3_256>();
    check_hash_strided::<Sha512>();
    check_hash_strided::<blake3::native::Blake3>();
    check_hash_strided::<keccak::native::Keccak256>();
    check_hash_strided::<sha2::native::Sha256>();
    check_hash_strided::<sha2::native::Sha512>();
}

#[cfg(feature = "std")]
#[test]
fn test_hash_strided_default() {
    assert!(Crc32::strided_layout(64).is_none());
    check_hash_strided::<Crc32>();
}

// Each backend must choose exactly the same digest type and bytes as the public algorithm.
fn check_native<P: Hasher, N: Hasher<Digest = P::Digest>>() {
    let strategy = Explorer::parallel(&pooled(NZUsize!(4), NZUsize!(8)));
    let input: Vec<_> = (0..17531).map(|i| (i % 251) as u8).collect();
    let messages = [
        0,
        1,
        55,
        56,
        64,
        72,
        111,
        112,
        135,
        136,
        137,
        1024,
        1025,
        4096,
        input.len(),
    ]
    .map(|len| &input[..len]);
    let expected = messages.map(|msg| P::hash(&[msg]));

    // Unequal lengths cross padding, chunk and subtree boundaries.
    assert_eq!(N::hash_many(&messages, &strategy), expected);
    for (i, msg) in messages.iter().enumerate() {
        let cut = msg.len() / 3;
        let parts: &[&[u8]] = &[&msg[..cut], &[], &msg[cut..]];
        assert_eq!(N::hash(parts), expected[i]);
        assert_eq!(N::hash_across(parts, &strategy), expected[i]);
        let other = messages.len() - 1 - i;
        assert_eq!(
            N::hash_pair(parts, &[messages[other]], &strategy),
            (expected[i], expected[other])
        );

        // Finalizing returns an empty stream ready for reuse.
        let mut state = N::default();
        for part in parts {
            state.update(part);
        }
        let (fresh, digest) = state.finalize();
        assert_eq!(digest, expected[i]);
        assert_eq!(fresh.finalize().1, expected[0]);
    }
}

#[test]
fn native_matches_platform() {
    check_native::<Blake3, blake3::native::Blake3>();
    check_native::<Sha256, sha2::native::Sha256>();
    check_native::<Sha512, sha2::native::Sha512>();
    check_native::<Keccak256, keccak::native::Keccak256>();
}

#[test]
fn test_strided_native_layouts() {
    // Check the actual Merkle message sizes on each backend.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let native = commonware_simd::native::NativeX86V4C::new().is_some();
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    let native = commonware_simd::native::NativeArmV9::new().is_some();
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon"),
    )))]
    let native = false;
    // Platform BLAKE3 and Keccak-256 use the scalar fallback for strided inputs.
    assert!(Blake3::strided_layout(72).is_none());
    assert!(Keccak256::strided_layout(72).is_none());
    assert_eq!(blake3::native::Blake3::strided_layout(72).is_some(), native);
    assert!(blake3::native::Blake3::strided_layout(1025).is_none());
    assert_eq!(Sha3_256::strided_layout(72).is_some(), native);
    assert_eq!(
        keccak::native::Keccak256::strided_layout(72).is_some(),
        native
    );
    if native {
        assert_eq!(
            Sha3_256::strided_pair_layout(72).unwrap().min_width().get(),
            3
        );
        assert_eq!(
            keccak::native::Keccak256::strided_pair_layout(72)
                .unwrap()
                .min_width()
                .get(),
            2
        );
    }
}

#[test]
#[should_panic(expected = "min_width exceeds width")]
fn test_strided_layout_rejects_min_width_past_width() {
    let _ = StridedLayout::new(64, NZUsize!(4), NZUsize!(5));
}

#[test]
#[should_panic(expected = "exceeds isize::MAX")]
fn test_strided_layout_rejects_oversized_group() {
    let _ = StridedLayout::new(isize::MAX as usize / 2 + 1, NZUsize!(2), NZUsize!(1));
}

/// Shares cut the messages only between whole units of `lanes`, cover every message once,
/// and return their digests in input order.
#[test]
fn test_hash_batches_shares_whole_units() {
    let strategy = Explorer::parallel(&pooled(NZUsize!(4), NZUsize!(8)));
    for lanes in [1, 2, 8, 16] {
        for count in [0, 1, lanes + 1, 3 * lanes, 7 * lanes + 1, 9 * lanes, 100] {
            // Each message holds its index, and its digest pairs that index with the index of
            // the first message in its share.
            let messages: Vec<[u8; 4]> = (0..count as u32).map(u32::to_le_bytes).collect();
            let digests = hash_batches(&messages, lanes, &strategy, |batch| {
                let first = u32::from_le_bytes(batch[0]);
                batch
                    .iter()
                    .map(|message| (u32::from_le_bytes(*message), first))
                    .collect()
            });
            assert!(digests.iter().map(|&(index, _)| index).eq(0..count as u32));

            // Every unit but the last is whole, so every share but the last holds a multiple
            // of `lanes` messages.
            let shares: Vec<_> = digests.chunk_by(|a, b| a.1 == b.1).collect();
            assert_eq!(shares.len(), count.div_ceil(lanes).min(8));
            if let Some((_, rest)) = shares.split_last() {
                assert!(rest.iter().all(|share| share.len() % lanes == 0));
            }
        }
    }
}
