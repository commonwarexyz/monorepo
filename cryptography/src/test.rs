//! Shared checks for implementations of [Hasher].

use crate::{Digest as _, Hasher};
use commonware_codec::{DecodeExt, FixedSize};
use commonware_parallel::mocks::explore;

/// Check that finalization resets the stream and returns a decodable digest.
pub fn hasher_multiple_runs<H: Hasher>() {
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

/// Check that the strided kernel is available on x86-v4c and Armv9 and that its
/// minimum batch size when replacing pairs matches the advertised threshold.
pub fn strided_layout<H: Hasher>(len: usize, pair_minimum: usize) {
    // Detect the hardware independently of the hasher's dispatch.
    cfg_if::cfg_if! {
        if #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))] {
            let wide = commonware_simd::native::NativeX86V4C::new().is_some();
        } else if #[cfg(all(target_arch = "aarch64", target_feature = "neon"))] {
            let wide = commonware_simd::native::NativeArmV9::new().is_some();
        } else {
            let wide = false;
        }
    }

    // A scalar fallback can produce correct bytes even if the kernel is unreachable.
    assert_eq!(H::strided_layout(len).is_some(), wide);
    let paired = H::strided_pair_layout(len).map(|layout| layout.min_width().get());
    assert_eq!(paired, wide.then_some(pair_minimum));
}

/// Compare packed and padded slots across kernel widths, padding boundaries and the
/// BLAKE3 chunk limit. Distinct messages expose lane swaps and stale output slots.
pub fn hash_strided<H: Hasher>() {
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

/// Compare a hasher with a reference using the same digest type, including split batches.
pub fn same_digest<N, H>()
where
    N: Hasher,
    H: Hasher<Digest = N::Digest>,
{
    // Cover the padding boundaries of both SHA-2 variants, the Keccak rate and a BLAKE3 chunk.
    let data: Vec<_> = (0..4097).map(|i| (i % 251) as u8).collect();
    let messages = [
        0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 1023, 1024, 1025, 4097,
    ]
    .map(|len| &data[..len]);
    let expected = messages.map(|message| H::hash(&[message]));

    // Reuse the returned state so a missed reset changes the next digest.
    let mut state = N::default();
    for (message, digest) in messages.iter().zip(expected) {
        let (a, b) = message.split_at(message.len() / 3);
        state.update(a).update(&[]).update(b);
        let (fresh, actual) = state.finalize();
        assert_eq!(actual, digest);
        assert_eq!(N::hash(&[a, &[], b]), digest);
        state = fresh;
    }

    // Each batch and pair must preserve both the digest type and message order.
    let last = messages.len() - 1;
    explore(|strategy| {
        assert!(N::hash_many::<&[u8]>(&[], strategy).is_empty());
        assert_eq!(N::hash_many(&messages[last..], strategy), expected[last..]);
        assert_eq!(N::hash_many(&messages, strategy), expected);
        for (pair, digests) in messages.windows(2).zip(expected.windows(2)) {
            let (a, b) = pair[0].split_at(pair[0].len() / 2);
            assert_eq!(
                N::hash_pair(&[a, b], &[pair[1]], strategy),
                (digests[0], digests[1])
            );
        }
    });
}
