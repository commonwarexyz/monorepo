//! Shared checks for implementations of [Hasher].

use crate::{Digest as _, Hasher, SecretHasher, StridedLayout, transcript};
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

/// Compare secret and public hashing across padding, block and chunk boundaries, and for an input
/// whose second part ends on a complete BLAKE3 subtree.
pub fn secret_hasher<H: SecretHasher>() {
    let data = [0x42; 8192];
    for len in [
        0, 1, 55, 56, 63, 64, 65, 135, 136, 137, 1023, 1024, 1025, 8192,
    ] {
        // Splitting the input must preserve the digest.
        let message = &data[..len];
        let (a, b) = message.split_at(len / 3);
        let expected = H::hash(&[message]);
        assert_eq!(H::hash_secret(&[a, &[], b]), expected);

        // A snapshot leaves the prefix available for more input.
        let mut state = H::default();
        state.update(a);
        assert_eq!(state.snapshot(), H::hash(&[a]));
        state.update(b);
        assert_eq!(state.snapshot(), expected);
        state.zeroize();
    }
}

/// Check that finalizing a derived state returns a hasher that behaves like a new one.
pub fn finalize_derived<H: transcript::Hasher>() {
    let mut state = H::default();
    state.derive(1, &[0x42; 32]);
    let (mut state, _) = state.finalize();
    assert_eq!(state.snapshot(), H::hash(&[]));
    state.update(b"fresh");
    assert_eq!(state.finalize().1, H::hash(&[b"fresh"]));
}

/// Check the advertised dimensions even when scalar hashing would give the same digests.
#[track_caller]
pub fn strided_layout(layout: Option<StridedLayout>, stride: usize, width: usize, minimum: usize) {
    let layout = layout.expect("expected a strided layout");
    assert_eq!(layout.stride(), stride);
    assert_eq!(layout.width().get(), width);
    assert_eq!(layout.min_width().get(), minimum);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Blake3, blake3::Digest};
    use commonware_parallel::Strategy;
    use std::{cell::Cell, panic::catch_unwind};
    use zeroize::Zeroize;

    std::thread_local! {
        static WIPED: Cell<Option<Digest>> = const { Cell::new(None) };
    }

    // Record which prefix the guard held when it cleared the state.
    #[derive(Default)]
    struct Tracked(Blake3);

    impl Zeroize for Tracked {
        fn zeroize(&mut self) {
            WIPED.set(Some(self.snapshot()));
            self.0.zeroize();
        }
    }

    impl Hasher for Tracked {
        type Digest = Digest;

        fn hash(parts: &[&[u8]]) -> Digest {
            Blake3::hash(parts)
        }

        fn hash_pair(a: &[&[u8]], b: &[&[u8]], strategy: &impl Strategy) -> (Digest, Digest) {
            Blake3::hash_pair(a, b, strategy)
        }

        fn update(&mut self, bytes: &[u8]) -> &mut Self {
            assert_ne!(bytes, b"panic");
            self.0.update(bytes);
            self
        }

        fn finalize(self) -> (Self, Digest) {
            let (state, digest) = self.0.finalize();
            (Self(state), digest)
        }
    }

    impl SecretHasher for Tracked {
        fn snapshot(&self) -> Digest {
            self.0.snapshot()
        }
    }

    #[test]
    fn hash_secret_wipes_state_on_return_and_unwind() {
        // The successful call must wipe the state that produced the digest.
        let digest = Tracked::hash_secret(&[b"first", b"second"]);
        assert_eq!(WIPED.take(), Some(digest));

        // An interrupted update must still wipe the absorbed prefix.
        assert!(catch_unwind(|| Tracked::hash_secret(&[b"first", b"panic"])).is_err());
        assert_eq!(WIPED.take(), Some(Blake3::hash(&[b"first"])));
    }
}
