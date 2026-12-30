//! SHA3-256 (FIPS 202) with a fixed-size digest.
//!
//! SHA3-256 and [Keccak256](crate::Keccak256) use different domain suffixes.
//! Their digests have the same length and distinct types.
//!
//! ```
//! use commonware_cryptography::Hasher;
//! use commonware_cryptography_keccak::Sha3_256;
//!
//! let mut state = Sha3_256::default();
//! state.update(b"a").update(b"bc");
//! let (fresh, digest) = state.finalize();
//! assert_eq!(digest, Sha3_256::hash(&[b"abc"]));
//! assert_eq!(fresh.finalize().1, Sha3_256::hash(&[]));
//! ```

use crate::sha3_256::{LANES, strided_layout};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout,
    hash::hash_many_bytes,
    secret::{Scrub, Stack},
    sha3_256::Digest,
    strided, transcript,
};
use commonware_parallel::Strategy;
use core::num::NonZeroUsize;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SHA3-256 with a 32-byte digest.
#[derive(Clone, Debug, Default, Zeroize)]
pub struct Sha3_256(crate::Hasher);

impl SecretHasher for Sha3_256 {
    fn stack(len: usize) -> Stack {
        crate::sha3_256::stack(len)
    }

    fn snapshot(&self, _: Scrub<'_>) -> Self::Digest {
        Digest(self.0.finalize())
    }
}

impl transcript::Hasher for Sha3_256 {
    fn label_stack(_: usize) -> Stack {
        crate::sha3_256::label_stack()
    }

    fn noise(
        scrub: Scrub<'_>,
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        crate::sha3_256::noise(scrub, &[&[tag], parent, label, length])
    }
}

impl Hasher for Sha3_256 {
    type Digest = Digest;

    #[inline]
    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(crate::hash_parts(parts))
    }

    #[inline]
    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = crate::hash_pair_parts(left, right);
        (Digest(a), Digest(b))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        // The kernel already returns digest bytes. Wrap them without decoding each array.
        hash_many_bytes(messages, NonZeroUsize::MIN, strategy, crate::hash_many)
            .into_iter()
            .map(Digest)
            .collect()
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        strided_layout(len, 2)
    }

    fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
        // A pair can absorb its parts directly without packing them into slots.
        strided_layout(len, 3)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Digest]) {
        strided::hash_bytes::<Self, LANES, 32>(buffer, stride, len, out, crate::hash_many);
    }

    #[inline]
    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    #[inline]
    fn finalize(self) -> (Self, Digest) {
        (Self::default(), Digest(self.0.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keccak256;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{
        secret::{MAX_UPDATE, scrubbed},
        test,
        transcript::{Summary, Transcript, Version},
    };
    use commonware_parallel::mocks::explore;
    use core::{array, marker::PhantomData};
    use rand_core::Rng as _;
    use rstest::rstest;
    use sha3::digest::{Digest as _, ExtendableOutput as _, Update as _, XofReader as _};

    /// Both packet framings must agree with independently hashed bytes and SHAKE256 output.
    #[rstest]
    // RustCrypto uses the FIPS 202 suffix for SHA3-256.
    #[case::sha3_256(PhantomData::<(commonware_cryptography::Sha3_256, sha3::Sha3_256)>)]
    // RustCrypto uses the original suffix for Keccak-256.
    #[case::keccak256(PhantomData::<(commonware_cryptography::Keccak256, sha3::Keccak256)>)]
    // The native SHA3-256 implementation uses the same packet framing.
    #[case::native_sha3_256(PhantomData::<(Sha3_256, sha3::Sha3_256)>)]
    // The native Keccak-256 implementation uses the original suffix.
    #[case::native_keccak256(PhantomData::<(Keccak256, sha3::Keccak256)>)]
    fn transcript_matches_reference<H: transcript::Hasher, R: sha3::Digest>(
        #[case] _hashers: PhantomData<(H, R)>,
        #[values((Version::V0, [0x80, 1]), (Version::V1, [1, 0x80]))] framing: (Version, [u8; 2]),
    ) {
        // At 128 bytes both the data and the label need a two-byte length.
        const DATA: &[u8] = &[0x42; 128];
        const LABEL: &[u8] = &[0xa5; 128];
        let (version, len) = framing;

        // Frame a namespace and an open packet independently of the transcript.
        let mut t = Transcript::<H>::new(b"ns", version);
        t.append(&DATA[..17]).append(&DATA[17..]);
        let parent = R::digest([b"\x00ns\x02".as_slice(), DATA, &len].concat());
        let summary = t.summarize();
        assert_eq!(summary.encode().as_ref(), parent.as_slice());

        // Resume and fork with the same packet. Only the operation tag differs.
        let saved = Summary::decode(summary.encode()).unwrap();
        let mut resumed = Transcript::<H>::resume(&saved, version);
        let derived = |tag| [&[tag][..], parent.as_slice(), LABEL, &len].concat();
        assert_eq!(
            resumed.commit(LABEL).summarize().as_ref(),
            R::digest(derived(1)).as_slice()
        );
        assert_eq!(
            t.fork(LABEL).summarize().as_ref(),
            R::digest(derived(2)).as_slice()
        );

        // The reader keeps the original history while the caller extends the packet.
        let mut rng = t.noise(LABEL);
        t.commit(b"!".as_slice());
        let mut whole = Transcript::<H>::new(b"ns", version);
        whole.commit([DATA, b"!"].concat().as_slice());
        assert_eq!(t.summarize(), whole.summarize());

        // Cross SHAKE256 rate boundaries with both integer and byte reads.
        let mut shake = sha3::Shake256::default();
        shake.update(&derived(3));
        let mut expected = [0; 273];
        shake.finalize_xof().read(&mut expected);
        let mut actual = [0; 273];
        rng.fill_bytes(&mut actual[..133]);
        actual[133..137].copy_from_slice(&rng.next_u32().to_le_bytes());
        rng.fill_bytes(&mut []);
        actual[137..145].copy_from_slice(&rng.next_u64().to_le_bytes());
        rng.fill_bytes(&mut actual[145..]);
        assert_eq!(actual, expected);
    }

    /// Splitting a label into bounded updates must not change the stream.
    #[rstest]
    #[case::sha3_256(PhantomData::<commonware_cryptography::Sha3_256>)]
    #[case::keccak256(PhantomData::<commonware_cryptography::Keccak256>)]
    #[case::native_sha3_256(PhantomData::<Sha3_256>)]
    #[case::native_keccak256(PhantomData::<Keccak256>)]
    fn long_label_matches_reference<H: transcript::Hasher>(#[case] _hasher: PhantomData<H>) {
        let label: Vec<_> = (0..MAX_UPDATE + 1).map(|i| (i % 251) as u8).collect();
        let mut reference = sha3::Shake256::default();
        reference.update(&[3]);
        reference.update(&[9; 32]);
        reference.update(&label);
        reference.update(b"length");
        let mut expected = [0; 200];
        reference.finalize_xof().read(&mut expected);
        let mut actual = [0; 200];
        scrubbed(H::label_stack(label.len()), |scrub| {
            H::noise(scrub, 3, &[9; 32], [&label, b"length"]).fill_bytes(&mut actual);
        });
        assert_eq!(actual, expected);
    }

    #[test]
    fn streaming_and_strided() {
        test::same_digest::<Sha3_256, commonware_cryptography::Sha3_256>();
        test::secret_hasher::<Sha3_256>();
        assert_eq!(Sha3_256::strided_layout(72), strided_layout(72, 2));
        assert_eq!(Sha3_256::strided_pair_layout(72), strided_layout(72, 3));
        test::hash_strided::<Sha3_256>();
    }

    #[test]
    fn strategy_preserves_independent_messages() {
        // Mix empty, aliased, short and multi-block messages in one batch.
        let bytes: [u8; 4200] = array::from_fn(|i| (i % 251) as u8);
        let mut messages: [&[u8]; 65] = array::from_fn(|i| &bytes[i..i + 72]);
        messages[15] = &bytes[..4096];
        messages[33] = &[];
        let expected: Vec<_> = messages
            .iter()
            .map(|m| Digest(sha3::Sha3_256::digest(m).into()))
            .collect();

        // The caller can split the batch at any message boundary.
        let parts = [&bytes[..135], &[], &bytes[135..4096]];
        explore(|strategy| {
            assert_eq!(Sha3_256::hash_across(&parts, strategy), expected[15]);
            assert_eq!(
                Sha3_256::hash_pair(&parts, &[], strategy),
                (expected[15], expected[33])
            );
            assert_eq!(Sha3_256::hash_many(&messages, strategy), expected);
            assert!(Sha3_256::hash_many::<&[u8]>(&[], strategy).is_empty());
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::Sha3_256Digest as Digest;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Digest>,
        }
    }
}
