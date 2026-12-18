#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{Hasher, fuzz::Plan};
use commonware_cryptography_crc::{Crc32 as OurCrc32, Digest, fuzz::crc32c};
use commonware_math::algebra::Random;
use commonware_utils::TestRng;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
enum Operation {
    /// Differential hashing with chunks.
    BasicHashing(Vec<Vec<u8>>),
    /// Finalizing a resumed stream must reset the checksum to zero.
    ResetFunctionality { seed: u32, chunks: Vec<Vec<u8>> },
    /// Chunked hashing matches all-at-once.
    ChunkedVsWhole(Vec<Vec<u8>>),
    /// Static hash method matches reference.
    DiffHash(Vec<u8>),
    /// Codec roundtrip.
    EncodeDecode(Vec<u8>),
    /// u32 conversion roundtrip.
    DigestU32Roundtrip(Vec<u8>),
    /// Determinism and Debug/Display formatting.
    Determinism(Vec<Vec<u8>>),
    /// `Digest::arbitrary`, `From<[u8; 4]>`, `Deref`, and `Random`.
    ArbitraryAndConvert {
        data: Vec<u8>,
        bytes: [u8; 4],
        seed: u64,
    },
    /// One-shot and pair entrypoints match streaming.
    HasherPlan(Plan<OurCrc32>),
}

fn fuzz_basic_hashing(chunks: &[Vec<u8>]) {
    let mut our_hasher = OurCrc32::default();
    let mut expected = 0;

    for chunk in chunks {
        our_hasher.update(chunk);
        expected = crc32c(expected, chunk);
    }

    let (_, our_result) = our_hasher.finalize();
    assert_eq!(our_result.as_u32(), expected);

    // The one-shot API should agree with streaming.
    let parts: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
    assert_eq!(OurCrc32::hash(&parts), our_result);
}

fn fuzz_reset_functionality(seed: u32, chunks: &[Vec<u8>]) {
    // With no chunks, finalize must return the seed.
    let mut hasher = OurCrc32::resume(seed);
    let mut expected = seed;
    for chunk in chunks {
        hasher.update(chunk);
        expected = crc32c(expected, chunk);
    }
    let (mut reset, digest) = hasher.finalize();
    assert_eq!(digest.as_u32(), expected);

    // Hash the same chunks again from zero to catch a reset to the seed.
    let mut expected = 0;
    for chunk in chunks {
        reset.update(chunk);
        expected = crc32c(expected, chunk);
    }
    assert_eq!(reset.finalize().1.as_u32(), expected);
}

fn fuzz_chunked_vs_whole(chunks: &[Vec<u8>]) {
    let mut our_hasher = OurCrc32::default();
    let mut all_data = Vec::new();

    for chunk in chunks {
        // A stream resumed from the checksum of the data so far continues that stream.
        let mut resumed = OurCrc32::resume(OurCrc32::checksum(&all_data));
        all_data.extend_from_slice(chunk);
        our_hasher.update(chunk);
        resumed.update(chunk);
        let (_, resumed) = resumed.finalize();
        assert_eq!(resumed.as_u32(), crc32c(0, &all_data));
    }

    let (_, our_final) = our_hasher.finalize();
    let ref_final = crc32c(0, &all_data);
    assert_eq!(our_final.as_u32(), ref_final);
}

fn fuzz_encode_decode(data: &[u8]) {
    let mut hasher = OurCrc32::default();
    hasher.update(data);
    let (_, digest) = hasher.finalize();

    let encoded = digest.encode();
    assert_eq!(encoded.len(), 4);
    assert_eq!(encoded, digest.as_ref());

    let decoded = Digest::decode(encoded).unwrap();
    assert_eq!(digest, decoded);
}

fn fuzz_digest_u32_roundtrip(data: &[u8]) {
    let checksum = OurCrc32::checksum(data);
    let digest = Digest::from(checksum);
    assert_eq!(digest.as_u32(), checksum);

    // Verify against reference
    let ref_checksum = crc32c(0, data);
    assert_eq!(digest.as_u32(), ref_checksum);
}

fn fuzz_diff_hash(data: &[u8]) {
    let our_hash_result = OurCrc32::hash(&[data]);
    let ref_result = crc32c(0, data);
    assert_eq!(our_hash_result.as_u32(), ref_result);
}

fn fuzz_determinism(chunks: &[Vec<u8>]) {
    let mut hasher1 = OurCrc32::default();
    let mut hasher2 = OurCrc32::default();
    for chunk in chunks {
        hasher1.update(chunk);
        hasher2.update(chunk);
    }
    let (_, digest1) = hasher1.finalize();
    let (_, digest2) = hasher2.finalize();
    assert_eq!(digest1, digest2);

    let debug_str = format!("{digest1:?}");
    let display_str = format!("{digest1}");
    assert_eq!(debug_str, display_str);
    assert_eq!(debug_str.len(), 8); // 4 bytes * 2 hex chars
}

fn fuzz_arbitrary_and_convert(data: &[u8], bytes: [u8; 4], seed: u64) {
    let mut u = Unstructured::new(data);
    if let Ok(digest) = Digest::arbitrary(&mut u) {
        // Deref to `[u8]`.
        assert_eq!(digest.len(), 4);
        assert_eq!(&digest[..], digest.as_ref());
    }

    // `From<[u8; 4]>`.
    let from_bytes = Digest::from(bytes);
    assert_eq!(from_bytes.as_ref(), &bytes);

    // `Random`.
    let mut rng = TestRng::new(seed);
    let random = Digest::random(&mut rng);
    assert_eq!(random.len(), 4);
}

fuzz_target!(|op: Operation| {
    match op {
        Operation::BasicHashing(chunks) => fuzz_basic_hashing(&chunks),
        Operation::ResetFunctionality { seed, chunks } => fuzz_reset_functionality(seed, &chunks),
        Operation::ChunkedVsWhole(chunks) => fuzz_chunked_vs_whole(&chunks),
        Operation::DiffHash(data) => fuzz_diff_hash(&data),
        Operation::EncodeDecode(data) => fuzz_encode_decode(&data),
        Operation::DigestU32Roundtrip(data) => fuzz_digest_u32_roundtrip(&data),
        Operation::Determinism(chunks) => fuzz_determinism(&chunks),
        Operation::ArbitraryAndConvert { data, bytes, seed } => {
            fuzz_arbitrary_and_convert(&data, bytes, seed)
        }
        Operation::HasherPlan(plan) => plan.run(),
    }
});
