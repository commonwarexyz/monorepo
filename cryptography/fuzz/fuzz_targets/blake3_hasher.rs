#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use blake3::{CHUNK_LEN, Hasher as RefBlake3};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{
    Hasher,
    blake3::{Blake3 as OurBlake3, Digest},
    fuzz::Plan,
};
use commonware_cryptography_fuzz::hasher::{Check, Differential};
use commonware_math::algebra::Random as _;
use commonware_parallel::{Rayon, Sequential, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_utils::{FuzzRng, NZUsize, TestRng};
use libfuzzer_sys::fuzz_target;
use rand::Rng as _;
use std::sync::LazyLock;
use zeroize::Zeroize;

/// Longest message `Digest::arbitrary` hashes.
const MAX_ARBITRARY_MESSAGE: usize = 256;

/// Most cuts of a long message into parts.
const MAX_CUTS: usize = 16;

/// The SIMD hasher of `commonware-cryptography-blake3`, checked against `OurBlake3`, which wraps the
/// `blake3` crate.
type SimdBlake3 = Differential<commonware_cryptography_blake3::Blake3, OurBlake3>;

/// A four-worker explorer that takes every split a hasher offers it. It is built once and reused
/// across invocations because starting a thread pool is expensive.
static STRATEGY: LazyLock<Explorer> =
    LazyLock::new(|| Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap()));

#[derive(Debug, Arbitrary)]
enum Operation {
    /// Streaming matches the reference, and one-shot hashing matches streaming.
    BasicHashing(Vec<Vec<u8>>),
    /// The hasher returned by finalize starts over.
    ResetFunctionality(Vec<Vec<u8>>),
    /// Streaming in chunks matches the reference over the whole input.
    ChunkedVsWhole(Vec<Vec<u8>>),
    /// One-shot hashing matches the reference.
    DiffHash(Vec<u8>),
    /// Codec roundtrip.
    EncodeDecode(Vec<u8>),
    /// Determinism and Debug/Display formatting.
    CloneAndFormat(Vec<Vec<u8>>),
    /// Digest slicing and zeroize.
    DigestOperations(Vec<u8>),
    /// Conversion from the reference digest, and Deref.
    FromHashAndDeref(Vec<u8>),
    /// One-shot and pair entrypoints match streaming.
    HasherPlan(Plan<OurBlake3>),
    /// A long message cut into parts hashes across workers to the reference digest.
    HashAcross {
        seed: u64,
        extra_len: u16,
        cuts: Vec<u32>,
    },
    /// One-shot, pair and streaming hashing, batches across workers, or strided hashing with the
    /// SIMD hasher. The check pads its input, so a short input still runs a whole one.
    SimdCheck(Check<SimdBlake3>),
    /// The SIMD hasher's subtrees of a long message, hashed across workers and merged.
    SimdHashAcross {
        seed: u64,
        extra_len: u16,
        cuts: Cuts,
    },
}

/// At most `MAX_CUTS` cut positions.
#[derive(Debug)]
struct Cuts(Vec<u32>);

impl<'a> Arbitrary<'a> for Cuts {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let count = u.int_in_range(0..=MAX_CUTS)?;
        (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()
            .map(Self)
    }
}

fn fuzz_basic_hashing(chunks: &[Vec<u8>]) {
    let mut our_hasher = OurBlake3::default();
    let mut ref_hasher = RefBlake3::new();

    for chunk in chunks {
        our_hasher.update(chunk);
        ref_hasher.update(chunk);
    }

    let (_, our_result) = our_hasher.finalize();
    let ref_result = ref_hasher.finalize();
    assert_eq!(our_result.as_ref(), ref_result.as_bytes());

    // The one-shot API should agree with streaming.
    let parts: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
    assert_eq!(OurBlake3::hash(&parts), our_result);

    // Hashing the chunks as separate messages gives each one's reference digest, in order.
    let expected: Vec<Digest> = chunks
        .iter()
        .map(|chunk| Digest::from(RefBlake3::new().update(chunk).finalize()))
        .collect();
    assert_eq!(OurBlake3::hash_many(chunks, &Sequential), expected);
    assert_eq!(OurBlake3::hash_many(chunks, &*STRATEGY), expected);
}

fn fuzz_reset_functionality(chunks: &[Vec<u8>]) {
    let mut our_hasher = OurBlake3::default();
    let mut ref_hasher = RefBlake3::new();

    // First round
    for chunk in chunks {
        our_hasher.update(chunk);
        ref_hasher.update(chunk);
    }
    let (our_hasher, our_result) = our_hasher.finalize();
    let ref_result = ref_hasher.finalize();
    assert_eq!(our_result.as_ref(), ref_result.as_bytes());

    // Reuse the reset hasher for the second round
    let mut our_hasher = our_hasher;
    let mut ref_hasher = RefBlake3::new();

    for chunk in chunks {
        our_hasher.update(chunk);
        ref_hasher.update(chunk);
    }

    let (_, our_result_after_reset) = our_hasher.finalize();
    let ref_result_after_reset = ref_hasher.finalize();
    assert_eq!(our_result, our_result_after_reset);
    assert_eq!(
        our_result_after_reset.as_ref(),
        ref_result_after_reset.as_bytes()
    );
}

fn fuzz_chunked_vs_whole(chunks: &[Vec<u8>]) {
    let mut our_hasher = OurBlake3::default();
    let mut ref_hasher = RefBlake3::new();
    let mut all_data = Vec::new();

    for chunk in chunks {
        all_data.extend_from_slice(chunk);
        our_hasher.update(chunk);
    }

    let (_, our_final) = our_hasher.finalize();

    let ref_final = ref_hasher.update(&all_data).finalize();
    assert_eq!(our_final.as_ref(), ref_final.as_bytes());
}

fn fuzz_diff_hash(data: &[u8]) {
    let our_hash_result = OurBlake3::hash(&[data]);
    let mut ref_hasher = RefBlake3::new();
    assert_eq!(
        our_hash_result.as_ref(),
        ref_hasher.update(data).finalize().as_bytes()
    );
}

fn fuzz_digest_operations(data: &[u8]) {
    let hash_result = OurBlake3::hash(&[data]);
    let digest_from_hash = hash_result;

    let slice_ref: &[u8] = &digest_from_hash;
    assert_eq!(slice_ref.len(), 32);

    let mut mutable_digest = digest_from_hash;
    mutable_digest.zeroize();
    assert_eq!(mutable_digest.as_ref(), &[0u8; 32]);

    // Digests order as their bytes do.
    let other = OurBlake3::hash(&[hash_result.as_ref()]);
    for (a, b) in [(hash_result, other), (other, hash_result), (other, other)] {
        let expected = a.as_ref().cmp(b.as_ref());
        assert_eq!(a.cmp(&b), expected);
        assert_eq!(a.partial_cmp(&b), Some(expected));
    }

    // A random digest depends only on the generator's output.
    assert_eq!(
        Digest::random(FuzzRng::new(data.to_vec())),
        Digest::random(FuzzRng::new(data.to_vec()))
    );

    // An arbitrary digest is the BLAKE3 of the message of at most `MAX_ARBITRARY_MESSAGE` bytes
    // it reads after its length: drawing the same length and bytes from a second cursor and hashing them with the
    // reference must give the same digest, leave the same bytes unread, and run out of input
    // exactly when it does.
    let mut model = Unstructured::new(data);
    let expected = model
        .int_in_range(0..=MAX_ARBITRARY_MESSAGE)
        .and_then(|len| model.bytes(len))
        .map(|message| *RefBlake3::new().update(message).finalize().as_bytes());
    let mut u = Unstructured::new(data);
    match (Digest::arbitrary(&mut u), expected) {
        (Ok(drawn), Ok(expected)) => {
            assert_eq!(
                drawn.as_ref(),
                &expected,
                "{drawn} is not the message's digest"
            );
            assert_eq!(u.len(), model.len(), "the draw read another length");
        }
        (Err(arbitrary::Error::NotEnoughData), Err(arbitrary::Error::NotEnoughData)) => {}
        (drawn, expected) => panic!("{} bytes drew {drawn:?}, expected {expected:?}", data.len()),
    }
}

fn fuzz_encode_decode(data: &[u8]) {
    let mut hasher = OurBlake3::default();
    hasher.update(data);
    let (_, digest) = hasher.finalize();

    let encoded = digest.encode();
    assert_eq!(encoded.len(), 32); // DIGEST_LENGTH = 32
    assert_eq!(encoded, digest.as_ref());

    let decoded = Digest::decode(encoded).unwrap();
    assert_eq!(digest, decoded);
}

fn fuzz_clone_and_format(chunks: &[Vec<u8>]) {
    // Two independently-built hashers over the same input must agree.
    let mut original_hasher = OurBlake3::default();
    for chunk in chunks {
        original_hasher.update(chunk);
    }

    let mut second_hasher = OurBlake3::default();
    for chunk in chunks {
        second_hasher.update(chunk);
    }

    let (_, original_digest) = original_hasher.finalize();
    let (_, second_digest) = second_hasher.finalize();
    assert_eq!(original_digest, second_digest);

    let debug_str = format!("{original_digest:?}");
    let display_str = format!("{second_digest}");
    assert_eq!(debug_str, display_str);
    assert!(!debug_str.is_empty());
    assert_eq!(debug_str.len(), 64); // 32 bytes * 2 hex chars each
}

// Test From<Hash> implementation and Deref trait
fn fuzz_from_hash_and_deref(data: &[u8]) {
    // Test From<blake3::Hash> conversion
    let ref_hash = RefBlake3::new().update(data).finalize();
    let our_digest: Digest = ref_hash.into();

    // Deref exposes the digest as a byte slice.
    let slice: &[u8] = &our_digest;
    assert_eq!(slice.len(), 32);
    assert_eq!(slice, our_digest.as_ref());

    // Verify the conversion worked correctly
    let our_hash = OurBlake3::hash(&[data]);
    assert_eq!(our_digest.as_ref(), our_hash.as_ref());
}

// Hash a message of 127 to 191 KiB, around the 128 KiB from which `hash_across` splits a
// message across workers, cut into parts at `cuts` (a repeated cut leaves an empty part).
fn fuzz_hash_across<H: Hasher<Digest = Digest>>(seed: u64, extra_len: u16, cuts: &[u32]) {
    let len = 128 * 1024 - CHUNK_LEN + usize::from(extra_len);
    let mut message = vec![0; len];
    TestRng::new(seed).fill_bytes(&mut message);

    let mut bounds: Vec<usize> = cuts.iter().map(|&cut| cut as usize % (len + 1)).collect();
    bounds.extend([0, len]);
    bounds.sort_unstable();
    let parts: Vec<&[u8]> = bounds
        .windows(2)
        .map(|bound| &message[bound[0]..bound[1]])
        .collect();

    let our_result = H::hash_across(&parts, &*STRATEGY);
    let ref_result = RefBlake3::new().update(&message).finalize();
    assert_eq!(our_result.as_ref(), ref_result.as_bytes());
}

fuzz_target!(|op: Operation| {
    match op {
        Operation::BasicHashing(chunks) => fuzz_basic_hashing(&chunks),
        Operation::ResetFunctionality(chunks) => fuzz_reset_functionality(&chunks),
        Operation::ChunkedVsWhole(chunks) => fuzz_chunked_vs_whole(&chunks),
        Operation::DiffHash(data) => fuzz_diff_hash(&data),
        Operation::EncodeDecode(data) => fuzz_encode_decode(&data),
        Operation::CloneAndFormat(chunks) => fuzz_clone_and_format(&chunks),
        Operation::DigestOperations(data) => fuzz_digest_operations(&data),
        Operation::FromHashAndDeref(data) => fuzz_from_hash_and_deref(&data),
        Operation::HasherPlan(plan) => plan.run(),
        Operation::HashAcross {
            seed,
            extra_len,
            cuts,
        } => fuzz_hash_across::<OurBlake3>(seed, extra_len, &cuts),
        Operation::SimdCheck(check) => check.run::<32>(&*STRATEGY),
        Operation::SimdHashAcross {
            seed,
            extra_len,
            cuts,
        } => fuzz_hash_across::<commonware_cryptography_blake3::Blake3>(seed, extra_len, &cuts.0),
    }
});
