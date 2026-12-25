#![no_main]

//! Differential fuzzing of `commonware-cryptography-sha2` against the `sha2` crate: SHA-256 and
//! SHA-512 one-shot, multipart, paired and batched hashing (with overlapping inputs), the
//! incremental hashers with repeated finalization and `finalize_many`, the public block
//! compressors on every emulated SIMD profile and on the dispatched native one, and the crate's
//! `Hasher` implementations against those of `commonware-cryptography`.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography_fuzz::hasher::{Check, Differential};
use commonware_cryptography_sha2::{sha256, sha512};
use commonware_parallel::{Rayon, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_simd::{
    Neon, Operation, Simd, X86V4C, dispatch,
    emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C},
};
use commonware_utils::{FuzzRng, NZUsize, TestRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use sha2::{
    Digest as _, Sha256, Sha512,
    block_api::{compress256, compress512},
};
use std::sync::LazyLock;

const MAX_INPUT_BYTES: usize = 512;
const STREAM_BYTES: usize = 1024;
const BLOCK_256: usize = 64;
const BLOCK_512: usize = 128;
/// Long messages span several blocks of either digest.
const MAX_BLOCKS: usize = 24;
/// Batched messages and `finalize_many` suffixes stay short.
const BATCH_BLOCKS: usize = 4;
const SUFFIX_BLOCKS: usize = 2;
const MAX_PARTS: usize = 8;
const MAX_SHORT_PART: usize = 40;
const MAX_RUNS: usize = 4;
/// Past the sixteen SHA-256 lanes and the eight SHA-512 lanes of one group.
const MAX_RUN: usize = 20;
const MAX_BATCH: usize = 64;
/// Inputs of a batch start anywhere in this many bytes of one shared buffer.
const SPREAD: usize = 64;
const MAX_UPDATES: usize = 6;
const MAX_SUFFIXES: usize = 12;
/// SHA-512 packs parts into its last two blocks while the delimiter and length still fit.
const SHA512_GATHER: usize = 2 * BLOCK_512 - 17;
const SHA512_ONE_BLOCK: usize = BLOCK_512 - 17;
/// Merkle and QMDB fields that SHA-256 `hash_parts` packs directly.
const POSITION: usize = 8;
const SHORT_POSITION: usize = 4;
const DIGEST: usize = 32;
const OPERATION: usize = 56;
const UPDATE: usize = 65;
const ORDERED_UPDATE: usize = 97;

/// The sha2 crate's hashers, each checked against the `sha2`-backed one of
/// `commonware-cryptography`.
type Sha256Scheme =
    Differential<commonware_cryptography_sha2::Sha256, commonware_cryptography::Sha256>;
type Sha512Scheme =
    Differential<commonware_cryptography_sha2::Sha512, commonware_cryptography::Sha512>;

/// A four-worker explorer that takes every split a hasher offers it. It is built once and reused
/// across invocations because starting a thread pool is expensive.
static STRATEGY: LazyLock<Explorer> =
    LazyLock::new(|| Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap()));

#[derive(Clone, Copy, Debug)]
enum Backend {
    Scalar,
    X86V3,
    X86V4C,
    ArmV9,
    Neon,
    Native,
}

#[derive(Debug)]
enum Scenario {
    Sha256Hash {
        len: usize,
    },
    Sha256Parts {
        lens: Vec<usize>,
    },
    Sha256PairParts {
        left: Vec<usize>,
        right: Vec<usize>,
    },
    Sha256Many {
        lens: Vec<usize>,
    },
    Sha256Stream {
        updates: Vec<usize>,
    },
    Sha256Compress {
        backend: Backend,
    },
    Sha512Hash {
        len: usize,
    },
    Sha512Parts {
        lens: Vec<usize>,
    },
    Sha512PairParts {
        left: Vec<usize>,
        right: Vec<usize>,
    },
    Sha512Many {
        lens: Vec<usize>,
    },
    /// Incremental hashing, then `finalize_many` over suffixes of the stream so far.
    Sha512Stream {
        updates: Vec<usize>,
        suffixes: Vec<usize>,
    },
    Sha512Compress {
        backend: Backend,
    },
    /// The sha2 crate's SHA-256 `Hasher`.
    Sha256Scheme(Check<Sha256Scheme>),
    /// The sha2 crate's SHA-512 `Hasher`.
    Sha512Scheme(Check<Sha512Scheme>),
}

#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
    seed: u64,
}

/// Lengths of at most `max_blocks` blocks around the block boundaries and padding layouts of a
/// digest with `block`-byte blocks.
fn message_len(
    u: &mut Unstructured<'_>,
    block: usize,
    max_blocks: usize,
) -> arbitrary::Result<usize> {
    Ok(match u.int_in_range(0..=3u8)? {
        0 => u.int_in_range(0..=2 * block)?,
        1 => block * u.int_in_range(1..=max_blocks)?,
        2 => block * u.int_in_range(1..=max_blocks)? - u.int_in_range(1..=block / 4)?,
        _ => u.int_in_range(0..=max_blocks * block)?,
    })
}

/// Cuts `total` bytes into at most `max` parts, some of them empty.
fn split(u: &mut Unstructured<'_>, total: usize, max: usize) -> arbitrary::Result<Vec<usize>> {
    let parts = u.int_in_range(1..=max)?;
    let mut cuts = Vec::with_capacity(parts + 1);
    cuts.push(0);
    for _ in 1..parts {
        cuts.push(u.int_in_range(0..=total)?);
    }
    cuts.push(total);
    cuts.sort_unstable();
    Ok(cuts.windows(2).map(|cut| cut[1] - cut[0]).collect())
}

fn short_parts(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<usize>> {
    (0..u.int_in_range(0..=MAX_PARTS)?)
        .map(|_| u.int_in_range(0..=MAX_SHORT_PART))
        .collect()
}

fn sha256_parts(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<usize>> {
    Ok(match u.int_in_range(0..=9u8)? {
        0 => vec![message_len(u, BLOCK_256, MAX_BLOCKS)?],
        1 => vec![SHORT_POSITION, DIGEST],
        2 => vec![POSITION, DIGEST],
        3 => vec![POSITION, UPDATE],
        4 => vec![POSITION, ORDERED_UPDATE],
        5 => vec![POSITION, u.int_in_range(OPERATION..=4 * BLOCK_256)?],
        6 => vec![DIGEST, DIGEST],
        7 => vec![POSITION, DIGEST, DIGEST],
        8 => short_parts(u)?,
        _ => {
            let total = message_len(u, BLOCK_256, MAX_BLOCKS)?;
            split(u, total, MAX_PARTS)?
        }
    })
}

fn sha512_parts(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<usize>> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => vec![message_len(u, BLOCK_512, MAX_BLOCKS)?],
        1 => {
            let total = u.int_in_range(0..=SHA512_ONE_BLOCK)?;
            split(u, total, MAX_PARTS)?
        }
        2 => {
            let total = u.int_in_range(SHA512_ONE_BLOCK + 1..=SHA512_GATHER)?;
            split(u, total, MAX_PARTS)?
        }
        3 => short_parts(u)?,
        _ => {
            let total = message_len(u, BLOCK_512, MAX_BLOCKS)?;
            split(u, total, MAX_PARTS)?
        }
    })
}

/// Runs of equal-length messages, the grouping both batch APIs look for.
fn batch_lens(u: &mut Unstructured<'_>, block: usize) -> arbitrary::Result<Vec<usize>> {
    let mut lens = Vec::new();
    for _ in 0..u.int_in_range(0..=MAX_RUNS)? {
        let len = message_len(u, block, BATCH_BLOCKS)?;
        for _ in 0..u.int_in_range(1..=MAX_RUN)? {
            if lens.len() == MAX_BATCH {
                return Ok(lens);
            }
            lens.push(len);
        }
    }
    Ok(lens)
}

fn updates(u: &mut Unstructured<'_>, block: usize) -> arbitrary::Result<Vec<usize>> {
    let aligned = u.arbitrary::<bool>()?;
    (0..u.int_in_range(1..=MAX_UPDATES)?)
        .map(|_| {
            let len = match u.int_in_range(0..=2u8)? {
                0 => u.int_in_range(0..=block)?,
                1 => block * u.int_in_range(1..=4)?,
                _ => message_len(u, block, MAX_BLOCKS)?,
            };
            // Block-aligned prefixes take the batched path of `finalize_many`.
            Ok(if aligned { len - len % block } else { len })
        })
        .collect()
}

fn backend(u: &mut Unstructured<'_>) -> arbitrary::Result<Backend> {
    Ok(match u.int_in_range(0..=5u8)? {
        0 => Backend::Scalar,
        1 => Backend::X86V3,
        2 => Backend::X86V4C,
        3 => Backend::ArmV9,
        4 => Backend::Neon,
        _ => Backend::Native,
    })
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len().min(MAX_INPUT_BYTES))?.to_vec();
        let mut stream = raw.clone();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(raw).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        let u = &mut u;
        let scenario = match u.int_in_range(0..=13u8)? {
            0 => Scenario::Sha256Hash {
                len: message_len(u, BLOCK_256, MAX_BLOCKS)?,
            },
            1 => Scenario::Sha256Parts {
                lens: sha256_parts(u)?,
            },
            2 => {
                let (left, right) = match u.int_in_range(0..=2u8)? {
                    0 => (vec![DIGEST, DIGEST], vec![DIGEST, DIGEST]),
                    1 => (
                        vec![POSITION, DIGEST, DIGEST],
                        vec![POSITION, DIGEST, DIGEST],
                    ),
                    _ => (sha256_parts(u)?, sha256_parts(u)?),
                };
                Scenario::Sha256PairParts { left, right }
            }
            3 => Scenario::Sha256Many {
                lens: batch_lens(u, BLOCK_256)?,
            },
            4 => Scenario::Sha256Stream {
                updates: updates(u, BLOCK_256)?,
            },
            5 => Scenario::Sha256Compress {
                backend: backend(u)?,
            },
            6 => Scenario::Sha512Hash {
                len: message_len(u, BLOCK_512, MAX_BLOCKS)?,
            },
            7 => Scenario::Sha512Parts {
                lens: sha512_parts(u)?,
            },
            8 => {
                let (left, right) = if u.arbitrary()? {
                    // Equal gathered lengths share one compression pass.
                    let total = u.int_in_range(0..=SHA512_GATHER)?;
                    (split(u, total, MAX_PARTS)?, split(u, total, MAX_PARTS)?)
                } else {
                    (sha512_parts(u)?, sha512_parts(u)?)
                };
                Scenario::Sha512PairParts { left, right }
            }
            9 => Scenario::Sha512Many {
                lens: batch_lens(u, BLOCK_512)?,
            },
            10 => Scenario::Sha512Stream {
                updates: updates(u, BLOCK_512)?,
                suffixes: {
                    let len = message_len(u, BLOCK_512, SUFFIX_BLOCKS)?;
                    let count = u.int_in_range(0..=MAX_SUFFIXES)?;
                    let mut lens = vec![len; count];
                    // A suffix of another length starts a new group.
                    if count > 0 && u.arbitrary()? {
                        let at = u.int_in_range(0..=count - 1)?;
                        lens[at] = u.int_in_range(0..=2 * BLOCK_512)?;
                    }
                    lens
                },
            },
            11 => Scenario::Sha512Compress {
                backend: backend(u)?,
            },
            12 => Scenario::Sha256Scheme(u.arbitrary()?),
            _ => Scenario::Sha512Scheme(u.arbitrary()?),
        };
        Ok(Self {
            scenario,
            seed: u.arbitrary()?,
        })
    }
}

fn random(rng: &mut TestRng, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    rng.fill_bytes(&mut bytes);
    bytes
}

fn random_parts(rng: &mut TestRng, lens: &[usize]) -> Vec<Vec<u8>> {
    lens.iter().map(|&len| random(rng, len)).collect()
}

fn slices(parts: &[Vec<u8>]) -> Vec<&[u8]> {
    parts.iter().map(Vec::as_slice).collect()
}

fn digest_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn digest_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Inputs that start at random offsets of one shared buffer, so neighbors may overlap.
fn overlapping<'a>(rng: &mut TestRng, buffer: &'a [u8], lens: &[usize]) -> Vec<&'a [u8]> {
    lens.iter()
        .map(|&len| {
            let start = rng.next_u32() as usize % (buffer.len() - len + 1);
            &buffer[start..start + len]
        })
        .collect()
}

fn check_many<const N: usize>(
    rng: &mut TestRng,
    lens: &[usize],
    hash_many: fn(&[&[u8]], &mut [[u8; N]]),
    digest: fn(&[&[u8]]) -> [u8; N],
) {
    let longest = lens.iter().copied().max().unwrap_or(0);
    let buffer = random(rng, longest + SPREAD);
    let inputs = overlapping(rng, &buffer, lens);
    let mut out = vec![[0u8; N]; inputs.len()];
    rng.fill_bytes(out.as_flattened_mut());
    hash_many(&inputs, &mut out);
    for (index, (input, digest_bytes)) in inputs.iter().zip(&out).enumerate() {
        assert_eq!(
            digest_bytes,
            &digest(&[input]),
            "message {index} of a batch"
        );
    }
}

fn check_sha256_stream(rng: &mut TestRng, updates: &[usize]) {
    let mut hasher = sha256::Hasher::default();
    let mut reference = Sha256::new();
    let mut first = None;
    for &len in updates {
        let data = random(rng, len);
        hasher.update(&data);
        reference.update(&data);
        // Finalizing leaves the hasher open for more input.
        assert_eq!(
            hasher.finalize(),
            <[u8; 32]>::from(reference.clone().finalize())
        );
        first.get_or_insert(data);
    }
    hasher.reset();
    let first = first.expect("at least one update");
    hasher.update(&first);
    assert_eq!(
        hasher.finalize(),
        digest_256(&[&first]),
        "a reset hasher starts a new message"
    );
}

fn check_sha512_stream(rng: &mut TestRng, updates: &[usize], suffixes: &[usize]) {
    let mut hasher = sha512::Hasher::default();
    let mut reference = Sha512::new();
    for &len in updates {
        let data = random(rng, len);
        hasher.update(&data);
        reference.update(&data);
        assert_eq!(
            hasher.finalize(),
            <[u8; 64]>::from(reference.clone().finalize())
        );
    }

    // Every suffix continues the same prefix.
    let longest = suffixes.iter().copied().max().unwrap_or(0);
    let buffer = random(rng, longest + SPREAD);
    let suffixes = overlapping(rng, &buffer, suffixes);
    let mut out = vec![[0u8; 64]; suffixes.len()];
    rng.fill_bytes(out.as_flattened_mut());
    hasher.finalize_many(&suffixes, &mut out);
    for (index, (suffix, digest)) in suffixes.iter().zip(&out).enumerate() {
        let expected: [u8; 64] = reference.clone().chain_update(suffix).finalize().into();
        assert_eq!(digest, &expected, "suffix {index}");
    }
    assert_eq!(
        hasher.finalize(),
        <[u8; 64]>::from(reference.finalize()),
        "finalize_many must not change the prefix"
    );

    hasher.reset();
    assert_eq!(
        hasher.finalize(),
        digest_512(&[]),
        "a reset hasher holds an empty message"
    );
}

/// Random chaining states and blocks for `count` independent messages.
fn states_and_blocks<const W: usize, const B: usize, T: Copy>(
    rng: &mut TestRng,
    count: usize,
    word: impl Fn(&mut TestRng) -> T,
) -> (Vec<[T; W]>, Vec<[u8; B]>) {
    let states = (0..count)
        .map(|_| core::array::from_fn(|_| word(rng)))
        .collect();
    let mut blocks = vec![[0u8; B]; count];
    rng.fill_bytes(blocks.as_flattened_mut());
    (states, blocks)
}

fn block_words_256(block: &[u8; BLOCK_256]) -> [u32; 16] {
    core::array::from_fn(|i| u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap()))
}

fn expected_256(states: &[[u32; 8]], blocks: &[[u8; BLOCK_256]]) -> Vec<[u32; 8]> {
    states
        .iter()
        .zip(blocks)
        .map(|(state, block)| {
            let mut state = *state;
            compress256(&mut state, core::slice::from_ref(block));
            state
        })
        .collect()
}

/// `compress_many` or `compress_many_x86_v4c`: vector `i` holds word `i` of every message.
fn check_lanes_256<S: Simd>(
    simd: S,
    rng: &mut TestRng,
    compress: impl Fn(S, &[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
) {
    let lanes = S::U32_LANES;
    let (states, blocks) = states_and_blocks::<8, BLOCK_256, _>(rng, lanes, |rng| rng.next_u32());
    let words: Vec<[u32; 16]> = blocks.iter().map(block_words_256).collect();
    let column = |rows: &dyn Fn(usize) -> u32| (0..lanes).map(rows).collect::<Vec<u32>>();
    let state = core::array::from_fn(|w| simd.u32_load(&column(&|lane| states[lane][w])));
    let block = core::array::from_fn(|w| simd.u32_load(&column(&|lane| words[lane][w])));
    let out = compress(simd, &state, block);
    let expected = expected_256(&states, &blocks);
    for (w, vector) in out.iter().enumerate() {
        let mut got = vec![0u32; lanes];
        simd.u32_store(*vector, &mut got);
        for (lane, value) in got.into_iter().enumerate() {
            assert_eq!(value, expected[lane][w], "word {w} of lane {lane}");
        }
    }
}

/// `compress_neon` or `compress_sha_ni`: each stream holds its words in digest order.
fn check_streams_256<S: Simd, const L: usize>(
    simd: S,
    rng: &mut TestRng,
    compress: impl Fn(S, &[[S::U32x4; 2]; L], [[S::U32x4; 4]; L]) -> [[S::U32x4; 2]; L],
) {
    let (states, blocks) = states_and_blocks::<8, BLOCK_256, _>(rng, L, |rng| rng.next_u32());
    let state = core::array::from_fn(|s| {
        core::array::from_fn(|half| simd.u32x4_load(&states[s][4 * half..4 * half + 4]))
    });
    let block = core::array::from_fn(|s| {
        let words = block_words_256(&blocks[s]);
        core::array::from_fn(|quarter| simd.u32x4_load(&words[4 * quarter..4 * quarter + 4]))
    });
    let out = compress(simd, &state, block);
    for (s, (halves, expected)) in out.iter().zip(expected_256(&states, &blocks)).enumerate() {
        let mut got = [0u32; 8];
        simd.u32x4_store(halves[0], &mut got[..4]);
        simd.u32x4_store(halves[1], &mut got[4..]);
        assert_eq!(got, expected, "stream {s}");
    }
}

/// Every public SHA-256 compressor that the execution profile supports.
struct Compress256(u64);

impl<S: Simd> Operation<S> for Compress256 {
    type Output = ();

    fn portable(self, simd: S) {
        check_lanes_256(simd, &mut TestRng::new(self.0), sha256::compress_many);
    }

    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let rng = &mut TestRng::new(self.0);
        check_lanes_256(simd, rng, sha256::compress_many);
        check_lanes_256(simd, rng, sha256::compress_many_x86_v4c);
        check_streams_256::<S, 1>(simd, rng, sha256::compress_sha_ni);
        check_streams_256::<S, 2>(simd, rng, sha256::compress_sha_ni);
    }

    fn neon(self, simd: S)
    where
        S: Neon,
    {
        let rng = &mut TestRng::new(self.0);
        check_lanes_256(simd, rng, sha256::compress_many);
        check_streams_256::<S, 1>(simd, rng, sha256::compress_neon);
        check_streams_256::<S, 2>(simd, rng, sha256::compress_neon);
        check_streams_256::<S, 4>(simd, rng, sha256::compress_neon);
    }
}

/// `sha512::compress_many`: vector `i` holds word `i` of every message.
struct Compress512(u64);

impl<S: Simd> Operation<S> for Compress512 {
    type Output = ();

    fn portable(self, simd: S) {
        let rng = &mut TestRng::new(self.0);
        let lanes = S::U64_LANES;
        let (states, blocks) =
            states_and_blocks::<8, BLOCK_512, _>(rng, lanes, |rng| rng.next_u64());
        let words: Vec<[u64; 16]> = blocks
            .iter()
            .map(|block| {
                core::array::from_fn(|i| {
                    u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap())
                })
            })
            .collect();
        let column = |rows: &dyn Fn(usize) -> u64| (0..lanes).map(rows).collect::<Vec<u64>>();
        let state = core::array::from_fn(|w| simd.u64_load(&column(&|lane| states[lane][w])));
        let block = core::array::from_fn(|w| simd.u64_load(&column(&|lane| words[lane][w])));
        let out = sha512::compress_many(simd, &state, block);
        let mut got = vec![[0u64; 8]; lanes];
        for (w, vector) in out.iter().enumerate() {
            let mut column = vec![0u64; lanes];
            simd.u64_store(*vector, &mut column);
            for (lane, value) in column.into_iter().enumerate() {
                got[lane][w] = value;
            }
        }
        for (lane, (state, block)) in states.iter().zip(&blocks).enumerate() {
            let mut expected = *state;
            compress512(&mut expected, core::slice::from_ref(block));
            assert_eq!(got[lane], expected, "lane {lane}");
        }
    }
}

/// Runs an operation on an emulated profile or on the profile that dispatch selects.
macro_rules! run {
    ($backend:expr, $operation:expr) => {
        match $backend {
            Backend::Scalar => EmulatedScalar.execute($operation),
            Backend::X86V3 => EmulatedX86V3.execute($operation),
            Backend::X86V4C => EmulatedX86V4C.execute($operation),
            Backend::ArmV9 => EmulatedArmV9.execute($operation),
            Backend::Neon => EmulatedNeon.execute($operation),
            Backend::Native => dispatch($operation),
        }
    };
}

fn fuzz(input: FuzzInput) {
    let rng = &mut TestRng::new(input.seed);
    match input.scenario {
        Scenario::Sha256Hash { len } => {
            let message = random(rng, len);
            assert_eq!(sha256::hash(&message), digest_256(&[&message]));
        }
        Scenario::Sha256Parts { lens } => {
            let parts = random_parts(rng, &lens);
            assert_eq!(
                sha256::hash_parts(&slices(&parts)),
                digest_256(&slices(&parts)),
                "hash_parts must hash the concatenation"
            );
        }
        Scenario::Sha256PairParts { left, right } => {
            let left = random_parts(rng, &left);
            let right = random_parts(rng, &right);
            let (a, b) = sha256::hash_pair_parts(&slices(&left), &slices(&right));
            assert_eq!(a, digest_256(&slices(&left)), "left message");
            assert_eq!(b, digest_256(&slices(&right)), "right message");
        }
        Scenario::Sha256Many { lens } => check_many(
            rng,
            &lens,
            |inputs, out| sha256::hash_many(inputs, out),
            digest_256,
        ),
        Scenario::Sha256Stream { updates } => check_sha256_stream(rng, &updates),
        Scenario::Sha256Compress { backend } => run!(backend, Compress256(input.seed)),
        Scenario::Sha512Hash { len } => {
            let message = random(rng, len);
            assert_eq!(sha512::hash(&message), digest_512(&[&message]));
        }
        Scenario::Sha512Parts { lens } => {
            let parts = random_parts(rng, &lens);
            assert_eq!(
                sha512::hash_parts(&slices(&parts)),
                digest_512(&slices(&parts)),
                "hash_parts must hash the concatenation"
            );
        }
        Scenario::Sha512PairParts { left, right } => {
            let left = random_parts(rng, &left);
            let right = random_parts(rng, &right);
            let (a, b) = sha512::hash_pair_parts(&slices(&left), &slices(&right));
            assert_eq!(a, digest_512(&slices(&left)), "left message");
            assert_eq!(b, digest_512(&slices(&right)), "right message");
        }
        Scenario::Sha512Many { lens } => check_many(
            rng,
            &lens,
            |inputs, out| sha512::hash_many(inputs, out),
            digest_512,
        ),
        Scenario::Sha512Stream { updates, suffixes } => {
            check_sha512_stream(rng, &updates, &suffixes)
        }
        Scenario::Sha512Compress { backend } => run!(backend, Compress512(input.seed)),
        Scenario::Sha256Scheme(check) => check.run::<32>(&*STRATEGY),
        Scenario::Sha512Scheme(check) => check.run::<64>(&*STRATEGY),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
