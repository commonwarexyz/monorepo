#![no_main]

//! Differential fuzzing of `commonware-cryptography-blake3` against the `blake3` crate: one-shot,
//! multipart and paired hashing, keyed hashing and key derivation, the batched APIs, hash chains,
//! the incremental hasher with extendable output and seeking, the subtree primitives at low and
//! high offsets, the digest type, and `KeyedBlocks` (whole blocks and digest prefixes) on every
//! emulated SIMD profile and on the dispatched native one.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography_blake3::{
    self as ours, BLOCK_LEN, CHUNK_LEN, KEY_LEN, KeyedBlocks, OUT_LEN,
    hazmat::{self, HasherExt as _},
};
use commonware_simd::{
    Operation, Simd, dispatch,
    emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C},
};
use commonware_utils::{FuzzRng, TestRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::io::{Read as _, Seek as _, SeekFrom};
use zeroize::Zeroize as _;

const MAX_INPUT_BYTES: usize = 512;
const STREAM_BYTES: usize = 1024;
/// Long enough for several 32-chunk batches and multi-level parent reductions.
const MAX_CHUNKS: usize = 80;
/// Whole trees of these sizes, in chunks: subtrees for the widest tree kernels, roots of exactly 8
/// and 16 chunks, and subtrees of more than one 512-chunk tile. One-shot scenarios alone draw
/// them, so incremental scenarios stay fast.
const WHOLE_TREES: [usize; 7] = [128, 256, 512, 8, 16, 1024, 2048];
/// A one-shot hash merges whole subtrees of this many chunks only in longer messages.
const HUGE_TREE: usize = 32768;
/// About one `Hash` input in this many hashes a tree of `HUGE_TREE` chunks, because each costs two
/// 32 MiB hashes.
const HUGE_ODDS: u64 = 256;
const MAX_PARTS: usize = 8;
const MAX_SHORT_PART: usize = 32;
const MAX_PAIR_PARTS: usize = 4;
const MAX_RUNS: usize = 4;
/// Up to and past the 64 messages that one equal-length group of `hash_many` takes.
const MAX_RUN: usize = 70;
const MAX_BATCH: usize = 96;
const MAX_BATCH_BYTES: usize = 64 * CHUNK_LEN;
const MAX_EXTRA: usize = 8;
const MAX_CHAINS: usize = 20;
const MAX_CHAIN_STEPS: u32 = 8;
const MAX_CONTEXT: usize = 24;
const MAX_UPDATES: usize = 6;
const MAX_READS: usize = 3;
const MAX_READ: usize = 300;
/// One read this long passes through the 32-, 16-, 8- and 4-block output loops.
const MAX_LONG_READ: usize = 64 * BLOCK_LEN;
const MAX_SEEK: i64 = 200;
const KEYED_BLOCK_CALLS: usize = 2;
/// Merkle node fields that `hash_parts` and `hash_pair_parts` pack directly.
const POSITION: usize = 8;
const SHORT_POSITION: usize = 4;
const DIGEST: usize = 32;
const PAIR: usize = 2 * DIGEST;
const FOUR_CHUNKS: usize = 4 * CHUNK_LEN;
/// Past the eight four-chunk messages of the widest batch kernel.
const MAX_FOUR_CHUNK_RUN: usize = 10;
/// Subtrees at high offsets span at most `2^MAX_OFFSET_LOG2` chunks.
const MAX_OFFSET_LOG2: u32 = 6;
/// The largest chunk counter whose byte offset fits in a u64.
const MAX_CHUNK_COUNTER: u64 = u64::MAX / CHUNK_LEN as u64;
const HIGH_WORD: u32 = 32;
/// A hash chain hashes a 16-byte prefix, a 32-byte address and a 16-byte value.
const CHAIN_PREFIX: usize = 16;
const CHAIN_VALUE: usize = 16;
const ADDRESS: usize = 32;
const STEP_OFFSET: usize = 28;

#[derive(Clone, Debug)]
enum Mode {
    Hash,
    Keyed([u8; KEY_LEN]),
    DeriveKey(String),
}

#[derive(Clone, Copy, Debug)]
enum Backend {
    Scalar,
    X86V3,
    X86V4C,
    ArmV9,
    Neon,
    Native,
}

/// Suffix words per message and register groups of a `KeyedBlocks`. With at most eight suffix
/// words, the first round's column steps depend only on the keys. Each layout also checks one of
/// the digest prefixes WOTS+C takes (4, 6 or 8 words), so every profile builds one prefix kernel
/// per layout.
#[derive(Clone, Copy, Debug)]
enum Layout {
    Eight,
    EightTwoGroups,
    NineTwoGroups,
    Sixteen,
}

#[derive(Debug)]
enum Scenario {
    /// `hash` of one message.
    Hash { len: usize },
    /// `hash_parts` of a message in parts.
    Parts { lens: Vec<usize> },
    /// `hash_pair_parts` of two messages in parts.
    PairParts { left: Vec<usize>, right: Vec<usize> },
    /// `keyed_hash`, the keyed hasher, and tag comparison with bit `flip` of the tag flipped.
    Keyed {
        key: [u8; KEY_LEN],
        len: usize,
        flip: u8,
    },
    /// `derive_key` and the key-derivation hasher.
    DeriveKey { context: String, len: usize },
    /// `hash_many` over runs of messages.
    Many { lens: Vec<usize> },
    /// `hash_many_equal` over the first `len` bytes of each input.
    ManyEqual { len: usize, extra: Vec<usize> },
    /// `hash_many_packed_32`.
    Packed32 { count: usize },
    /// `hash_pairs`.
    Pairs { count: usize },
    /// `hash_chains`.
    Chains {
        count: usize,
        start_step: u32,
        steps: u32,
    },
    /// The incremental hasher, its reader and `reset`.
    Stream {
        mode: Mode,
        updates: Vec<usize>,
        position: u64,
        reads: Vec<usize>,
        seek: i64,
    },
    /// A message split into a left and a right subtree and merged again. An offset hasher takes the
    /// right subtree in two updates cut at `cut`.
    Subtree { mode: Mode, len: usize, cut: usize },
    /// One subtree at chunk counter `counter`, in one call and in two updates cut at `cut`.
    OffsetSubtree {
        mode: Mode,
        counter: u64,
        len: usize,
        cut: usize,
    },
    /// Keyed hashes of zero-prefixed blocks for each lane of a SIMD profile.
    KeyedBlocks { backend: Backend, layout: Layout },
}

#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
    seed: u64,
}

/// Lengths around the one-block, one-chunk and multi-chunk kernel boundaries.
fn message_len(u: &mut Unstructured<'_>) -> arbitrary::Result<usize> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => u.int_in_range(0..=2 * BLOCK_LEN)?,
        1 => BLOCK_LEN * u.int_in_range(1..=CHUNK_LEN / BLOCK_LEN)?,
        2 => u.int_in_range(0..=CHUNK_LEN)?,
        3 => {
            let chunks = u.int_in_range(1..=MAX_CHUNKS)?;
            CHUNK_LEN * chunks
                + match u.int_in_range(0..=2u8)? {
                    0 => 0,
                    1 => 1,
                    _ => u.int_in_range(0..=CHUNK_LEN - 1)?,
                }
        }
        _ => u.int_in_range(0..=MAX_CHUNKS * CHUNK_LEN)?,
    })
}

/// One-shot lengths, including whole trees with an optional partial chunk after them.
fn one_shot_len(u: &mut Unstructured<'_>) -> arbitrary::Result<usize> {
    if u.int_in_range(0..=4u8)? != 0 {
        return message_len(u);
    }
    let chunks = *u.choose(&WHOLE_TREES)?;
    tree_len(u, chunks)
}

/// A whole tree of `chunks` chunks with an optional partial chunk after it.
fn tree_len(u: &mut Unstructured<'_>, chunks: usize) -> arbitrary::Result<usize> {
    Ok(CHUNK_LEN * chunks
        + match u.int_in_range(0..=2u8)? {
            0 => 0,
            1 => 1,
            _ => u.int_in_range(0..=CHUNK_LEN - 1)?,
        })
}

/// Whether an input hashes a tree of `HUGE_TREE` chunks. The choice hashes all of the input's
/// bytes (FNV-1a), so a mutant of such an input repeats it only by chance and the cost stays rare
/// while the fuzzer mutates it.
fn huge(input: &[u8]) -> bool {
    let hash = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    hash % HUGE_ODDS == 0
}

/// A nonzero chunk counter that a subtree of `2^log2` chunks may start at, leaving room for the
/// whole subtree below `MAX_CHUNK_COUNTER`.
fn aligned_counter(u: &mut Unstructured<'_>, log2: u32) -> arbitrary::Result<u64> {
    let unit = 1u64 << log2;
    Ok(match u.int_in_range(0..=2u8)? {
        // The low counter word of the last chunk is u32::MAX.
        0 => (1u64 << HIGH_WORD) - unit,
        // The high counter word is nonzero.
        1 => u.int_in_range(1..=MAX_CHUNK_COUNTER >> HIGH_WORD)? << HIGH_WORD,
        _ => u.int_in_range(1..=MAX_CHUNK_COUNTER / unit - 1)? * unit,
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

fn parts_shape(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<usize>> {
    Ok(match u.int_in_range(0..=6u8)? {
        0 => vec![message_len(u)?],
        1 => vec![POSITION, DIGEST, DIGEST],
        2 => vec![DIGEST, DIGEST],
        3 => vec![POSITION, DIGEST],
        4 => vec![SHORT_POSITION, DIGEST],
        5 => {
            let count = u.int_in_range(0..=MAX_PARTS)?;
            (0..count)
                .map(|_| u.int_in_range(0..=MAX_SHORT_PART))
                .collect::<arbitrary::Result<_>>()?
        }
        _ => {
            let total = message_len(u)?;
            split(u, total, MAX_PARTS)?
        }
    })
}

fn pair_shapes(u: &mut Unstructured<'_>) -> arbitrary::Result<(Vec<usize>, Vec<usize>)> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => (vec![DIGEST, DIGEST], vec![DIGEST, DIGEST]),
        1 => (
            vec![POSITION, DIGEST, DIGEST],
            vec![POSITION, DIGEST, DIGEST],
        ),
        2 => {
            let left = u.int_in_range(0..=BLOCK_LEN)?;
            let right = u.int_in_range(0..=BLOCK_LEN)?;
            (
                split(u, left, MAX_PAIR_PARTS)?,
                split(u, right, MAX_PAIR_PARTS)?,
            )
        }
        3 => {
            let left = u.int_in_range(BLOCK_LEN + 1..=2 * BLOCK_LEN)?;
            let right = u.int_in_range(BLOCK_LEN + 1..=2 * BLOCK_LEN)?;
            (
                split(u, left, MAX_PAIR_PARTS)?,
                split(u, right, MAX_PAIR_PARTS)?,
            )
        }
        _ => (parts_shape(u)?, parts_shape(u)?),
    })
}

fn mode(u: &mut Unstructured<'_>) -> arbitrary::Result<Mode> {
    Ok(match u.int_in_range(0..=2u8)? {
        0 => Mode::Hash,
        1 => Mode::Keyed(u.arbitrary()?),
        _ => Mode::DeriveKey(context(u)?),
    })
}

fn context(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let len = u.int_in_range(0..=MAX_CONTEXT)?;
    (0..len)
        .map(|_| Ok(char::from(u.int_in_range(b' '..=b'~')?)))
        .collect()
}

/// Runs of equal-length messages: full blocks, four-chunk messages, one-chunk groups and others.
fn batch_lens(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<usize>> {
    let mut lens = Vec::new();
    let mut bytes = 0;
    for _ in 0..u.int_in_range(1..=MAX_RUNS)? {
        let (len, count) = match u.int_in_range(0..=3u8)? {
            0 => (BLOCK_LEN, u.int_in_range(1..=MAX_RUN)?),
            1 => (FOUR_CHUNKS, u.int_in_range(1..=MAX_FOUR_CHUNK_RUN)?),
            2 => (u.int_in_range(0..=CHUNK_LEN)?, u.int_in_range(1..=MAX_RUN)?),
            _ => (u.int_in_range(0..=2 * CHUNK_LEN)?, u.int_in_range(1..=4)?),
        };
        for _ in 0..count {
            if lens.len() == MAX_BATCH || bytes + len > MAX_BATCH_BYTES {
                return Ok(lens);
            }
            lens.push(len);
            bytes += len;
        }
    }
    Ok(lens)
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The whole input, also the bytes past `MAX_INPUT_BYTES` that the scenario ignores.
        let huge = huge(u.peek_bytes(u.len()).unwrap_or_default());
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
            0 => Scenario::Hash {
                len: if huge {
                    tree_len(u, HUGE_TREE)?
                } else {
                    one_shot_len(u)?
                },
            },
            1 => Scenario::Parts {
                lens: parts_shape(u)?,
            },
            2 => {
                let (left, right) = pair_shapes(u)?;
                Scenario::PairParts { left, right }
            }
            3 => Scenario::Keyed {
                key: u.arbitrary()?,
                len: one_shot_len(u)?,
                flip: u.arbitrary()?,
            },
            4 => Scenario::DeriveKey {
                context: context(u)?,
                len: one_shot_len(u)?,
            },
            5 => Scenario::Many {
                lens: batch_lens(u)?,
            },
            6 => {
                let count = u.int_in_range(0..=MAX_RUN)?;
                let len = match u.int_in_range(0..=3u8)? {
                    0 => BLOCK_LEN,
                    1 => DIGEST,
                    2 => u.int_in_range(0..=BLOCK_LEN)?,
                    _ => u.int_in_range(0..=CHUNK_LEN)?,
                };
                // Only inputs of exactly `len` bytes take the full-block batch kernel: all of them,
                // a prefix followed by longer inputs, or any mix.
                let (exact, min_extra) = match u.int_in_range(0..=2u8)? {
                    0 => (count, 0),
                    1 => (u.int_in_range(0..=count)?, 1),
                    _ => (0, 0),
                };
                Scenario::ManyEqual {
                    len,
                    extra: (0..count)
                        .map(|i| {
                            if i < exact {
                                Ok(0)
                            } else {
                                u.int_in_range(min_extra..=MAX_EXTRA)
                            }
                        })
                        .collect::<arbitrary::Result<_>>()?,
                }
            }
            7 => Scenario::Packed32 {
                count: u.int_in_range(0..=MAX_RUN)?,
            },
            8 => Scenario::Pairs {
                count: u.int_in_range(0..=MAX_RUN)?,
            },
            9 => {
                let steps = u.int_in_range(0..=MAX_CHAIN_STEPS)?;
                // The last step number must fit in a u32.
                let last_start = u32::MAX - steps.saturating_sub(1);
                let start_step = if u.arbitrary()? {
                    last_start - u.int_in_range(0..=MAX_CHAIN_STEPS)?
                } else {
                    u.int_in_range(0..=last_start)?
                };
                Scenario::Chains {
                    count: u.int_in_range(0..=MAX_CHAINS)?,
                    start_step,
                    steps,
                }
            }
            10 => {
                let mode = mode(u)?;
                let updates = (0..u.int_in_range(1..=MAX_UPDATES)?)
                    .map(|_| {
                        Ok(match u.int_in_range(0..=2u8)? {
                            0 => u.int_in_range(0..=BLOCK_LEN)?,
                            1 => CHUNK_LEN * u.int_in_range(1..=MAX_CHUNKS / 2)?,
                            _ => message_len(u)?,
                        })
                    })
                    .collect::<arbitrary::Result<_>>()?;
                let position = match u.int_in_range(0..=2u8)? {
                    0 => u.int_in_range(0..=4 * BLOCK_LEN as u64)?,
                    1 => u.arbitrary()?,
                    _ => u64::MAX - u.int_in_range(0..=4 * BLOCK_LEN as u64)?,
                };
                Scenario::Stream {
                    mode,
                    updates,
                    position,
                    reads: (0..u.int_in_range(1..=MAX_READS)?)
                        .map(|_| {
                            let max = if u.arbitrary()? {
                                MAX_LONG_READ
                            } else {
                                MAX_READ
                            };
                            u.int_in_range(0..=max)
                        })
                        .collect::<arbitrary::Result<_>>()?,
                    seek: u.int_in_range(-MAX_SEEK..=MAX_SEEK)?,
                }
            }
            11 => Scenario::Subtree {
                mode: mode(u)?,
                len: u.int_in_range(CHUNK_LEN + 1..=MAX_CHUNKS * CHUNK_LEN)?,
                cut: u.arbitrary()?,
            },
            12 => {
                let log2 = u.int_in_range(0..=MAX_OFFSET_LOG2)?;
                let max = CHUNK_LEN << log2;
                Scenario::OffsetSubtree {
                    mode: mode(u)?,
                    counter: aligned_counter(u, log2)?,
                    len: if u.arbitrary()? {
                        max
                    } else {
                        u.int_in_range(1..=max)?
                    },
                    cut: u.arbitrary()?,
                }
            }
            _ => Scenario::KeyedBlocks {
                backend: match u.int_in_range(0..=5u8)? {
                    0 => Backend::Scalar,
                    1 => Backend::X86V3,
                    2 => Backend::X86V4C,
                    3 => Backend::ArmV9,
                    4 => Backend::Neon,
                    _ => Backend::Native,
                },
                layout: match u.int_in_range(0..=3u8)? {
                    0 => Layout::Eight,
                    1 => Layout::EightTwoGroups,
                    2 => Layout::NineTwoGroups,
                    _ => Layout::Sixteen,
                },
            },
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

fn reference_hasher(mode: &Mode) -> blake3::Hasher {
    match mode {
        Mode::Hash => blake3::Hasher::new(),
        Mode::Keyed(key) => blake3::Hasher::new_keyed(key),
        Mode::DeriveKey(context) => blake3::Hasher::new_derive_key(context),
    }
}

fn our_hasher(mode: &Mode) -> ours::Hasher {
    match mode {
        Mode::Hash => ours::Hasher::new(),
        Mode::Keyed(key) => ours::Hasher::new_keyed(key),
        Mode::DeriveKey(context) => ours::Hasher::new_derive_key(context),
    }
}

fn reference_hash(parts: &[Vec<u8>]) -> [u8; OUT_LEN] {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn check_parts(parts: &[Vec<u8>]) {
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert_eq!(
        ours::hash_parts(&slices).as_bytes(),
        &reference_hash(parts),
        "hash_parts must hash the concatenation"
    );
}

fn check_pair_parts(left: &[Vec<u8>], right: &[Vec<u8>]) {
    let left_slices: Vec<&[u8]> = left.iter().map(Vec::as_slice).collect();
    let right_slices: Vec<&[u8]> = right.iter().map(Vec::as_slice).collect();
    let (left_hash, right_hash) = ours::hash_pair_parts(&left_slices, &right_slices);
    assert_eq!(left_hash.as_bytes(), &reference_hash(left), "left message");
    assert_eq!(
        right_hash.as_bytes(),
        &reference_hash(right),
        "right message"
    );
}

fn check_keyed(key: &[u8; KEY_LEN], message: &[u8], flip: u8) {
    let expected = *blake3::keyed_hash(key, message).as_bytes();
    let tag = ours::keyed_hash(key, message);
    assert_eq!(tag.as_bytes(), &expected);
    let mut hasher = ours::Hasher::new_keyed(key);
    hasher.update(message);
    assert_eq!(hasher.finalize().as_bytes(), &expected);

    // Tags are checked with `==`: the right tag verifies and a tag one bit off does not.
    assert!(tag == ours::Hash::from_bytes(expected), "the right tag");
    let mut forged = expected;
    forged[usize::from(flip / 8)] ^= 1 << (flip % 8);
    assert!(
        tag != ours::Hash::from(forged),
        "a tag with bit {flip} flipped"
    );
    assert_eq!(<[u8; OUT_LEN]>::from(tag), expected);
    assert_eq!(tag.as_ref(), expected.as_slice());
    let hex: String = expected.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(format!("{tag:?}"), format!("Hash({hex})"));
    let mut wiped = tag;
    wiped.zeroize();
    assert_eq!(wiped.as_bytes(), &[0; OUT_LEN], "zeroize clears the digest");
}

fn check_derive_key(context: &str, material: &[u8]) {
    let expected = blake3::derive_key(context, material);
    assert_eq!(ours::derive_key(context, material), expected);
    let mut hasher = ours::Hasher::new_derive_key(context);
    hasher.update(material);
    assert_eq!(hasher.finalize().as_bytes(), &expected);
}

fn check_many(rng: &mut TestRng, lens: &[usize]) {
    let inputs = random_parts(rng, lens);
    let mut outputs = vec![[0u8; OUT_LEN]; inputs.len()];
    rng.fill_bytes(outputs.as_flattened_mut());
    ours::hash_many(&inputs, &mut outputs);
    for (index, (input, output)) in inputs.iter().zip(&outputs).enumerate() {
        assert_eq!(
            output,
            blake3::hash(input).as_bytes(),
            "message {index} of a batch"
        );
    }
}

fn check_many_equal(rng: &mut TestRng, len: usize, extra: &[usize]) {
    let inputs: Vec<Vec<u8>> = extra
        .iter()
        .map(|&extra| random(rng, len + extra))
        .collect();
    let slices: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut outputs = vec![[0u8; OUT_LEN]; inputs.len()];
    rng.fill_bytes(outputs.as_flattened_mut());
    ours::hash_many_equal(&slices, len, &mut outputs);
    for (index, (input, output)) in inputs.iter().zip(&outputs).enumerate() {
        assert_eq!(
            output,
            blake3::hash(&input[..len]).as_bytes(),
            "message {index} hashes only its first len bytes"
        );
    }
}

fn check_fixed<const N: usize>(
    rng: &mut TestRng,
    count: usize,
    hash: fn(&[[u8; N]], &mut [[u8; OUT_LEN]]),
) {
    let mut inputs = vec![[0u8; N]; count];
    rng.fill_bytes(inputs.as_flattened_mut());
    let mut outputs = vec![[0u8; OUT_LEN]; count];
    rng.fill_bytes(outputs.as_flattened_mut());
    hash(&inputs, &mut outputs);
    for (index, (input, output)) in inputs.iter().zip(&outputs).enumerate() {
        assert_eq!(
            output,
            blake3::hash(input).as_bytes(),
            "fixed-size message {index}"
        );
    }
}

fn check_chains(rng: &mut TestRng, count: usize, start_step: u32, steps: u32) {
    let mut prefix = [0u8; CHAIN_PREFIX];
    rng.fill_bytes(&mut prefix);
    let mut adrs = vec![[0u8; ADDRESS]; count];
    rng.fill_bytes(adrs.as_flattened_mut());
    let mut vals = vec![[0u8; CHAIN_VALUE]; count];
    rng.fill_bytes(vals.as_flattened_mut());

    // Each step writes its number into the address and rehashes the value.
    let mut expected_adrs = adrs.clone();
    let mut expected_vals = vals.clone();
    for (adr, val) in expected_adrs.iter_mut().zip(&mut expected_vals) {
        for step in (0..steps).map(|offset| start_step + offset) {
            adr[STEP_OFFSET..].copy_from_slice(&step.to_be_bytes());
            let mut hasher = blake3::Hasher::new();
            hasher.update(&prefix).update(adr).update(val);
            val.copy_from_slice(&hasher.finalize().as_bytes()[..CHAIN_VALUE]);
        }
    }

    ours::hash_chains(&prefix, &mut adrs, &mut vals, start_step, steps);
    assert_eq!(adrs, expected_adrs, "chain addresses");
    assert_eq!(vals, expected_vals, "chain values");
}

fn check_stream(
    rng: &mut TestRng,
    mode: &Mode,
    updates: &[usize],
    position: u64,
    reads: &[usize],
    seek: i64,
) {
    let mut hasher = our_hasher(mode);
    let mut reference = reference_hasher(mode);
    let mut count = 0u64;
    let mut first = None;
    for &len in updates {
        let data = random(rng, len);
        hasher.update(&data);
        reference.update(&data);
        count += len as u64;
        assert_eq!(hasher.count(), count, "count must total the updates");
        // Finalizing leaves the hasher open for more input.
        assert_eq!(
            hasher.finalize().as_bytes(),
            reference.finalize().as_bytes(),
            "digest after {count} bytes"
        );
        first.get_or_insert(data);
    }

    // Read the output stream in pieces from a position, then move with a relative seek.
    let mut reader = hasher.finalize_xof();
    let mut expected = reference.finalize_xof();
    reader.set_position(position);
    expected.set_position(position);
    // The stream position can pass u64::MAX after a read near the end.
    let mut current = u128::from(position);
    for &len in reads {
        let mut got = vec![0; len];
        let mut want = vec![0; len];
        reader.fill(&mut got);
        expected.fill(&mut want);
        assert_eq!(got, want, "XOF bytes at {current}");
        current += len as u128;
    }
    let target = u64::try_from(current as i128 + i128::from(seek)).ok();
    match (reader.seek(SeekFrom::Current(seek)), target) {
        (Ok(at), Some(target)) => {
            assert_eq!(at, target, "a relative seek");
            expected.set_position(target);
        }
        // A failed seek leaves both readers where they were.
        (Err(_), None) => {}
        (result, target) => panic!("seek {seek} from {current}: {result:?}, expected {target:?}"),
    }
    let mut got = [0u8; BLOCK_LEN];
    let mut want = [0u8; BLOCK_LEN];
    assert_eq!(
        reader.read(&mut got).expect("a read fills the buffer"),
        BLOCK_LEN
    );
    expected.fill(&mut want);
    assert_eq!(got, want, "XOF bytes after a seek by {seek} from {current}");
    assert!(
        reader.seek(SeekFrom::End(0)).is_err(),
        "the stream has no end"
    );
    assert_eq!(
        reader
            .seek(SeekFrom::Start(position))
            .expect("an absolute seek"),
        position
    );
    expected.set_position(position);
    reader.fill(&mut got);
    expected.fill(&mut want);
    assert_eq!(got, want, "XOF bytes after a seek back to {position}");

    // A reset keeps the mode and key.
    let first = first.expect("at least one update");
    hasher.reset();
    assert_eq!(hasher.count(), 0, "a reset empties the hasher");
    hasher.update(&first);
    let mut reference = reference_hasher(mode);
    reference.update(&first);
    assert_eq!(
        hasher.finalize().as_bytes(),
        reference.finalize().as_bytes(),
        "a reset hasher hashes in the same mode"
    );
}

fn our_mode(mode: &Mode) -> hazmat::Mode<'_> {
    match mode {
        Mode::Hash => hazmat::Mode::Hash,
        Mode::Keyed(key) => hazmat::Mode::KeyedHash(key),
        Mode::DeriveKey(context) => hazmat::Mode::DeriveKeyContext(context),
    }
}

/// The reference chaining value of a subtree at byte offset `offset`.
fn reference_cv(mode: &Mode, input: &[u8], offset: u64) -> hazmat::ChainingValue {
    use blake3::hazmat::HasherExt as _;
    let mut hasher = reference_hasher(mode);
    hasher.set_input_offset(offset);
    hasher.update(input);
    hasher.finalize_non_root()
}

/// A hasher at byte offset `offset` that takes `input` in two updates cut at `cut`.
fn offset_hasher_cv(mode: &Mode, input: &[u8], offset: u64, cut: usize) -> hazmat::ChainingValue {
    let (head, tail) = input.split_at(cut % (input.len() + 1));
    let mut hasher = our_hasher(mode);
    hasher.set_input_offset(offset).update(head).update(tail);
    hasher.finalize_non_root()
}

fn check_subtree(rng: &mut TestRng, mode: &Mode, len: usize, cut: usize) {
    let message = random(rng, len);
    let our_mode = our_mode(mode);
    let name = match mode {
        Mode::Hash => "Hash",
        Mode::Keyed(_) => "KeyedHash",
        Mode::DeriveKey(_) => "DeriveKeyContext",
    };
    assert_eq!(format!("{our_mode:?}"), name, "a mode shows only its name");

    // The left subtree holds the largest power of two of chunks that leaves a right subtree.
    let left_len = blake3::hazmat::left_subtree_len(len as u64) as usize;
    let (left, right) = message.split_at(left_len);
    let left_cv = hazmat::hash_subtree_non_root(left, 0, our_mode);
    assert_eq!(left_cv, reference_cv(mode, left, 0), "left subtree");
    let right_cv = hazmat::hash_subtree_non_root(right, left_len as u64, our_mode);
    assert_eq!(
        right_cv,
        reference_cv(mode, right, left_len as u64),
        "right subtree"
    );
    assert_eq!(
        offset_hasher_cv(mode, right, left_len as u64, cut),
        right_cv,
        "a hasher at an offset"
    );

    let root = hazmat::merge_subtrees_root(&left_cv, &right_cv, our_mode);
    let mut reference = reference_hasher(mode);
    reference.update(&message);
    assert_eq!(
        root.as_bytes(),
        reference.finalize().as_bytes(),
        "merged root"
    );

    // Two halves of the left subtree merge into its chaining value.
    if left_len > CHUNK_LEN {
        let context_key;
        let reference_mode = match mode {
            Mode::Hash => blake3::hazmat::Mode::Hash,
            Mode::Keyed(key) => blake3::hazmat::Mode::KeyedHash(key),
            Mode::DeriveKey(context) => {
                context_key = blake3::hazmat::hash_derive_key_context(context);
                blake3::hazmat::Mode::DeriveKeyMaterial(&context_key)
            }
        };
        let half = left_len / 2;
        let lower = hazmat::hash_subtree_non_root(&left[..half], 0, our_mode);
        let upper = hazmat::hash_subtree_non_root(&left[half..], half as u64, our_mode);
        let merged = hazmat::merge_subtrees_non_root(&lower, &upper, our_mode);
        assert_eq!(
            merged,
            blake3::hazmat::merge_subtrees_non_root(&lower, &upper, reference_mode),
            "non-root merge"
        );
        assert_eq!(merged, left_cv, "halves merge into the left subtree");
    }
}

fn check_offset_subtree(rng: &mut TestRng, mode: &Mode, counter: u64, len: usize, cut: usize) {
    let input = random(rng, len);
    let offset = counter * CHUNK_LEN as u64;
    let expected = reference_cv(mode, &input, offset);
    assert_eq!(
        hazmat::hash_subtree_non_root(&input, offset, our_mode(mode)),
        expected,
        "subtree at chunk {counter}"
    );
    assert_eq!(
        offset_hasher_cv(mode, &input, offset, cut),
        expected,
        "hasher at chunk {counter}"
    );
}

/// Packs lane `l` of every group from `words(g * lanes + l)` into `[[S::U32; N]; G]`.
fn pack<S: Simd, const N: usize, const G: usize>(
    simd: S,
    words: impl Fn(usize) -> [u32; N],
) -> [[S::U32; N]; G] {
    let lanes = S::U32_LANES;
    let mut packed = [[simd.u32_splat(0); N]; G];
    for (group, vectors) in packed.iter_mut().enumerate() {
        for (word, vector) in vectors.iter_mut().enumerate() {
            let column: Vec<u32> = (0..lanes)
                .map(|lane| words(group * lanes + lane)[word])
                .collect();
            *vector = simd.u32_load(&column);
        }
    }
    packed
}

fn check_keyed_blocks<S: Simd, const W: usize, const G: usize, const P: usize>(simd: S, seed: u64) {
    let mut rng = TestRng::new(seed);
    let messages = G * S::U32_LANES;
    let mut keys = vec![[0u8; KEY_LEN]; messages];
    rng.fill_bytes(keys.as_flattened_mut());
    let key_words = |i: usize| -> [u32; 8] {
        core::array::from_fn(|w| u32::from_le_bytes(keys[i][4 * w..4 * w + 4].try_into().unwrap()))
    };
    let blocks = KeyedBlocks::<S, W, G>::new(simd, pack(simd, key_words));

    // The same prepared keys serve several calls.
    for _ in 0..KEYED_BLOCK_CALLS {
        let tails: Vec<[u32; W]> = (0..messages)
            .map(|_| core::array::from_fn(|_| rng.next_u32()))
            .collect();
        let tail = pack(simd, |i| tails[i]);
        let output = blocks.hash(&tail);
        let prefix = blocks.hash_prefix::<P>(&tail);
        for (group, vectors) in output.iter().enumerate() {
            let words = unpack(simd, vectors);
            let prefix = unpack(simd, &prefix[group]);
            for (lane, words) in words.iter().enumerate() {
                let index = group * S::U32_LANES + lane;
                // The message is zeros followed by the suffix words in little-endian order.
                let mut block = [0u8; BLOCK_LEN];
                for (w, word) in tails[index].iter().enumerate() {
                    let at = BLOCK_LEN - 4 * (W - w);
                    block[at..at + 4].copy_from_slice(&word.to_le_bytes());
                }
                let mut expected = [0u8; BLOCK_LEN];
                blake3::Hasher::new_keyed(&keys[index])
                    .update(&block)
                    .finalize_xof()
                    .fill(&mut expected);
                let got: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
                assert_eq!(got, expected, "keyed block of message {index}");
                let digest: Vec<u32> = expected
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|word| u32::from_le_bytes(*word))
                    .collect();
                assert_eq!(
                    prefix[lane],
                    digest[..P],
                    "{P} digest words of message {index}"
                );
            }
        }
    }
}

/// The words of each lane of `vectors`, one message per lane.
fn unpack<S: Simd, const N: usize>(simd: S, vectors: &[S::U32; N]) -> Vec<[u32; N]> {
    let mut words = vec![[0u32; N]; S::U32_LANES];
    for (word, vector) in vectors.iter().enumerate() {
        let mut column = vec![0u32; S::U32_LANES];
        simd.u32_store(*vector, &mut column);
        for (lane, value) in column.into_iter().enumerate() {
            words[lane][word] = value;
        }
    }
    words
}

/// Runs a `KeyedBlocks` check with the token that dispatch selects on this host.
struct Native<const W: usize, const G: usize, const P: usize>(u64);

impl<S: Simd, const W: usize, const G: usize, const P: usize> Operation<S> for Native<W, G, P> {
    type Output = ();

    fn portable(self, simd: S) {
        check_keyed_blocks::<S, W, G, P>(simd, self.0);
    }
}

fn keyed_blocks<const W: usize, const G: usize, const P: usize>(backend: Backend, seed: u64) {
    match backend {
        Backend::Scalar => check_keyed_blocks::<_, W, G, P>(EmulatedScalar, seed),
        Backend::X86V3 => check_keyed_blocks::<_, W, G, P>(EmulatedX86V3, seed),
        Backend::X86V4C => check_keyed_blocks::<_, W, G, P>(EmulatedX86V4C, seed),
        Backend::ArmV9 => check_keyed_blocks::<_, W, G, P>(EmulatedArmV9, seed),
        Backend::Neon => check_keyed_blocks::<_, W, G, P>(EmulatedNeon, seed),
        Backend::Native => dispatch(Native::<W, G, P>(seed)),
    }
}

fn fuzz(input: FuzzInput) {
    let mut rng = TestRng::new(input.seed);
    let rng = &mut rng;
    match input.scenario {
        Scenario::Hash { len } => {
            let message = random(rng, len);
            assert_eq!(
                ours::hash(&message).as_bytes(),
                blake3::hash(&message).as_bytes()
            );
        }
        Scenario::Parts { lens } => check_parts(&random_parts(rng, &lens)),
        Scenario::PairParts { left, right } => {
            check_pair_parts(&random_parts(rng, &left), &random_parts(rng, &right))
        }
        Scenario::Keyed { key, len, flip } => check_keyed(&key, &random(rng, len), flip),
        Scenario::DeriveKey { context, len } => check_derive_key(&context, &random(rng, len)),
        Scenario::Many { lens } => check_many(rng, &lens),
        Scenario::ManyEqual { len, extra } => check_many_equal(rng, len, &extra),
        Scenario::Packed32 { count } => {
            check_fixed::<DIGEST>(rng, count, ours::hash_many_packed_32)
        }
        Scenario::Pairs { count } => check_fixed::<PAIR>(rng, count, ours::hash_pairs),
        Scenario::Chains {
            count,
            start_step,
            steps,
        } => check_chains(rng, count, start_step, steps),
        Scenario::Stream {
            mode,
            updates,
            position,
            reads,
            seek,
        } => check_stream(rng, &mode, &updates, position, &reads, seek),
        Scenario::Subtree { mode, len, cut } => check_subtree(rng, &mode, len, cut),
        Scenario::OffsetSubtree {
            mode,
            counter,
            len,
            cut,
        } => check_offset_subtree(rng, &mode, counter, len, cut),
        Scenario::KeyedBlocks { backend, layout } => match layout {
            Layout::Eight => keyed_blocks::<8, 1, 4>(backend, input.seed),
            Layout::EightTwoGroups => keyed_blocks::<8, 2, 4>(backend, input.seed),
            Layout::NineTwoGroups => keyed_blocks::<9, 2, 8>(backend, input.seed),
            Layout::Sixteen => keyed_blocks::<16, 1, 6>(backend, input.seed),
        },
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
