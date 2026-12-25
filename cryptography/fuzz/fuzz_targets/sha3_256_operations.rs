#![no_main]

//! Differential fuzzing of SHA3-256 and Keccak-256 in `commonware-cryptography-keccak` against the
//! `sha3` crate: one-shot and multipart hashing, paired and batched hashing (with overlapping inputs
//! and messages of different lengths), the incremental hasher with repeated finalization, cloning,
//! reset and zeroize, the crate's `Hasher` implementations against those of
//! `commonware-cryptography`, and transcripts with labeled noise over both.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::transcript::{self, Transcript, Version};
use commonware_cryptography_fuzz::hasher::{Check, Differential};
use commonware_cryptography_keccak::{self as keccak, Hasher};
use commonware_parallel::{Rayon, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_utils::{FuzzRng, NZUsize, TestRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use sha3::{Digest as _, Keccak256, Sha3_256};
use std::sync::LazyLock;
use zeroize::Zeroize as _;

const MAX_INPUT_BYTES: usize = 512;
const STREAM_BYTES: usize = 1024;
/// SHA3-256 absorbs 136 bytes per permutation.
const RATE: usize = 136;
const MAX_BLOCKS: usize = 12;
const MAX_PARTS: usize = 8;
const MAX_RUNS: usize = 4;
/// Past the eight lanes of the widest batch group.
const MAX_RUN: usize = 12;
const MAX_BATCH: usize = 40;
/// Inputs of a batch start anywhere in this many bytes of one shared buffer.
const SPREAD: usize = 64;
const MAX_UPDATES: usize = 6;
const MAX_STEPS: usize = 8;
const MAX_READS: usize = 4;
/// Noise reads cross the 136-byte SHAKE256 rate.
const MAX_READ: usize = 2 * RATE + 1;
/// A 128-byte label needs a two-byte length in both framings.
const LONG_LABEL: [u8; 128] = [0xa5; 128];
const LABELS: [&[u8]; 3] = [b"", b"noise", &LONG_LABEL];

/// The keccak crate's hashers, each checked against the `sha3`-backed one of
/// `commonware-cryptography`.
type Sha3Scheme = Differential<keccak::Sha3_256, commonware_cryptography::Sha3_256>;
type KeccakScheme = Differential<keccak::Keccak256, commonware_cryptography::Keccak256>;

/// A four-worker explorer that takes every split a hasher offers it. It is built once and reused
/// across invocations because starting a thread pool is expensive.
static STRATEGY: LazyLock<Explorer> =
    LazyLock::new(|| Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap()));

/// A read from a noise stream.
#[derive(Debug)]
enum Read {
    Bytes(usize),
    U32,
    U64,
}

/// A transcript operation, with data drawn from the seed.
#[derive(Debug)]
enum Step {
    Commit(usize),
    Append(usize),
    /// Continue on the branch with label `LABELS[index]`.
    Fork(usize),
    Resume,
    Noise {
        label: usize,
        reads: Vec<Read>,
    },
}

#[derive(Debug)]
enum Scenario {
    /// `hash` of one message and `hash_parts` of the same bytes cut into parts.
    Hash { len: usize, cuts: Vec<usize> },
    /// `hash_pair_parts` of two messages in parts.
    PairParts { left: Vec<usize>, right: Vec<usize> },
    /// `hash_many` over messages of equal and different lengths.
    Many { lens: Vec<usize> },
    /// The incremental hasher.
    Stream { updates: Vec<usize>, fork: usize },
    /// The keccak crate's SHA3-256 `Hasher`.
    Sha3Scheme(Check<Sha3Scheme>),
    /// The keccak crate's Keccak-256 `Hasher`.
    KeccakScheme(Check<KeccakScheme>),
    /// `keccak256_many` over messages of equal and different lengths.
    KeccakMany { lens: Vec<usize> },
    /// Transcripts over the keccak crate's hasher and over the reference one take the same steps.
    Transcript {
        keccak: bool,
        version: Version,
        namespace: usize,
        steps: Vec<Step>,
    },
}

#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
    seed: u64,
}

/// Lengths around the rate: short, exact multiples, one byte short and anything up to the bound.
fn message_len(u: &mut Unstructured<'_>) -> arbitrary::Result<usize> {
    Ok(match u.int_in_range(0..=3u8)? {
        0 => u.int_in_range(0..=2 * RATE)?,
        1 => RATE * u.int_in_range(1..=MAX_BLOCKS)?,
        2 => RATE * u.int_in_range(1..=MAX_BLOCKS)? - 1,
        _ => u.int_in_range(0..=MAX_BLOCKS * RATE)?,
    })
}

/// Cuts `total` bytes into at most `MAX_PARTS` parts, some of them empty. An empty message may
/// have no parts at all.
fn split(u: &mut Unstructured<'_>, total: usize) -> arbitrary::Result<Vec<usize>> {
    let parts = u.int_in_range(usize::from(total > 0)..=MAX_PARTS)?;
    if parts == 0 {
        return Ok(Vec::new());
    }
    let mut cuts = Vec::with_capacity(parts + 1);
    cuts.push(0);
    for _ in 1..parts {
        cuts.push(u.int_in_range(0..=total)?);
    }
    cuts.push(total);
    cuts.sort_unstable();
    Ok(cuts.windows(2).map(|cut| cut[1] - cut[0]).collect())
}

/// At least `min_runs` runs of messages of one length, at most `MAX_BATCH` messages in all.
fn batch_lens(u: &mut Unstructured<'_>, min_runs: usize) -> arbitrary::Result<Vec<usize>> {
    let mut lens = Vec::new();
    for _ in 0..u.int_in_range(min_runs..=MAX_RUNS)? {
        let len = message_len(u)?;
        for _ in 0..u.int_in_range(1..=MAX_RUN)? {
            if lens.len() == MAX_BATCH {
                return Ok(lens);
            }
            lens.push(len);
        }
    }
    Ok(lens)
}

fn step(u: &mut Unstructured<'_>) -> arbitrary::Result<Step> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => Step::Commit(message_len(u)?),
        1 => Step::Append(message_len(u)?),
        2 => Step::Fork(u.choose_index(LABELS.len())?),
        3 => Step::Resume,
        _ => Step::Noise {
            label: u.choose_index(LABELS.len())?,
            reads: (0..u.int_in_range(1..=MAX_READS)?)
                .map(|_| {
                    Ok(match u.int_in_range(0..=2u8)? {
                        0 => Read::Bytes(u.int_in_range(0..=MAX_READ)?),
                        1 => Read::U32,
                        _ => Read::U64,
                    })
                })
                .collect::<arbitrary::Result<_>>()?,
        },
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
        let scenario = match u.int_in_range(0..=7u8)? {
            0 => {
                let len = message_len(u)?;
                Scenario::Hash {
                    len,
                    cuts: split(u, len)?,
                }
            }
            1 => {
                let left = message_len(u)?;
                let right = if u.arbitrary()? {
                    left
                } else {
                    message_len(u)?
                };
                Scenario::PairParts {
                    left: split(u, left)?,
                    right: split(u, right)?,
                }
            }
            2 => Scenario::Many {
                lens: batch_lens(u, 0)?,
            },
            3 => {
                let updates: Vec<usize> = (0..u.int_in_range(1..=MAX_UPDATES)?)
                    .map(|_| {
                        Ok(match u.int_in_range(0..=2u8)? {
                            0 => u.int_in_range(0..=RATE)?,
                            1 => RATE * u.int_in_range(1..=4)?,
                            _ => message_len(u)?,
                        })
                    })
                    .collect::<arbitrary::Result<_>>()?;
                Scenario::Stream {
                    fork: u.int_in_range(0..=updates.len() - 1)?,
                    updates,
                }
            }
            4 => Scenario::Sha3Scheme(u.arbitrary()?),
            5 => Scenario::KeccakScheme(u.arbitrary()?),
            // At least one message, so the scenario compares a digest.
            6 => Scenario::KeccakMany {
                lens: batch_lens(u, 1)?,
            },
            _ => Scenario::Transcript {
                keccak: u.arbitrary()?,
                version: if u.arbitrary()? {
                    Version::V1
                } else {
                    Version::V0
                },
                namespace: message_len(u)?,
                steps: (0..u.int_in_range(1..=MAX_STEPS)?)
                    .map(|_| step(u))
                    .collect::<arbitrary::Result<_>>()?,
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

fn reference(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn cut<'a>(message: &'a [u8], lens: &[usize]) -> Vec<&'a [u8]> {
    let mut start = 0;
    lens.iter()
        .map(|&len| {
            let part = &message[start..start + len];
            start += len;
            part
        })
        .collect()
}

fn check_stream(rng: &mut TestRng, updates: &[usize], fork: usize) {
    let mut hasher = Hasher::new();
    let mut expected = Sha3_256::new();
    let mut keccak = Keccak256::new();
    let mut forked = None;
    for (index, &len) in updates.iter().enumerate() {
        let data = random(rng, len);
        hasher.update(&data);
        expected.update(&data);
        keccak.update(&data);
        // Finalizing leaves the hasher open for more input.
        assert_eq!(
            hasher.finalize(),
            <[u8; 32]>::from(expected.clone().finalize())
        );
        assert_eq!(
            hasher.finalize_keccak256(),
            <[u8; 32]>::from(keccak.clone().finalize()),
            "Keccak-256 of the same stream"
        );
        if index == fork {
            forked = Some((hasher.clone(), expected.clone()));
        }
    }

    // A clone continues on its own.
    let (mut clone, mut clone_expected) = forked.expect("the fork index is an update");
    let data = random(rng, updates[fork]);
    clone.update(&data);
    clone_expected.update(&data);
    assert_eq!(
        clone.finalize(),
        <[u8; 32]>::from(clone_expected.finalize())
    );
    assert_eq!(
        hasher.finalize(),
        <[u8; 32]>::from(expected.finalize()),
        "a clone must not change its source"
    );

    clone.zeroize();
    assert_eq!(
        clone.finalize(),
        reference(&[]),
        "zeroize empties the hasher"
    );
    hasher.reset().update(&data);
    assert_eq!(
        hasher.finalize(),
        reference(&[&data]),
        "a reset hasher starts a new message"
    );
}

/// Messages that start at random offsets of one shared buffer, so neighbors may overlap, hashed in
/// one batch into prefilled outputs.
fn check_many(
    rng: &mut TestRng,
    lens: &[usize],
    hash_many: fn(&[&[u8]], &mut [[u8; 32]]),
    digest: fn(&[u8]) -> [u8; 32],
) {
    let longest = lens.iter().copied().max().unwrap_or(0);
    let buffer = random(rng, longest + SPREAD);
    let inputs: Vec<&[u8]> = lens
        .iter()
        .map(|&len| {
            let start = rng.next_u32() as usize % (buffer.len() - len + 1);
            &buffer[start..start + len]
        })
        .collect();
    let mut out = vec![[0u8; 32]; inputs.len()];
    rng.fill_bytes(out.as_flattened_mut());
    hash_many(&inputs, &mut out);
    for (index, (input, got)) in inputs.iter().zip(&out).enumerate() {
        assert_eq!(got, &digest(input), "message {index} of a batch");
    }
}

/// Both crates define summaries as their digest of the framed packets, and noise as SHAKE256 of
/// the tag, the parent summary and the framed label, so `A` must match the reference `R` after
/// every step and in every noise read.
fn check_transcripts<A: transcript::Hasher, R: transcript::Hasher>(
    rng: &mut TestRng,
    version: Version,
    namespace: usize,
    steps: &[Step],
) {
    let namespace = random(rng, namespace);
    let mut ours = Transcript::<A>::new(&namespace, version);
    let mut reference = Transcript::<R>::new(&namespace, version);
    assert_eq!(ours.summarize(), reference.summarize(), "a new transcript");
    for (index, step) in steps.iter().enumerate() {
        match *step {
            Step::Commit(len) => {
                let data = random(rng, len);
                ours.commit(data.as_slice());
                reference.commit(data.as_slice());
            }
            Step::Append(len) => {
                let data = random(rng, len);
                ours.append(data.as_slice());
                reference.append(data.as_slice());
            }
            Step::Fork(label) => {
                ours = ours.fork(LABELS[label]);
                reference = reference.fork(LABELS[label]);
            }
            Step::Resume => {
                ours = Transcript::resume(ours.summarize(), version);
                reference = Transcript::resume(reference.summarize(), version);
            }
            Step::Noise { label, ref reads } => {
                let mut noise = ours.noise(LABELS[label]);
                let mut expected = reference.noise(LABELS[label]);
                for read in reads {
                    match *read {
                        Read::Bytes(len) => {
                            let mut got = vec![0; len];
                            let mut want = vec![0; len];
                            noise.fill_bytes(&mut got);
                            expected.fill_bytes(&mut want);
                            assert_eq!(got, want, "noise bytes in step {index}");
                        }
                        Read::U32 => assert_eq!(
                            noise.next_u32(),
                            expected.next_u32(),
                            "noise word in step {index}"
                        ),
                        Read::U64 => assert_eq!(
                            noise.next_u64(),
                            expected.next_u64(),
                            "noise word in step {index}"
                        ),
                    }
                }
            }
        }
        assert_eq!(
            ours.summarize(),
            reference.summarize(),
            "summary after step {index}"
        );
    }
}

fn fuzz(input: FuzzInput) {
    let rng = &mut TestRng::new(input.seed);
    match input.scenario {
        Scenario::Hash { len, cuts } => {
            let message = random(rng, len);
            let expected = reference(&[&message]);
            assert_eq!(keccak::hash(&message), expected);
            assert_eq!(
                keccak::hash_parts(&cut(&message, &cuts)),
                expected,
                "hash_parts must hash the concatenation"
            );
        }
        Scenario::PairParts { left, right } => {
            let left_message = random(rng, left.iter().sum());
            let right_message = random(rng, right.iter().sum());
            let (a, b) =
                keccak::hash_pair_parts(&cut(&left_message, &left), &cut(&right_message, &right));
            assert_eq!(a, reference(&[&left_message]), "left message");
            assert_eq!(b, reference(&[&right_message]), "right message");
        }
        Scenario::Many { lens } => check_many(
            rng,
            &lens,
            |inputs, out| keccak::hash_many(inputs, out),
            |input| reference(&[input]),
        ),
        Scenario::Stream { updates, fork } => check_stream(rng, &updates, fork),
        Scenario::Sha3Scheme(check) => check.run::<32>(&*STRATEGY),
        Scenario::KeccakScheme(check) => check.run::<32>(&*STRATEGY),
        Scenario::KeccakMany { lens } => check_many(
            rng,
            &lens,
            |inputs, out| keccak::keccak256_many(inputs, out),
            |input| Keccak256::digest(input).into(),
        ),
        Scenario::Transcript {
            keccak: false,
            version,
            namespace,
            steps,
        } => check_transcripts::<keccak::Sha3_256, commonware_cryptography::Sha3_256>(
            rng, version, namespace, &steps,
        ),
        Scenario::Transcript {
            keccak: true,
            version,
            namespace,
            steps,
        } => check_transcripts::<keccak::Keccak256, commonware_cryptography::Keccak256>(
            rng, version, namespace, &steps,
        ),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
