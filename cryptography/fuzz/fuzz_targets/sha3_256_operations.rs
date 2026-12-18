#![no_main]

//! Differential fuzzing of SHA3-256 in `commonware-cryptography-keccak` against the `sha3` crate:
//! one-shot and multipart hashing, paired and batched hashing (with overlapping inputs and
//! messages of different lengths), and the incremental hasher with repeated finalization,
//! cloning, reset and zeroize.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography_keccak::{self as keccak, Hasher};
use commonware_utils::{FuzzRng, TestRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use sha3::{Digest as _, Sha3_256};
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
        let scenario = match u.int_in_range(0..=3u8)? {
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
            2 => {
                let mut lens = Vec::new();
                'runs: for _ in 0..u.int_in_range(0..=MAX_RUNS)? {
                    let len = message_len(u)?;
                    for _ in 0..u.int_in_range(1..=MAX_RUN)? {
                        if lens.len() == MAX_BATCH {
                            break 'runs;
                        }
                        lens.push(len);
                    }
                }
                Scenario::Many { lens }
            }
            _ => {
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
    let mut forked = None;
    for (index, &len) in updates.iter().enumerate() {
        let data = random(rng, len);
        hasher.update(&data);
        expected.update(&data);
        // Finalizing leaves the hasher open for more input.
        assert_eq!(
            hasher.finalize(),
            <[u8; 32]>::from(expected.clone().finalize())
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
        Scenario::Many { lens } => {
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
            keccak::hash_many(&inputs, &mut out);
            for (index, (input, digest)) in inputs.iter().zip(&out).enumerate() {
                assert_eq!(digest, &reference(&[input]), "message {index} of a batch");
            }
        }
        Scenario::Stream { updates, fork } => check_stream(rng, &updates, fork),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
