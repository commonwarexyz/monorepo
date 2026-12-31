//! Finds the bytes of freed blocks that depend on a secret.

use crate::recorder::{FILL, freed};
use commonware_utils::TestRng;
use rand_core::Rng as _;
use std::{
    array,
    collections::HashSet,
    hash::Hash,
    hint::black_box,
    panic::{catch_unwind, resume_unwind},
    sync::atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

/// Number of secrets that a check compares.
pub const SECRETS: usize = 8;

/// Number of passes over the secrets.
///
/// Every pass takes the secrets in another order, so a value that varies between runs does not look
/// like a function of the secret.
const PASSES: usize = 6;

/// Number of different bytes that a public position needs before it excuses anything.
///
/// A flag that is secret can equal a flag that is public for all eight secrets by chance.
const PUBLIC_VALUES: usize = 5;

/// Length of the parts in which [residue_in_noise] compares values.
const PART: usize = 4;

/// Size of an aligned word that can hold an address.
const WORD: usize = 2 * PART;

/// Number of low bits in which the addresses of one region of memory differ.
const REGION: u32 = 40;

/// The secret of one run. A case draws every secret value from it.
pub type Seed = TestRng;

/// The blocks of each secret.
type Blocks = [Vec<Vec<u8>>; SECRETS];

/// What one position holds for each secret, or [None] where the secret has no such position.
type Column = [Option<u8>; SECRETS];

/// Returns the bytes of the values that are public although they depend on the secret.
///
/// A list may only hold encodings that the protocol publishes and what follows from them alone.
pub type Public = fn(Seed) -> Vec<Vec<u8>>;

/// The list of a case that makes nothing public.
pub fn nothing(_: Seed) -> Vec<Vec<u8>> {
    Vec::new()
}

/// A freed block that holds part of a secret.
#[derive(Debug, PartialEq, Eq)]
pub struct Residue {
    /// Size of the block.
    pub size: usize,
    /// Number of its bytes that depend on the secret.
    pub bytes: usize,
}

/// Why a check cannot tell which bytes depend on the secret.
///
/// `block` counts the blocks that a run frees, from zero.
#[derive(Debug, PartialEq, Eq)]
pub enum Inconclusive {
    /// Runs with the same secret free blocks of other sizes.
    Sizes { block: usize },
    /// Runs with the same secret leave different bytes in a block.
    Contents { block: usize, size: usize },
}

/// Runs the case once for each secret, in an order that depends on `number`, and takes out the
/// blocks that the case may free.
fn pass(number: usize, published: Public, run: &(impl Fn(Seed) + Sync)) -> Blocks {
    let mut rng = TestRng::new(number as u64);
    let mut order: [usize; SECRETS] = array::from_fn(|index| index);
    order.sort_by_cached_key(|_| rng.next_u64());
    let mut runs = [const { Vec::new() }; SECRETS];
    for index in order {
        let mut blocks = freed(|| run(TestRng::new(index as u64)));
        for value in published(TestRng::new(index as u64)) {
            let block = blocks.iter().position(|block| *block == value);
            blocks.remove(block.expect("the case must free every published value"));
        }
        runs[index] = blocks;
    }
    runs
}

/// Returns the size of a block for each secret.
fn sizes(runs: &Blocks, block: usize) -> [Option<usize>; SECRETS] {
    array::from_fn(|index| runs[index].get(block).map(Vec::len))
}

fn column(runs: &Blocks, block: usize, at: usize) -> Column {
    array::from_fn(|index| runs[index].get(block)?.get(at).copied())
}

/// Returns whether a position that every pass agrees on depends on the secret.
///
/// If a secret does not reach the position, the other bytes can depend on the secret without a
/// difference between them. They count unless they are wiped or were never written.
fn depends(column: Column) -> bool {
    let mut bytes = column.into_iter().flatten();
    let first = bytes.next();
    bytes.any(|byte| Some(byte) != first)
        || (column.contains(&None) && first.is_some_and(|byte| byte != 0 && byte != FILL))
}

/// Runs every pass, and checks that all of them free blocks of the same sizes.
fn passes(
    published: Public,
    run: &(impl Fn(Seed) + Sync),
) -> Result<[Blocks; PASSES], Inconclusive> {
    // The first runs can initialize state that later ones only read.
    pass(0, published, run);
    let passes: [Blocks; PASSES] = array::from_fn(|number| pass(number, published, run));
    let shifted = (0..count(&passes)).find(|&block| {
        let mut passes = passes.iter();
        let first = sizes(passes.next().unwrap(), block);
        passes.any(|pass| sizes(pass, block) != first)
    });
    shifted.map_or(Ok(passes), |block| Err(Inconclusive::Sizes { block }))
}

/// Returns the largest number of blocks that a run frees.
fn count(passes: &[Blocks; PASSES]) -> usize {
    passes.iter().flatten().map(Vec::len).max().unwrap()
}

/// Returns what `read` gives for each position of the public values, by secret. The positions with
/// fewer than [PUBLIC_VALUES] different results are left out.
fn columns<T: Copy + Eq + Hash>(
    values: &Blocks,
    read: impl Fn(&[u8], usize) -> Option<T>,
) -> HashSet<[Option<T>; SECRETS]> {
    (0..values.iter().map(Vec::len).max().unwrap())
        .flat_map(|value| {
            (0..)
                .map(move |at| (value, at))
                .take_while(move |&(value, at)| {
                    values
                        .iter()
                        .any(|values| values.get(value).is_some_and(|value| at < value.len()))
                })
        })
        .map(|(value, at)| array::from_fn(|index| read(values[index].get(value)?, at)))
        .filter(|column: &[Option<T>; SECRETS]| {
            column.iter().flatten().collect::<HashSet<_>>().len() >= PUBLIC_VALUES
        })
        .collect()
}

/// Returns the blocks that `run` frees and that hold part of the secret.
///
/// All passes must free the same blocks with the same bytes, where [freed] has replaced addresses.
/// A position then means the same in each of them, and a byte that differs between secrets holds
/// part of the secret.
///
/// ```text
///                 secret 0       secret 1
///     pass 0      [00 7f]        [00 31]
///     pass 1      [00 7f]        [00 31]           the second byte holds part of it
///
///     pass 0      [00 7f]        [00 31]
///     pass 1      [aa] [00 7f]   [aa] [00 31]      inconclusive
/// ```
///
/// A byte does not count if a position of a `public` value equals it for every secret and has at
/// least [PUBLIC_VALUES] different values.
pub fn residue(
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    residue_beside(nothing, public, run)
}

/// Works like [residue] for a case that frees each of the `published` values once.
///
/// Such a value can have bytes that `public` does not excuse, because they take too few values. For
/// each value, this takes out one block that holds exactly the value. A second copy, spare capacity
/// or a further field still counts.
///
/// # Panics
///
/// Panics if no block holds a value.
pub fn residue_beside(
    published: Public,
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    let passes = passes(published, &run)?;
    let [first, others @ ..] = &passes;

    let values: Blocks = array::from_fn(|index| public(TestRng::new(index as u64)));
    let public = columns(&values, |values, at| values.get(at).copied());

    let mut found = Vec::new();
    for block in 0..count(&passes) {
        let size = sizes(first, block).into_iter().flatten().max().unwrap();
        if others
            .iter()
            .flat_map(|pass| pass.iter().zip(first))
            .any(|(run, first)| run.get(block) != first.get(block))
        {
            return Err(Inconclusive::Contents { block, size });
        }

        let bytes = (0..size)
            .map(|at| column(first, block, at))
            .filter(|&column| depends(column) && !public.contains(&column))
            .count();
        if bytes > 0 {
            found.push(Residue { size, bytes });
        }
    }
    Ok(found)
}

/// Returns the part of a block or value that starts at a position.
fn part(bytes: &[u8], at: usize) -> Option<[u8; PART]> {
    bytes.get(at..)?.first_chunk().copied()
}

/// What [residue_in_noise] found.
#[derive(Debug, PartialEq, Eq)]
pub struct Noisy {
    /// The blocks that hold part of the secret.
    pub found: Vec<Residue>,
    /// Number of words that differ between runs with one secret and were left out.
    pub skipped: usize,
}

/// Works like [residue] for a case that frees blocks with parts that nothing wrote.
///
/// A future has a place for each of its states, and an enum has the size of its largest variant. A
/// move to the heap also copies what the stack held in the unused rest. That can be an address or a
/// value of the system allocator, and which one it is depends on earlier runs. The comparison
/// differs from [residue] in two points:
///
/// - A word that differs between runs with one secret is left out if no value of it can be a secret
///   (see [harmless]), and it counts in [Noisy::skipped]. Any other value makes the case
///   inconclusive.
/// - Four bytes in a row do not count if a public value has them for every secret, and if they have
///   at least [PUBLIC_VALUES] different values. Single bytes of a public point can have fewer.
///
/// ```text
///                 secret 0            secret 1
///     pass 0      00007f5a6c000030    00007f5a6c000030
///     pass 1      00007f5a6c004b40    0000000000000040    left out
///
///     pass 0      121c6aa277898830    5d8a364c5380cd24
///     pass 1      0000000000000000    5d8a364c5380cd24    inconclusive
/// ```
///
/// This leaves out a secret that differs between runs if it is shorter than eight bytes, has few
/// values, or looks like an address. A case therefore bounds the number of words that it leaves out.
pub fn residue_in_noise(
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Noisy, Inconclusive> {
    let passes = passes(nothing, &run)?;
    let first = &passes[0];
    let values: Blocks = array::from_fn(|index| public(TestRng::new(index as u64)));
    let bytes = columns(&values, |value, at| value.get(at).copied());
    let parts = columns(&values, part);
    let known = values.each_ref().map(|values| {
        let parts = values.iter().flat_map(|value| value.windows(PART));
        parts.collect::<HashSet<_>>()
    });

    let secret = |block: usize, at: usize| {
        let column = column(first, block, at);
        let mut starts = at.saturating_sub(PART - 1)..=at;
        depends(column)
            && !bytes.contains(&column)
            && !starts.any(|start| {
                let part = |index: usize| part(first[index].get(block)?, start);
                parts.contains(&array::from_fn(part))
            })
    };
    let mut noisy = Noisy {
        found: Vec::new(),
        skipped: 0,
    };
    for block in 0..count(&passes) {
        let size = sizes(first, block).into_iter().flatten().max().unwrap();
        let mut bytes = 0;
        for start in (0..size).step_by(WORD) {
            let words = passes.each_ref().map(|pass| {
                pass.each_ref().map(|blocks| {
                    let block = blocks.get(block).map_or(&[][..], Vec::as_slice);
                    &block[start.min(block.len())..(start + WORD).min(block.len())]
                })
            });
            if words.iter().all(|word| *word == words[0]) {
                let word = start..size.min(start + WORD);
                bytes += word.filter(|&at| secret(block, at)).count();
            } else if harmless(&words, &known) {
                noisy.skipped += 1;
            } else {
                return Err(Inconclusive::Contents { block, size });
            }
        }
        if bytes > 0 {
            noisy.found.push(Residue { size, bytes });
        }
    }
    Ok(noisy)
}

/// Returns whether no value of a word that differs between passes can be a secret. `known` holds the
/// parts of the public values.
///
/// A value passes if it is a small number or an address, or if one half of it is public or occurs
/// for another secret too. The other half can then be part of an address. A copy of a secret has
/// words in which both halves are secret. An address can take these forms:
///
/// ```text
///     00007f5a6c004b40    as it is
///     007f5a6c004b4001    behind the tag of an enum
///     00000007f5a6c004    without its low 12 bits, which glibc adds to the links of free blocks
///     aaaaaaaaaaaaae9b    as a distance that the recorder marked
/// ```
fn harmless(words: &[[&[u8]; SECRETS]; PASSES], known: &[HashSet<&[u8]>; SECRETS]) -> bool {
    // The binary, the heap and the stack each have their own upper bits.
    static BINARY: u8 = 0;
    let regions = [
        (&raw const BINARY).addr(),
        (&raw const *Box::new(0u8)).addr(),
        (&raw const words).addr(),
    ]
    .map(|address| address >> REGION);
    let plain = |word: &[u8]| {
        word.try_into().is_ok_and(|word| {
            let word = usize::from_ne_bytes(word);
            let distance = word ^ usize::from_ne_bytes([FILL; WORD]);
            i32::try_from(word.cast_signed()).is_ok()
                || u32::try_from(distance).is_ok()
                || [word, word >> 8, word << 12]
                    .iter()
                    .any(|address| regions.contains(&(address >> REGION)))
        })
    };

    let values = || words.iter().flat_map(|pass| pass.iter().enumerate());
    let shared = |index: usize, half: usize, value: &[u8]| {
        values().any(|(other, word)| other != index && word.chunks(PART).nth(half) == Some(value))
    };
    values().all(|(index, word)| {
        let mut halves = word.chunks(PART).enumerate();
        plain(word)
            || halves
                .any(|(half, value)| known[index].contains(value) || shared(index, half, value))
    })
}

/// Returns 64 secret bytes.
pub fn bytes(mut seed: Seed) -> Zeroizing<[u8; 64]> {
    let mut bytes = Zeroizing::new([0; 64]);
    seed.fill_bytes(&mut bytes[..]);
    bytes
}

/// Checks what [residue] says about a case, and that [residue_in_noise] says the same.
fn check(public: Public, expected: Result<Vec<Residue>, Inconclusive>, run: impl Fn(Seed) + Sync) {
    assert_eq!(residue(public, &run), expected);
    let expected = expected.map(|found| Noisy { found, skipped: 0 });
    assert_eq!(residue_in_noise(public, &run), expected);
}

/// Returns the result of a case with one block that holds a secret.
fn one(size: usize, bytes: usize) -> Result<Vec<Residue>, Inconclusive> {
    Ok(vec![Residue { size, bytes }])
}

#[test]
fn check_finds_a_freed_copy() {
    check(nothing, one(64, 64), |seed| {
        black_box(bytes(seed).to_vec());
    });
}

/// Growing a vector leaves its first block behind, even if the vector is cleared at the end.
#[test]
fn check_finds_a_moved_block() {
    check(nothing, one(64, 64), |seed| {
        let mut copy = Zeroizing::new(Vec::with_capacity(64));
        copy.extend_from_slice(&bytes(seed)[..]);
        copy.reserve_exact(4096);
        black_box(&copy);
    });
}

#[test]
fn check_skips_public_values() {
    fn public(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[..32].to_vec()]
    }
    check(public, one(64, 32), |seed| {
        black_box(bytes(seed).to_vec());
    });
}

/// Only one block is excused, and only if it holds nothing else.
#[test]
fn check_finds_what_is_freed_beside_a_published_value() {
    fn value(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[..32].to_vec()]
    }

    let found = residue_beside(value, nothing, |seed| {
        black_box(value(seed));
    });
    assert_eq!(found, Ok(vec![]));

    let found = residue_beside(value, nothing, |seed| {
        let secret = bytes(seed);
        black_box([secret[..32].to_vec(), secret[..32].to_vec()]);
        black_box(secret[..33].to_vec());
    });
    let copies = [32, 33].map(|size| Residue { size, bytes: size });
    assert_eq!(found, Ok(copies.into()));
}

#[test]
#[should_panic(expected = "the case must free every published value")]
fn check_needs_the_published_value() {
    let _ = residue_beside(|seed| vec![bytes(seed).to_vec()], nothing, |_| {});
}

/// The public flag has the same value as the secret one for every secret.
#[test]
fn check_finds_a_flag_that_equals_a_public_one() {
    fn flag(seed: Seed) -> Vec<Vec<u8>> {
        vec![vec![bytes(seed)[0] & 1]]
    }
    check(flag, one(1, 1), |seed| {
        black_box(flag(seed).remove(0));
    });
}

/// Four bytes that have two values excuse nothing, although the zeros are public too.
#[test]
fn check_finds_a_flag_with_the_zeros_beside_it() {
    fn flags(seed: Seed) -> Vec<Vec<u8>> {
        vec![[bytes(seed)[0] & 1, 0, 0, 0].repeat(8)]
    }
    check(flags, one(32, 8), |seed| {
        black_box(flags(seed).remove(0));
    });
}

/// Returns the number of earlier passes of a case that counts its runs in `runs`.
fn earlier_passes(runs: &AtomicUsize) -> usize {
    runs.fetch_add(1, Ordering::Relaxed) / SECRETS
}

/// Leaks the secret behind a block that only every other pass frees.
pub fn leak_behind_a_shifted_free(runs: &AtomicUsize, seed: Seed) {
    if earlier_passes(runs).is_multiple_of(2) {
        black_box(vec![0u8]);
    }
    black_box(bytes(seed).to_vec());
}

/// The position of the leak differs between passes, so none of its bytes looks stable.
#[test]
fn check_rejects_a_shifted_free() {
    let runs = AtomicUsize::new(0);
    check(nothing, Err(Inconclusive::Sizes { block: 0 }), |seed| {
        leak_behind_a_shifted_free(&runs, seed);
    });
}

/// Blocks of one size can trade places without a change of the sizes.
#[test]
fn check_rejects_another_order() {
    let runs = AtomicUsize::new(0);
    let expected = Err(Inconclusive::Contents { block: 0, size: 32 });
    check(nothing, expected, |seed| {
        let secret = bytes(seed);
        let mut halves = [secret[..32].to_vec(), secret[32..].to_vec()];
        halves.rotate_left(earlier_passes(&runs) % 2);
        black_box(halves);
    });
}

/// Every position holds zero in some passes, so none of them holds the key in all passes.
#[test]
fn check_rejects_a_key_that_trades_places_with_zeros() {
    let runs = AtomicUsize::new(0);
    let expected = Err(Inconclusive::Contents { block: 0, size: 32 });
    check(nothing, expected, |seed| {
        let mut blocks = [bytes(seed)[..32].to_vec(), vec![0; 32]];
        blocks.rotate_left(earlier_passes(&runs) % 2);
        black_box(blocks);
    });
}

/// The words of a key count wherever they are.
#[test]
fn check_finds_the_parts_of_a_key() {
    check(nothing, one(16, 16), |seed| {
        black_box(bytes(seed)[..16].to_vec());
    });
    check(nothing, one(64, 8), |seed| {
        let mut block = vec![0; 64];
        block[24..32].copy_from_slice(&bytes(seed)[..8]);
        black_box(block);
    });
    check(nothing, one(64, 32), |seed| {
        let mut block = vec![0; 64];
        for (at, word) in bytes(seed)[..32].as_chunks::<8>().0.iter().enumerate() {
            block[16 * at..][..8].copy_from_slice(word);
        }
        black_box(block);
    });
}

/// A length can depend on the secret while no byte does.
#[test]
fn check_skips_zeros_of_any_length() {
    check(nothing, Ok(vec![]), |seed| {
        black_box(vec![0u8; 1 + usize::from(bytes(seed)[0])]);
    });
}

/// No other secret has bytes to compare with.
#[test]
fn check_finds_a_block_of_one_secret() {
    check(nothing, one(64, 64), |seed| {
        let secret = bytes(seed);
        if *secret == *bytes(TestRng::new(1)) {
            black_box(secret.to_vec());
        }
    });
}

/// One secret has an address that changes, and the others have a word that depends on them. Half of
/// that word is the same for all of them, so [residue_in_noise] leaves it out.
#[test]
fn check_rejects_a_secret_behind_a_changing_address() {
    static VALUES: [u64; 2] = [1, 2];
    let runs = AtomicUsize::new(0);
    let run = |seed: Seed| {
        let secret = bytes(seed);
        let address = (&raw const VALUES[earlier_passes(&runs) % 2]).addr();
        let word = if *secret == *bytes(TestRng::new(0)) {
            address
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    };
    let expected = Inconclusive::Contents { block: 0, size: 8 };
    assert_eq!(residue(nothing, run), Err(expected));
    let missed = Noisy {
        found: vec![],
        skipped: 1,
    };
    assert_eq!(residue_in_noise(nothing, run), Ok(missed));
}

/// An address of one secret must not hide what the others have in its place.
#[test]
fn check_finds_a_secret_in_place_of_an_address() {
    check(nothing, one(8, 8), |seed| {
        let secret = bytes(seed);
        let target = Box::new(0u8);
        let word = if *secret == *bytes(TestRng::new(0)) {
            (&raw const *target).addr()
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    });
}

/// The secret decides where in a block an address points.
#[test]
fn check_finds_an_address_that_the_secret_chooses() {
    check(nothing, one(8, 1), |seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        black_box(vec![&raw const table[256 + usize::from(secret[0])]]);
        drop(black_box(table));
    });
}

/// A secret byte takes the place of the last byte of an address. The word still points into the
/// block, and the rest of it changes between runs or not.
#[test]
fn check_does_not_pass_a_secret_in_part_of_an_address() {
    let run = |seed: Seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        let middle = (&raw const table[256]).addr();
        black_box(vec![middle & !0xff | usize::from(secret[0])]);
        drop(black_box(table));
    };
    assert_ne!(residue(nothing, run), Ok(vec![]));
    let clean = Noisy {
        found: vec![],
        skipped: 0,
    };
    assert_ne!(residue_in_noise(nothing, run), Ok(clean));
}

/// The block of an exception holds an address on the stack.
#[test]
fn check_accepts_an_unwinding_case() {
    check(nothing, Ok(vec![]), |_| {
        assert!(catch_unwind(|| resume_unwind(Box::new(()))).is_err());
    });
}

/// Each word has an address in half of the passes. The secret beside it still counts, and a secret
/// byte inside it does not.
#[test]
fn noise_leaves_out_words_with_an_address() {
    static VALUES: [u8; 256] = [0; 256];
    let runs = AtomicUsize::new(0);
    let words = |seed: Seed, inside: bool| {
        let secret = bytes(seed);
        let at = if inside { secret[8] } else { 0 };
        let address = (&raw const VALUES[usize::from(at)]).addr();
        let word = [address, 0][earlier_passes(&runs) % 2];
        black_box(vec![
            usize::from_ne_bytes(secret[..8].try_into().unwrap()),
            word,
        ]);
    };
    let expected = Ok(Noisy {
        found: vec![Residue { size: 16, bytes: 8 }],
        skipped: 1,
    });
    for inside in [false, true] {
        assert_eq!(
            residue_in_noise(nothing, |seed| words(seed, inside)),
            expected
        );
        let strict = residue(nothing, |seed| words(seed, inside));
        assert_eq!(strict, Err(Inconclusive::Contents { block: 0, size: 16 }));
    }
}

/// A word that a run holds or not counts, unless half of it is something else.
#[test]
fn noise_rejects_a_word_that_comes_and_goes() {
    let find = |secrets: usize| {
        let runs = AtomicUsize::new(0);
        residue_in_noise(nothing, |seed| {
            let mut word = vec![0; 8];
            if earlier_passes(&runs).is_multiple_of(2) {
                word[..secrets].copy_from_slice(&bytes(seed)[..secrets]);
            }
            black_box(word);
        })
    };
    assert_eq!(find(8), Err(Inconclusive::Contents { block: 0, size: 8 }));
    let missed = Noisy {
        found: vec![],
        skipped: 1,
    };
    assert_eq!(find(4), Ok(missed));
}

/// The top byte of a coordinate can have few values. It is public with the bytes beside it.
#[test]
fn noise_excuses_a_public_byte_with_few_values() {
    fn coordinate(seed: Seed) -> Vec<Vec<u8>> {
        let mut value = bytes(seed)[..8].to_vec();
        value[7] &= 1;
        vec![value]
    }
    let run = |seed| {
        black_box(coordinate(seed).remove(0));
    };
    assert_eq!(residue(coordinate, run), one(8, 1));
    let expected = Noisy {
        found: vec![],
        skipped: 0,
    };
    assert_eq!(residue_in_noise(coordinate, run), Ok(expected));
}
