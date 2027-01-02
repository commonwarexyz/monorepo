//! Finds the bytes of freed blocks that depend on a secret.

use crate::recorder::{FILL, freed};
use commonware_utils::TestRng;
use rand_core::Rng as _;
use std::{
    array,
    collections::HashSet,
    hint::black_box,
    panic::{catch_unwind, resume_unwind},
    sync::atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

/// Number of secrets that a check compares.
const SECRETS: usize = 8;

/// Number of passes over the secrets.
///
/// Every pass takes the secrets in another order, so a value that varies between runs does not look
/// like a function of the secret.
const PASSES: usize = 6;

/// Number of different bytes that a public position needs before it excuses anything.
///
/// A flag that is secret can equal a flag that is public for all eight secrets by chance.
const PUBLIC_VALUES: usize = 5;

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
pub fn residue(public: Public, run: impl Fn(Seed) + Sync) -> Result<Vec<Residue>, Inconclusive> {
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
    public: Public,
    run: impl Fn(Seed) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    // The first runs can initialize state that later ones only read.
    pass(0, published, &run);
    let passes: [Blocks; PASSES] = array::from_fn(|number| pass(number, published, &run));
    let [first, others @ ..] = &passes;

    let values: Blocks = array::from_fn(|index| public(TestRng::new(index as u64)));
    let public: HashSet<Column> = (0..values.iter().map(Vec::len).max().unwrap())
        .flat_map(|value| {
            let size = sizes(&values, value).into_iter().flatten().max().unwrap();
            let values = &values;
            (0..size).map(move |at| column(values, value, at))
        })
        .filter(|column| column.iter().flatten().collect::<HashSet<_>>().len() >= PUBLIC_VALUES)
        .collect();

    // Compare the shape of every pass before any contents.
    let blocks = passes.iter().flatten().map(Vec::len).max().unwrap();
    if let Some(block) = (0..blocks).find(|&block| {
        others
            .iter()
            .any(|pass| sizes(pass, block) != sizes(first, block))
    }) {
        return Err(Inconclusive::Sizes { block });
    }

    let mut found = Vec::new();
    for block in 0..blocks {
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

/// Returns 64 secret bytes.
pub fn bytes(mut seed: Seed) -> Zeroizing<[u8; 64]> {
    let mut bytes = Zeroizing::new([0; 64]);
    seed.fill_bytes(&mut bytes[..]);
    bytes
}

#[test]
fn check_finds_a_freed_copy() {
    let found = residue(nothing, |seed| {
        black_box(bytes(seed).to_vec());
    });
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 64,
            bytes: 64
        }])
    );
}

/// Growing a vector leaves its first block behind, even if the vector is cleared at the end.
#[test]
fn check_finds_a_moved_block() {
    let found = residue(nothing, |seed| {
        let mut copy = Zeroizing::new(Vec::with_capacity(64));
        copy.extend_from_slice(&bytes(seed)[..]);
        copy.reserve_exact(4096);
        black_box(&copy);
    });
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 64,
            bytes: 64
        }])
    );
}

#[test]
fn check_skips_public_values() {
    let found = residue(
        |seed| vec![bytes(seed)[..32].to_vec()],
        |seed| {
            black_box(bytes(seed).to_vec());
        },
    );
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 64,
            bytes: 32
        }])
    );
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

    let found = residue(flag, |seed| {
        black_box(flag(seed).remove(0));
    });
    assert_eq!(found, Ok(vec![Residue { size: 1, bytes: 1 }]));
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
    let found = residue(nothing, |seed| leak_behind_a_shifted_free(&runs, seed));
    assert_eq!(found, Err(Inconclusive::Sizes { block: 0 }));
}

/// Blocks of one size can trade places without a change of the sizes.
#[test]
fn check_rejects_another_order() {
    let runs = AtomicUsize::new(0);
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        let mut halves = [secret[..32].to_vec(), secret[32..].to_vec()];
        halves.rotate_left(earlier_passes(&runs) % 2);
        black_box(halves);
    });
    assert_eq!(found, Err(Inconclusive::Contents { block: 0, size: 32 }));
}

/// A length can depend on the secret while no byte does.
#[test]
fn check_skips_zeros_of_any_length() {
    let found = residue(nothing, |seed| {
        black_box(vec![0u8; 1 + usize::from(bytes(seed)[0])]);
    });
    assert_eq!(found, Ok(vec![]));
}

/// No other secret has bytes to compare with.
#[test]
fn check_finds_a_block_of_one_secret() {
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        if *secret == *bytes(TestRng::new(1)) {
            black_box(secret.to_vec());
        }
    });
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 64,
            bytes: 64
        }])
    );
}

/// One secret has an address that changes, and the others have a word that depends on them.
#[test]
fn check_rejects_a_secret_behind_a_changing_address() {
    static VALUES: [u64; 2] = [1, 2];
    let runs = AtomicUsize::new(0);
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        let address = (&raw const VALUES[earlier_passes(&runs) % 2]).addr();
        let word = if *secret == *bytes(TestRng::new(0)) {
            address
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    });
    assert_eq!(found, Err(Inconclusive::Contents { block: 0, size: 8 }));
}

/// An address of one secret must not hide what the others have in its place.
#[test]
fn check_finds_a_secret_in_place_of_an_address() {
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        let target = Box::new(0u8);
        let word = if *secret == *bytes(TestRng::new(0)) {
            (&raw const *target).addr()
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    });
    assert_eq!(found, Ok(vec![Residue { size: 8, bytes: 8 }]));
}

/// The secret decides where in a block an address points.
#[test]
fn check_finds_an_address_that_the_secret_chooses() {
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        black_box(vec![&raw const table[256 + usize::from(secret[0])]]);
        drop(black_box(table));
    });
    assert_eq!(found, Ok(vec![Residue { size: 8, bytes: 1 }]));
}

/// A secret byte takes the place of the last byte of an address. The word still points into the
/// block, and the rest of it changes between runs or not.
#[test]
fn check_does_not_pass_a_secret_in_part_of_an_address() {
    let found = residue(nothing, |seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        let middle = (&raw const table[256]).addr();
        black_box(vec![middle & !0xff | usize::from(secret[0])]);
        drop(black_box(table));
    });
    assert_ne!(found, Ok(vec![]));
}

/// The block of an exception holds an address on the stack.
#[test]
fn check_accepts_an_unwinding_case() {
    let found = residue(nothing, |_| {
        assert!(catch_unwind(|| resume_unwind(Box::new(()))).is_err());
    });
    assert_eq!(found, Ok(vec![]));
}
