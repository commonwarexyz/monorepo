//! Finds the bytes of freed blocks that depend on a secret.

use crate::recorder::freed;
use commonware_utils::TestRng;
use rand_core::Rng as _;
use std::{collections::HashSet, hint::black_box};
use zeroize::Zeroizing;

/// Number of secrets that a check compares.
const SECRETS: usize = 8;

/// Number of passes over the secrets before a check reports a byte.
///
/// Every pass takes the secrets in another order, so an address that varies between runs does not
/// look like a function of the secret.
const PASSES: usize = 6;

/// The secret of one run. A case draws every secret value from it.
pub type Seed = TestRng;

/// What one position holds for each secret.
type Column = [Option<u8>; SECRETS];

/// Returns the bytes of the values that are public although they depend on the secret.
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

/// Runs the case once for each secret, in an order that depends on `number`.
fn pass(number: usize, run: &(impl Fn(Seed) + Sync)) -> [Vec<Vec<u8>>; SECRETS] {
    let mut rng = TestRng::new(number as u64);
    let mut order: [usize; SECRETS] = std::array::from_fn(|index| index);
    order.sort_by_cached_key(|_| rng.next_u64());
    let mut runs = [const { Vec::new() }; SECRETS];
    for index in order {
        runs[index] = freed(|| run(TestRng::new(index as u64)));
    }
    runs
}

/// Returns the blocks that `run` frees and that hold part of the secret.
///
/// A byte holds part of the secret if it differs between secrets and every pass gives the same byte
/// for the same secret. Bytes of a `public` value do not count.
pub fn residue(public: Public, run: impl Fn(Seed) + Sync) -> Vec<Residue> {
    // The first runs can initialize state that later ones only read.
    pass(0, &run);

    // A byte that is not public has no more than a negligible chance to match a public one for
    // every secret.
    let values: Vec<_> = (0..SECRETS)
        .map(|index| public(TestRng::new(index as u64)).concat())
        .collect();
    let public: HashSet<Column> = (0..values.iter().map(Vec::len).max().unwrap())
        .map(|at| std::array::from_fn(|index| values[index].get(at).copied()))
        .collect();

    let passes: Vec<_> = (0..PASSES).map(|number| pass(number, &run)).collect();
    let column = |pass: usize, block: usize, at: usize| -> Column {
        std::array::from_fn(|index| passes[pass][index].get(block)?.get(at).copied())
    };
    let blocks = passes[0].iter().map(Vec::len).max().unwrap();
    (0..blocks)
        .filter_map(|block| {
            let size = passes[0]
                .iter()
                .filter_map(|run| run.get(block).map(Vec::len))
                .max()
                .unwrap();
            let bytes = (0..size)
                .filter(|&at| {
                    let first = column(0, block, at);
                    first != [first[0]; SECRETS]
                        && (1..PASSES).all(|pass| column(pass, block, at) == first)
                        && !public.contains(&first)
                })
                .count();
            (bytes > 0).then_some(Residue { size, bytes })
        })
        .collect()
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
        [Residue {
            size: 64,
            bytes: 64
        }]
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
        [Residue {
            size: 64,
            bytes: 64
        }]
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
        [Residue {
            size: 64,
            bytes: 32
        }]
    );
}
