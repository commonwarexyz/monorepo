#![no_main]

//! Runs one slice through a sequence of the parallel crate's strategy operations (maps, folds,
//! batches, tiles and joins) and the thread pool's own calls, and checks each against the same
//! computation on the calling thread.
//!
//! The strategy operations run on [`Explorer::seeded`] over a single-worker pool, so a seed drawn
//! from the input decides at each call whether it runs on the calling thread or on the pool, how
//! many batches a run gets and how many workers share its tiles, and a crash input replays the
//! same execution. Spawned jobs stay out: on a single-worker pool a handed-off job must start on
//! the pool's own worker. The thread pool's own calls (install, broadcast, spawn) run on a second
//! single-worker pool. The sorts of the same crate are fuzzed by `parallel_sort`.

use arbitrary::{Arbitrary, Unstructured};
use commonware_parallel::{
    Grid, Rayon, Sequential, Strategy, ThreadPool,
    mocks::{self, Explorer},
    rayon::ThreadPoolBuilder,
};
use commonware_utils::{Entropy, FuzzRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    mem,
    num::NonZeroUsize,
    ops::Range,
    sync::{Arc, LazyLock, mpsc},
};

/// Longest slice: long enough that the seeded strategy splits it into several batches and tiles.
const MAX_LEN: usize = 16_000;

/// Widest key. Narrower keys repeat more often.
const MAX_KEY_BITS: u32 = u16::BITS;

/// Key width of the empty input: 256 distinct keys, so a long slice repeats each one many times
/// and a failing key is likely present.
const DEFAULT_KEY_BITS: u32 = 8;

/// Most operations on the slice.
const MAX_OPERATIONS: usize = 8;

/// Longest minimum batch: a quarter of the longest slice, so long slices still split and shorter
/// ones run as one batch.
const MAX_MINIMUM_BATCH_LEN: usize = MAX_LEN / 4;

/// Largest work multiplier passed to the operations that take one.
const MAX_MULTIPLIER: usize = 64;

/// Most grids one tiled run chooses among.
const MAX_GRIDS: usize = 3;

/// Most rows of one grid.
const MAX_ROWS: usize = 8;

/// Largest cost of finishing a tile, in cells: above half of most slices, so runs take whole rows
/// as well as cut them.
const MAX_TILE_COST: usize = 4_096;

/// The single-worker pool every strategy operation runs on. It is built once and reused across inputs
/// because starting a thread pool is expensive.
static POOL: LazyLock<Rayon> = LazyLock::new(|| mocks::inline(mocks::TASKS));

/// A single-worker thread pool for the pool's own calls.
static THREADS: LazyLock<ThreadPool> = LazyLock::new(|| {
    Arc::new(
        ThreadPoolBuilder::new(NonZeroUsize::MIN)
            .build()
            .expect("the pool must build"),
    )
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Element {
    key: u16,
    /// Position in the first slice.
    index: u32,
}

#[derive(Debug)]
enum Operation {
    /// `map_collect_vec`, `map_init_collect_vec`, their `_with_multiplier` forms,
    /// `try_map_collect_vec` and `map_partition_collect_vec` equal a serial map. An element whose
    /// key is `fail` fails.
    Map {
        shape: u64,
        multiplier: usize,
        fail: Option<u16>,
    },
    /// `fold`, `fold_init`, `try_fold`, `run` and `try_run` equal the serial sum of the keys. An
    /// element whose key is `fail` fails.
    Fold { shape: u64, fail: Option<u16> },
    /// `run_batches` and `try_run_batches`, on the explorer and on [`Sequential`], cover the slice
    /// with ordered batches, each at least `minimum` long when there are several, and their sums
    /// add up to the serial sum.
    Batches {
        shape: u64,
        minimum: NonZeroUsize,
        fail: Option<u16>,
    },
    /// `run_tiles`, on the explorer and on [`Sequential`], chooses one of `grids` and covers each
    /// of its rows with pieces that do not overlap, and the weighted sums of each row equal the
    /// serial ones.
    Tiles { shape: u64, grids: Vec<Grid> },
    /// `join` returns the sums of the two sides of the slice split at `split`, in order.
    Join { shape: u64, split: usize },
    /// The thread pool's `install`, `broadcast`, `spawn` and `spawn_broadcast`, and
    /// [`Sequential`]'s `spawn` and `block_on`, run their closure and return or send the sum of
    /// the keys from `split` on.
    Threads { split: usize },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=5)? {
            0 => Self::Map {
                shape: u.arbitrary()?,
                multiplier: u.int_in_range(1..=MAX_MULTIPLIER)?,
                fail: u.arbitrary()?,
            },
            1 => Self::Fold {
                shape: u.arbitrary()?,
                fail: u.arbitrary()?,
            },
            2 => Self::Batches {
                shape: u.arbitrary()?,
                minimum: NonZeroUsize::new(u.int_in_range(1..=MAX_MINIMUM_BATCH_LEN)?)
                    .expect("the range starts at one"),
                fail: u.arbitrary()?,
            },
            3 => {
                let shape = u.arbitrary()?;
                let count = u.int_in_range(1..=MAX_GRIDS)?;
                let mut grids = Vec::with_capacity(count);
                for _ in 0..count {
                    grids.push(Grid {
                        rows: u.int_in_range(0..=MAX_ROWS)?,
                        tile_cost: NonZeroUsize::new(u.int_in_range(1..=MAX_TILE_COST)?)
                            .expect("the range starts at one"),
                    });
                }
                Self::Tiles { shape, grids }
            }
            4 => Self::Join {
                shape: u.arbitrary()?,
                split: u.int_in_range(0..=MAX_LEN)?,
            },
            _ => Self::Threads {
                split: u.int_in_range(0..=MAX_LEN)?,
            },
        })
    }
}

#[derive(Debug)]
struct FuzzInput {
    len: usize,
    key_bits: u32,
    operations: Vec<Operation>,
    entropy: Entropy,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // An exhausted input samples the low end of each range, so the length counts down from
        // the longest slice and the key width wraps around from the default: the empty input
        // maps a long slice whose keys repeat.
        let len = MAX_LEN - u.int_in_range(0..=MAX_LEN)?;
        let key_bits = (DEFAULT_KEY_BITS + u.int_in_range(0..=MAX_KEY_BITS)?) % (MAX_KEY_BITS + 1);
        // At least one operation, so every input runs the code under test.
        let count = u.int_in_range(1..=MAX_OPERATIONS)?;
        let mut operations = Vec::with_capacity(count);
        for _ in 0..count {
            operations.push(u.arbitrary()?);
        }
        Ok(Self {
            len,
            key_bits,
            operations,
            entropy: u.arbitrary()?,
        })
    }
}

/// The sum of the keys of `elements`.
fn key_sum(elements: &[Element]) -> u64 {
    elements.iter().map(|element| u64::from(element.key)).sum()
}

/// A value that depends on both the key and the position, so a map that reorders its output
/// differs.
fn weight(element: &Element) -> u64 {
    u64::from(element.key) * (u64::from(element.index) + 1)
}

/// `fail` when some element of `slice` has that key, which is then the error every fallible
/// operation must return, or `None` when no element fails.
fn failure(slice: &[Element], fail: Option<u16>) -> Option<u16> {
    fail.filter(|fail| slice.iter().any(|element| element.key == *fail))
}

/// Fails on an element whose key is `fail`.
fn check(element: &Element, fail: Option<u16>) -> Result<&Element, u16> {
    if Some(element.key) == fail {
        Err(element.key)
    } else {
        Ok(element)
    }
}

/// Asserts that `ranges` cover `0..len` in order and, when there are several, that each is at
/// least `minimum` long.
fn assert_batches(ranges: &[Range<usize>], len: usize, minimum: NonZeroUsize, whole: bool) {
    assert_eq!(
        whole,
        ranges.len() == 1,
        "is_whole disagrees with {ranges:?}"
    );
    let mut end = 0;
    for range in ranges {
        assert_eq!(
            range.start, end,
            "batches {ranges:?} do not cover 0..{len} in order"
        );
        assert!(
            ranges.len() == 1 || range.len() >= minimum.get(),
            "batch {range:?} is shorter than {minimum}"
        );
        end = range.end;
    }
    assert_eq!(end, len, "batches {ranges:?} do not cover 0..{len}");
}

/// Runs `run_batches` and `try_run_batches` on `strategy` and checks them against the serial
/// sum, as the `Batches` operation describes.
fn check_batches<S: Strategy>(
    strategy: &S,
    slice: &[Element],
    minimum: NonZeroUsize,
    fail: Option<u16>,
) {
    let len = slice.len();
    let prepare = |ranges: Vec<Range<usize>>, whole| {
        assert_batches(&ranges, len, minimum, whole);
        ranges
            .into_iter()
            .map(|range| &slice[range])
            .collect::<Vec<_>>()
    };
    let sums = strategy.run_batches(len, minimum, 1, |batches| {
        let whole = batches.is_whole();
        batches.map_collect_vec(|ranges| prepare(ranges, whole), key_sum)
    });
    assert_eq!(
        sums.into_iter().sum::<u64>(),
        key_sum(slice),
        "run_batches differs from the serial sum"
    );
    let tried = strategy.try_run_batches(len, minimum, 1, |batches| {
        let whole = batches.is_whole();
        batches
            .try_map_collect_vec(
                |ranges| prepare(ranges, whole),
                |batch| match failure(batch, fail) {
                    Some(key) => Err(key),
                    None => Ok(key_sum(batch)),
                },
            )
            .map(|sums| sums.into_iter().sum::<u64>())
    });
    let expected = failure(slice, fail).map_or(Ok(key_sum(slice)), Err);
    assert_eq!(
        tried, expected,
        "try_run_batches differs from the serial sum"
    );
}

/// Runs `run_tiles` on `strategy` and checks every row of the chosen grid, as the `Tiles`
/// operation describes.
fn check_tiles<S: Strategy>(strategy: &S, slice: &[Element], grids: &[Grid]) {
    let len = slice.len();
    let (grid, tiles) = strategy.run_tiles(len, grids, 1, |tiles| {
        let grid = tiles.grid();
        let tiles = tiles.fill_collect_vec(
            || (0u64, Vec::new()),
            |(sum, pieces): &mut (u64, Vec<Range<usize>>), row, columns| {
                assert!(
                    !columns.is_empty() && columns.end <= len,
                    "piece {columns:?} of row {row} is empty or past {len}"
                );
                *sum += key_sum(&slice[columns.clone()]) * (row as u64 + 1);
                pieces.push(columns);
            },
            |state, row| (row, mem::take(state)),
        );
        (grid, tiles)
    });
    assert!(grid < grids.len(), "grid {grid} is not one of {grids:?}");
    let rows = grids[grid].rows;
    let mut sums = vec![0u64; rows];
    let mut pieces = vec![Vec::new(); rows];
    for (row, (sum, columns)) in tiles {
        assert!(row < rows, "row {row} is past the {rows} rows of {grid}");
        sums[row] += sum;
        pieces[row].extend(columns);
    }
    let total = key_sum(slice);
    for (row, (sum, mut columns)) in sums.into_iter().zip(pieces).enumerate() {
        columns.sort_by_key(|columns| columns.start);
        let mut end = 0;
        for columns in &columns {
            assert_eq!(
                columns.start, end,
                "row {row}: pieces {columns:?} overlap or leave a gap"
            );
            end = columns.end;
        }
        assert_eq!(end, len, "row {row}: pieces do not cover 0..{len}");
        assert_eq!(sum, total * (row as u64 + 1), "row {row}: sum differs");
    }
}

fn fuzz(input: FuzzInput) {
    let mut rng = FuzzRng::from(input.entropy);
    let mask = ((1u32 << input.key_bits) - 1) as u16;
    let slice: Vec<Element> = (0..input.len)
        .map(|index| Element {
            key: rng.next_u32() as u16 & mask,
            index: index as u32,
        })
        .collect();

    for operation in input.operations {
        match operation {
            Operation::Map {
                shape,
                multiplier,
                fail,
            } => {
                let strategy = Explorer::seeded(&POOL, shape);
                let expected: Vec<u64> = slice.iter().map(weight).collect();
                assert_eq!(
                    strategy.map_collect_vec_with_multiplier(&slice, multiplier, weight),
                    expected,
                    "map_collect_vec_with_multiplier differs from a serial map"
                );
                assert_eq!(
                    Sequential.map_collect_vec_with_multiplier(&slice, multiplier, weight),
                    expected,
                    "Sequential map_collect_vec_with_multiplier differs from a serial map"
                );
                let mapped = strategy.map_init_collect_vec_with_multiplier(
                    &slice,
                    multiplier,
                    || 0usize,
                    |calls, element| {
                        *calls += 1;
                        weight(element)
                    },
                );
                assert_eq!(
                    mapped, expected,
                    "map_init_collect_vec_with_multiplier differs from a serial map"
                );
                assert_eq!(
                    strategy.map_collect_vec(&slice, weight),
                    expected,
                    "map_collect_vec differs from a serial map"
                );
                let mapped = strategy.map_init_collect_vec(
                    &slice,
                    || 0usize,
                    |calls, element| {
                        *calls += 1;
                        weight(element)
                    },
                );
                assert_eq!(
                    mapped, expected,
                    "map_init_collect_vec differs from a serial map"
                );
                let tried = strategy
                    .try_map_collect_vec(&slice, |element| check(element, fail).map(weight));
                match failure(&slice, fail) {
                    Some(key) => {
                        assert_eq!(tried, Err(key), "try_map_collect_vec missed a failure")
                    }
                    None => assert_eq!(
                        tried.as_ref(),
                        Ok(&expected),
                        "try_map_collect_vec differs from a serial map"
                    ),
                }
                let (kept, dropped) = strategy.map_partition_collect_vec(&slice, |element| {
                    (element.index, check(element, fail).ok().map(weight))
                });
                let (failed, passed): (Vec<&Element>, Vec<&Element>) =
                    slice.iter().partition(|element| Some(element.key) == fail);
                assert_eq!(
                    kept,
                    passed.into_iter().map(weight).collect::<Vec<_>>(),
                    "map_partition_collect_vec kept the wrong values"
                );
                assert_eq!(
                    dropped,
                    failed
                        .iter()
                        .map(|element| element.index)
                        .collect::<Vec<_>>(),
                    "map_partition_collect_vec dropped the wrong keys"
                );
            }
            Operation::Fold { shape, fail } => {
                let strategy = Explorer::seeded(&POOL, shape);
                let total = key_sum(&slice);
                let add = |sum: u64, element: &Element| sum + u64::from(element.key);
                let folded = strategy.fold(&slice, || 0, add, |a, b| a + b);
                assert_eq!(folded, total, "fold differs from the serial sum");
                let folded = strategy.fold_init(
                    &slice,
                    || 0usize,
                    || 0,
                    |sum, calls, element| {
                        *calls += 1;
                        add(sum, element)
                    },
                    |a, b| a + b,
                );
                assert_eq!(folded, total, "fold_init differs from the serial sum");
                let try_fold = || {
                    strategy.try_fold(
                        &slice,
                        || 0,
                        |sum, element| check(element, fail).map(|element| add(sum, element)),
                        |a, b| a + b,
                    )
                };
                let expected = failure(&slice, fail).map_or(Ok(total), Err);
                assert_eq!(try_fold(), expected, "try_fold differs from the serial sum");
                let ran = strategy.run(
                    slice.len(),
                    || key_sum(&slice),
                    || strategy.fold(&slice, || 0, add, |a, b| a + b),
                );
                assert_eq!(ran, total, "run differs from the serial sum");
                let ran = strategy.try_run(
                    slice.len(),
                    || match failure(&slice, fail) {
                        Some(key) => Err(key),
                        None => Ok(total),
                    },
                    try_fold,
                );
                assert_eq!(ran, expected, "try_run differs from the serial sum");
            }
            Operation::Batches {
                shape,
                minimum,
                fail,
            } => {
                check_batches(&Explorer::seeded(&POOL, shape), &slice, minimum, fail);
                check_batches(&Sequential, &slice, minimum, fail);
            }
            Operation::Tiles { shape, grids } => {
                check_tiles(&Explorer::seeded(&POOL, shape), &slice, &grids);
                check_tiles(&Sequential, &slice, &grids);
            }
            Operation::Join { shape, split } => {
                let strategy = Explorer::seeded(&POOL, shape);
                let (left, right) = slice.split_at(split.min(slice.len()));
                let joined = strategy.join(|| key_sum(left), || key_sum(right));
                assert_eq!(
                    joined,
                    (key_sum(left), key_sum(right)),
                    "join returned the wrong results or order"
                );
            }
            Operation::Threads { split } => {
                let pool = &*THREADS;
                let threads = pool.current_num_threads();
                let part: Arc<[Element]> = slice[split.min(slice.len())..].into();
                let expected = key_sum(&part);
                assert_eq!(
                    pool.current_thread_index(),
                    None,
                    "the caller is not a worker"
                );
                assert!(pool.yield_now().is_none(), "the caller is not a worker");
                let installed = pool.install(|| {
                    let index = pool.current_thread_index();
                    assert!(pool.yield_now().is_some(), "a worker yields to its pool");
                    (index, key_sum(&part))
                });
                assert!(
                    matches!(installed, (Some(index), sum) if index < threads && sum == expected),
                    "install returned {installed:?}"
                );
                let mut broadcast = pool
                    .broadcast(|context| (context.index(), context.num_threads(), key_sum(&part)));
                broadcast.sort_unstable();
                assert_eq!(
                    broadcast,
                    (0..threads)
                        .map(|index| (index, threads, expected))
                        .collect::<Vec<_>>(),
                    "broadcast did not run once on every worker"
                );
                let (sender, receiver) = mpsc::channel();
                let (spawned, sent) = (Arc::clone(&part), sender.clone());
                pool.spawn(move || {
                    sent.send((None, key_sum(&spawned)))
                        .expect("the receiver outlives the job");
                });
                let spawned = Arc::clone(&part);
                pool.spawn_broadcast(move |context| {
                    sender
                        .send((Some(context.index()), key_sum(&spawned)))
                        .expect("the receiver outlives the job");
                });
                let spawned = Arc::clone(&part);
                let sum = Sequential
                    .block_on(Sequential.spawn(spawned.len(), move |_| key_sum(&spawned)));
                assert_eq!(sum, expected, "Sequential spawn returned the wrong sum");
                let mut received: Vec<_> = receiver.iter().collect();
                received.sort_unstable();
                let mut expected_received = vec![(None, expected)];
                expected_received.extend((0..threads).map(|index| (Some(index), expected)));
                assert_eq!(
                    received, expected_received,
                    "spawn and spawn_broadcast did not each send once per job"
                );
            }
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
