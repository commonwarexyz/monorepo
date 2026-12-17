#![no_main]

//! An explorative fuzz target: it drives the adaptive [`Rayon`] strategy, whose choices depend on
//! wall-clock time, so a crash input may not be replayable.
//!
//! Runs one slice through a sequence of the parallel crate's operations, each repeated at one call
//! site, on a multi-worker pool built per input, and checks every result against the same
//! computation on the calling thread.
//!
//! Each operation runs on [`Sequential`], on [`Explorer::seeded`] over the pool, or on the adaptive
//! [`Rayon`] itself. The adaptive strategy learns per call site whether to run serially or on the
//! pool and whether a spawned job runs inline or is handed off, so repeated calls seed, probe and
//! follow its estimates. Those estimates are wall-clock measurements, and the pool's workers are
//! real threads: a crash input replays the same operations and expected results, but its run may
//! take other choices and miss the crash. The explorer's choices come from its seed, and with
//! several workers it hands spawned jobs to other threads.
//!
//! The pool is built per input, so no estimate carries over from an earlier input.

use arbitrary::{Arbitrary, Unstructured};
use commonware_parallel::{
    Rayon, Sequential, Strategy, ThreadPool, mocks::Explorer, rayon::ThreadPoolBuilder,
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    cell::Cell,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::Duration,
};

/// Fewest workers of the pool: a spawned job can only be handed off to another thread with two.
const MIN_WORKERS: usize = 2;

/// Most workers of the pool.
const MAX_WORKERS: usize = 4;

/// Largest planning parallelism the strategy is given in place of its worker count.
const MAX_PARALLELISM: usize = 8;

/// Longest slice. Repeated operations over it stay cheap.
const MAX_LEN: usize = 4_096;

/// Widest key. Narrower keys repeat more often.
const MAX_KEY_BITS: u32 = u16::BITS;

/// Key width of the empty input.
const DEFAULT_KEY_BITS: u32 = 8;

/// Most operations on the slice.
const MAX_OPERATIONS: usize = 8;

/// Most calls of one operation at its call site: past the 100 calls after which the adaptive
/// strategy probes the path it does not prefer.
const MAX_REPEATS: usize = 128;

/// Most jobs one spawn operation has outstanding at once.
const MAX_JOBS: usize = 4;

/// Smallest stack of the pool's workers, in KiB.
const MIN_STACK_KIB: usize = 1_024;

/// Largest stack of the pool's workers, in KiB.
const MAX_STACK_KIB: usize = 4_096;

/// Most leading input bytes copied to seed the slice's keys.
const MAX_SEED_BYTES: usize = 256;

/// Longest wait for a spawned job to report its result, so a lost job fails the input instead of
/// hanging it.
const JOB_TIMEOUT: Duration = Duration::from_secs(60);

/// Prefix of the names the pool gives its workers.
const THREAD_NAME: &str = "fuzz-worker";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Element {
    key: u16,
    /// Position in the first slice.
    index: u32,
}

/// The strategy an operation runs on.
#[derive(Clone, Copy, Debug)]
enum Shape {
    Sequential,
    /// [`Explorer::seeded`] over the pool, with this seed.
    Explored(u64),
    /// The adaptive [`Rayon`] over the pool.
    Adaptive,
}

impl<'a> Arbitrary<'a> for Shape {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // An exhausted input takes the adaptive strategy.
        Ok(match u.int_in_range(0..=2)? {
            0 => Self::Adaptive,
            1 => Self::Explored(u.arbitrary()?),
            _ => Self::Sequential,
        })
    }
}

#[derive(Debug)]
enum Operation {
    /// `fold`, `try_fold` and `map_collect_vec` equal a serial sum and map. An element whose key
    /// is `fail` fails.
    Collect { fail: Option<u16> },
    /// `run` and `try_run`, whose two bodies return the serial sum, return it. An element whose
    /// key is `fail` fails.
    Run { fail: Option<u16> },
    /// `join` returns the sums of the two sides of the slice split at `split`, in order.
    Join { split: usize },
    /// `sort_by` and `sort_unstable_by` order the keys as the standard library does, and the
    /// stable sort keeps equal keys in their first order.
    Sort { descending: bool },
    /// `jobs` spawned jobs, each summing the slice from its own offset, are outstanding at once.
    /// The futures marked in `dropped` are dropped, and `block_on` returns each other one's sum.
    /// With `nested`, each job also spawns and awaits a job on the strategy it is given.
    Spawn {
        jobs: usize,
        dropped: u8,
        nested: bool,
    },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=4)? {
            // An exhausted input spawns the most jobs, each with a nested job.
            0 => Self::Spawn {
                nested: !u.arbitrary::<bool>()?,
                jobs: MAX_JOBS - u.int_in_range(0..=MAX_JOBS - 1)?,
                dropped: u.arbitrary()?,
            },
            1 => Self::Collect {
                fail: u.arbitrary()?,
            },
            2 => Self::Run {
                fail: u.arbitrary()?,
            },
            3 => Self::Join {
                split: u.int_in_range(0..=MAX_LEN)?,
            },
            _ => Self::Sort {
                descending: u.arbitrary()?,
            },
        })
    }
}

#[derive(Debug)]
struct Step {
    shape: Shape,
    /// Calls of the operation at its call site.
    repeats: usize,
    operation: Operation,
}

impl<'a> Arbitrary<'a> for Step {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let shape = u.arbitrary()?;
        let operation = u.arbitrary()?;
        Ok(Self {
            shape,
            operation,
            // An exhausted input calls twice: the adaptive strategy seeds its estimates on the
            // first call and decides from them on the second.
            repeats: 2 + u.int_in_range(0..=MAX_REPEATS - 2)?,
        })
    }
}

#[derive(Debug)]
struct FuzzInput {
    workers: usize,
    parallelism: Option<NonZeroUsize>,
    stack_kib: usize,
    len: usize,
    key_bits: u32,
    steps: Vec<Step>,
    /// The input's leading bytes, which seed the slice's keys.
    raw_bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The keys are seeded by the leading bytes, including those that decide the steps, so a
        // short input that leaves no byte after its fields still varies them.
        let raw_bytes = u
            .peek_bytes(u.len().min(MAX_SEED_BYTES))
            .unwrap_or_default()
            .to_vec();
        // The pool and its planning parallelism come first, then the steps, so a short input
        // still decides each step's strategy and operation, and the fields after them take their
        // defaults.
        let workers = u.int_in_range(MIN_WORKERS..=MAX_WORKERS)?;
        // An exhausted input plans with the pool's worker count.
        let parallelism = match u.int_in_range(0..=MAX_PARALLELISM)? {
            0 => None,
            parallelism => NonZeroUsize::new(parallelism),
        };
        // At least one step, so every input runs the code under test.
        let count = u.int_in_range(1..=MAX_OPERATIONS)?;
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            steps.push(u.arbitrary()?);
        }
        // An exhausted input takes the longest slice and the default key width.
        let len = MAX_LEN - u.int_in_range(0..=MAX_LEN)?;
        let key_bits = (DEFAULT_KEY_BITS + u.int_in_range(0..=MAX_KEY_BITS)?) % (MAX_KEY_BITS + 1);
        let stack_kib = u.int_in_range(MIN_STACK_KIB..=MAX_STACK_KIB)?;
        Ok(Self {
            workers,
            parallelism,
            stack_kib,
            len,
            key_bits,
            steps,
            raw_bytes,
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

/// The name the pool gives its worker `index`.
fn thread_name(index: usize) -> String {
    format!("{THREAD_NAME}-{index}")
}

thread_local! {
    /// Whether the pool's start handler has run on the calling worker.
    static STARTED: Cell<bool> = const { Cell::new(false) };
}

/// Builds the pool and checks that every worker carries its name, ran the start handler before
/// its first job, and ran it once.
fn build_pool(workers: usize, stack_kib: usize) -> ThreadPool {
    let started = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&started);
    let pool: ThreadPool = Arc::new(
        ThreadPoolBuilder::new(NonZeroUsize::new(workers).expect("the range starts at two"))
            .thread_name(|position| thread_name(position.index))
            .stack_size(stack_kib * 1024)
            .start_handler(move |_| {
                STARTED.set(true);
                counter.fetch_add(1, Ordering::SeqCst);
            })
            .build()
            .expect("the pool must build"),
    );
    let mut names = pool.broadcast(|context| {
        assert!(
            STARTED.get(),
            "worker {} ran a job before its start handler",
            context.index()
        );
        (context.index(), thread::current().name().map(str::to_owned))
    });
    names.sort_unstable();
    assert_eq!(
        names,
        (0..workers)
            .map(|index| (index, Some(thread_name(index))))
            .collect::<Vec<_>>(),
        "a worker does not carry the name the builder gave it"
    );
    assert_eq!(
        started.load(Ordering::SeqCst),
        workers,
        "the start handler did not run once per worker"
    );
    pool
}

/// Runs `operation` `repeats` times on `strategy`, checking each call against the serial result.
fn run_step<S: Strategy>(
    strategy: &S,
    slice: &Arc<[Element]>,
    repeats: usize,
    operation: &Operation,
) {
    for _ in 0..repeats {
        match *operation {
            Operation::Collect { fail } => {
                let total = key_sum(slice);
                let add = |sum: u64, element: &Element| sum + u64::from(element.key);
                assert_eq!(
                    strategy.fold(slice.iter(), || 0, add, |a, b| a + b),
                    total,
                    "fold differs from the serial sum"
                );
                // The call without a failing key must succeed on the same slice and strategy.
                for fail in [None, fail] {
                    let tried = strategy.try_fold(
                        slice.iter(),
                        || 0,
                        |sum, element| check(element, fail).map(|element| add(sum, element)),
                        |a, b| a + b,
                    );
                    assert_eq!(
                        tried,
                        failure(slice, fail).map_or(Ok(total), Err),
                        "try_fold differs from the serial sum"
                    );
                }
                assert_eq!(
                    strategy.map_collect_vec(slice.iter(), weight),
                    slice.iter().map(weight).collect::<Vec<_>>(),
                    "map_collect_vec differs from a serial map"
                );
            }
            Operation::Run { fail } => {
                let total = key_sum(slice);
                // Each serial body computes on its own, so the expected values stay an
                // independent oracle when the strategy takes the serial path.
                let ran = strategy.run(
                    slice.len(),
                    || slice.iter().fold(0, |sum, e| sum + u64::from(e.key)),
                    || {
                        strategy.fold(
                            slice.iter(),
                            || 0,
                            |sum, e| sum + u64::from(e.key),
                            |a, b| a + b,
                        )
                    },
                );
                assert_eq!(ran, total, "run differs from the serial sum");
                // The call without a failing key must succeed on the same slice and strategy.
                for fail in [None, fail] {
                    let expected = failure(slice, fail).map_or(Ok(total), Err);
                    let ran = strategy.try_run(
                        slice.len(),
                        || {
                            slice.iter().try_fold(0, |sum, element| {
                                check(element, fail).map(|element| sum + u64::from(element.key))
                            })
                        },
                        || {
                            strategy.try_fold(
                                slice.iter(),
                                || 0,
                                |sum, element| {
                                    check(element, fail).map(|element| sum + u64::from(element.key))
                                },
                                |a, b| a + b,
                            )
                        },
                    );
                    assert_eq!(ran, expected, "try_run differs from the serial sum");
                }
            }
            Operation::Join { split } => {
                let (left, right) = slice.split_at(split.min(slice.len()));
                assert_eq!(
                    strategy.join(|| key_sum(left), || key_sum(right)),
                    (key_sum(left), key_sum(right)),
                    "join returned the wrong results or order"
                );
            }
            Operation::Sort { descending } => {
                let compare = |a: &Element, b: &Element| {
                    if descending {
                        b.key.cmp(&a.key)
                    } else {
                        a.key.cmp(&b.key)
                    }
                };
                let mut expected = slice.to_vec();
                expected.sort_by(compare);
                let mut sorted = slice.to_vec();
                strategy.sort_by(&mut sorted, compare);
                assert_eq!(
                    sorted, expected,
                    "sort_by differs from the standard stable sort"
                );
                let mut sorted = slice.to_vec();
                strategy.sort_unstable_by(&mut sorted, compare);
                assert!(
                    sorted
                        .iter()
                        .map(|element| element.key)
                        .eq(expected.iter().map(|element| element.key)),
                    "sort_unstable_by orders the keys differently"
                );
                sorted.sort_by_key(|element| element.index);
                assert!(
                    sorted.iter().eq(slice.iter()),
                    "sort_unstable_by lost or duplicated an element"
                );
            }
            Operation::Spawn {
                jobs,
                dropped,
                nested,
            } => {
                // Every job also reports its sum on a channel, so a job whose future is dropped is
                // still checked and has finished before the input returns.
                let (done, reports) = mpsc::channel();
                let futures: Vec<_> = (0..jobs)
                    .map(|job| {
                        let part = Arc::clone(slice);
                        let done = done.clone();
                        strategy.spawn(part.len(), move |worker: S| {
                            let start = job.min(part.len());
                            let own = key_sum(&part[start..]);
                            if nested {
                                let inner = Arc::clone(&part);
                                let inner_sum = worker.block_on(
                                    worker.spawn(inner.len(), move |_| key_sum(&inner[start..])),
                                );
                                assert_eq!(inner_sum, own, "a nested job returned the wrong sum");
                            }
                            done.send((job, own))
                                .expect("the receiver waits for every job");
                            own
                        })
                    })
                    .collect();
                drop(done);
                for (job, future) in futures.into_iter().enumerate() {
                    if dropped & (1 << job) != 0 {
                        drop(future);
                        continue;
                    }
                    assert_eq!(
                        strategy.block_on(future),
                        key_sum(&slice[job.min(slice.len())..]),
                        "a spawned job returned the wrong sum"
                    );
                }
                let mut reported: Vec<_> = (0..jobs)
                    .map(|_| {
                        reports
                            .recv_timeout(JOB_TIMEOUT)
                            .expect("a spawned job did not finish")
                    })
                    .collect();
                reported.sort_unstable();
                assert_eq!(
                    reported,
                    (0..jobs)
                        .map(|job| (job, key_sum(&slice[job.min(slice.len())..])))
                        .collect::<Vec<_>>(),
                    "a spawned job reported the wrong sum, or not exactly once"
                );
                // The channel disconnects once every job's closure has returned and dropped its
                // sender, so no job outlives the operation and none reports twice.
                match reports.recv_timeout(JOB_TIMEOUT) {
                    Err(RecvTimeoutError::Disconnected) => {}
                    Ok(report) => panic!("a spawned job reported more than once: {report:?}"),
                    Err(RecvTimeoutError::Timeout) => panic!("a spawned job did not return"),
                }
            }
        }
    }
}

fn fuzz(input: FuzzInput) {
    let mut rng = FuzzRng::new(input.raw_bytes);
    let mask = ((1u32 << input.key_bits) - 1) as u16;
    let slice: Arc<[Element]> = (0..input.len)
        .map(|index| Element {
            key: rng.next_u32() as u16 & mask,
            index: index as u32,
        })
        .collect();

    let pool = build_pool(input.workers, input.stack_kib);
    let mut rayon = Rayon::with_pool(pool);
    if let Some(parallelism) = input.parallelism {
        rayon = rayon.with_parallelism(parallelism);
    }
    for step in &input.steps {
        match step.shape {
            Shape::Sequential => run_step(&Sequential, &slice, step.repeats, &step.operation),
            Shape::Explored(seed) => run_step(
                &Explorer::seeded(&rayon, seed),
                &slice,
                step.repeats,
                &step.operation,
            ),
            Shape::Adaptive => run_step(&rayon, &slice, step.repeats, &step.operation),
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
