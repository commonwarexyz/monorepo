//! P1 on the deterministic runtime over many seeds, and a wrong variant that must fail.

use commonware_properties::{Dropped, p1_after, p1_before};
use commonware_runtime::{
    Clock, Runner as _, Storage, Supervisor as _,
    buffer::paged::{CacheRef, Writer},
    deterministic::{Config, FaultConfig, PartialWriteMode, Runner, WriteConfig},
};
use commonware_utils::{Probability, TestRng};
use rand::RngExt as _;
use std::{
    num::{NonZeroU16, NonZeroUsize},
    panic::{AssertUnwindSafe, catch_unwind},
    time::Duration,
};

/// The partition of the blob the properties write.
const PARTITION: &str = "properties";

/// The name of the blob the properties write.
const NAME: &[u8] = b"blob";

/// The seeds each case runs.
const SEEDS: u64 = 3000;

/// The inputs of P1, drawn from a seed.
struct Inputs {
    page_size: NonZeroU16,
    capacity: usize,
    synced: Vec<u8>,
    tail: Vec<u8>,
    dropped: Dropped,
    wait: Duration,
}

impl Inputs {
    fn new(seed: u64) -> Self {
        let mut rng = TestRng::new(seed);
        let page_size = NonZeroU16::new(rng.random_range(8..64u16)).unwrap();
        let page = usize::from(page_size.get());
        let capacity = rng.random_range(0..4 * page);
        let synced = (0..rng.random_range(0..3 * page))
            .map(|_| rng.random())
            .collect();
        let tail = (0..rng.random_range(1..8 * page))
            .map(|_| rng.random())
            .collect();
        let dropped = if rng.random() {
            Dropped::Append
        } else {
            Dropped::Sync
        };
        let wait = Duration::from_millis(rng.random_range(0..4));
        Self {
            page_size,
            capacity,
            synced,
            tail,
            dropped,
            wait,
        }
    }
}

/// What the runs of one case saw, for the witness counts.
#[derive(Default, Debug)]
struct Seen {
    dropped: u64,
    dropped_and_grown: u64,
    completed: u64,
}

impl Seen {
    fn add(&mut self, dropped: bool, size: Option<u64>, inputs: &Inputs) {
        let size = size.expect("no storage failure is injected");
        if dropped {
            self.dropped += 1;
            if size > inputs.synced.len() as u64 {
                self.dropped_and_grown += 1;
            }
        } else {
            self.completed += 1;
        }
    }
}

#[test]
fn p1_crash() {
    let mut seen = Seen::default();
    for seed in 0..SEEDS {
        let i = Inputs::new(seed);
        let (dropped, checkpoint) = Runner::new(Config::default().with_seed(seed))
            .start_and_recover(|context| {
                p1_before(
                    context,
                    PARTITION,
                    NAME,
                    i.page_size,
                    i.capacity,
                    &i.synced,
                    &i.tail,
                    i.dropped,
                    i.wait,
                )
            });
        let size = Runner::from(checkpoint).start(|context| {
            p1_after(
                context,
                PARTITION,
                NAME,
                i.page_size,
                i.capacity,
                &i.synced,
                &i.tail,
            )
        });
        seen.add(dropped, size, &i);
    }
    println!("p1_crash: {seen:?}");
    assert!(seen.dropped > 0 && seen.completed > 0);
}

/// The crash of a run retains each unsynced write in part, as a prefix or as a subset of its
/// bytes, so that the bytes of the dropped operation can survive the crash.
#[test]
fn p1_crash_retaining() {
    let mut seen = Seen::default();
    for seed in 0..SEEDS {
        let i = Inputs::new(seed);
        let mode = if seed % 2 == 0 {
            PartialWriteMode::Prefix
        } else {
            PartialWriteMode::Subset
        };
        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: Probability::new(0, 100).unwrap(),
            retention_rate: Probability::new(1 + seed % 99, 100).unwrap(),
            mode,
        });
        let config = Config::default()
            .with_seed(seed)
            .with_storage_fault_config(faults);
        let (dropped, checkpoint) = Runner::new(config).start_and_recover(|context| {
            p1_before(
                context,
                PARTITION,
                NAME,
                i.page_size,
                i.capacity,
                &i.synced,
                &i.tail,
                i.dropped,
                i.wait,
            )
        });
        let size = Runner::from(checkpoint).start(|context| {
            p1_after(
                context,
                PARTITION,
                NAME,
                i.page_size,
                i.capacity,
                &i.synced,
                &i.tail,
            )
        });
        seen.add(dropped, size, &i);
    }
    println!("p1_crash_retaining: {seen:?}");
    assert!(seen.dropped > 0 && seen.dropped_and_grown > 0 && seen.completed > 0);
}

#[test]
fn p1_reopen() {
    let mut seen = Seen::default();
    for seed in 0..SEEDS {
        let i = Inputs::new(seed);
        let (dropped, size) =
            Runner::new(Config::default().with_seed(seed)).start(|context| async {
                let dropped = p1_before(
                    context.child("before"),
                    PARTITION,
                    NAME,
                    i.page_size,
                    i.capacity,
                    &i.synced,
                    &i.tail,
                    i.dropped,
                    i.wait,
                )
                .await;
                let size = p1_after(
                    context,
                    PARTITION,
                    NAME,
                    i.page_size,
                    i.capacity,
                    &i.synced,
                    &i.tail,
                )
                .await;
                (dropped, size)
            });
        seen.add(dropped, size, &i);
    }
    println!("p1_reopen: {seen:?}");
    assert!(seen.dropped > 0 && seen.dropped_and_grown > 0 && seen.completed > 0);
}

/// P1 before the crash without the sync: the synced bytes are not durable.
async fn unsynced<E: Storage + Clock>(context: E, i: &Inputs) {
    let cache = CacheRef::new(i.page_size, NonZeroUsize::new(4).unwrap());
    let (blob, size) = context.open(PARTITION, NAME).await.unwrap();
    let writer = Writer::new(blob, size, i.capacity, cache).await.unwrap();
    let (writer, _) = writer.append(&i.synced).await.unwrap();
    let _ = writer.append(&i.tail).await.unwrap();
}

#[test]
fn p1_refuses_a_missing_sync() {
    let mut failed = 0;
    for seed in 0..SEEDS {
        let i = Inputs::new(seed);
        let (_, checkpoint) = Runner::new(Config::default().with_seed(seed))
            .start_and_recover(|context| async { unsynced(context, &i).await });
        let after = catch_unwind(AssertUnwindSafe(|| {
            Runner::from(checkpoint).start(|context| {
                p1_after(
                    context,
                    PARTITION,
                    NAME,
                    i.page_size,
                    i.capacity,
                    &i.synced,
                    &i.tail,
                )
            })
        }));
        if after.is_err() {
            failed += 1;
        }
    }
    println!("p1_refuses_a_missing_sync: {failed} of {SEEDS} seeds panic");
    assert!(failed > 0);
}
