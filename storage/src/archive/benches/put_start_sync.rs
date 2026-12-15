//! Latency of a put followed by start_sync, alone and while tasks read through readers.

use super::utils::{
    Archive, ITEMS_PER_SECTION, Key, Reader, Val, Variant, report_calls, typical_total,
};
use commonware_runtime::{
    Runner as _, Spawner as _, Supervisor as _,
    benchmarks::{context, tokio},
    tokio::{Config, Context, Runner},
};
use commonware_storage::archive::Archive as _;
use commonware_utils::{NZUsize, TestRng, sync::Barrier, test_rng};
use criterion::{Criterion, async_executor::AsyncExecutor as _, criterion_group};
use rand::Rng;
use std::{
    hint::black_box,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Size of each value in bytes.
const VALUE_SIZE: usize = 1024;

/// Items stored in each of the first two sections before the timed writes.
const PREFILL: u64 = 2048;

/// First index of the section that receives the timed writes.
const TIP: u64 = ITEMS_PER_SECTION;

/// Tasks that read while the writes are timed.
const READERS: u64 = 8;

/// Worker threads of each runtime, enough for the writer and every reading task to run at once.
const WORKERS: NonZeroUsize = NZUsize!(12);

/// Partition prefix of a second archive that shares nothing with the measured one.
const OTHER: &str = "archive-bench-other";

/// What the reading tasks read while the writes are timed.
#[derive(Clone, Copy)]
enum Reads {
    /// No task reads.
    None,
    /// Items of the measured archive in the section before the one being written.
    History,
    /// Items of the measured archive in the section being written.
    Tip,
    /// Items of a second archive.
    Other,
}

/// The cases measured, as what the tasks read and whether they run on the writer's runtime.
///
/// The writer hands every write to the runtime's blocking threads and waits to be scheduled
/// again, so tasks that keep the same runtime busy delay it whatever they read. Reading a
/// second archive, and reading from a runtime of their own, separate that delay from any cost
/// of reading the measured archive.
///
/// ```text
///                           tasks on the writer's runtime   tasks on their own runtime
/// measured, older section   history, shared                 history, own
/// measured, written section                                 tip, own
/// second archive            other, shared                   other, own
/// ```
///
/// The immutable archive keeps every value in one file, so its history and tip differ only in
/// the file that holds their cursors.
const CASES: [(Reads, bool, &str); 6] = [
    (Reads::None, true, "readers=0 reads=none runtime=shared"),
    (
        Reads::History,
        true,
        "readers=8 reads=history runtime=shared",
    ),
    (Reads::Other, true, "readers=8 reads=other runtime=shared"),
    (Reads::History, false, "readers=8 reads=history runtime=own"),
    (Reads::Tip, false, "readers=8 reads=tip runtime=own"),
    (Reads::Other, false, "readers=8 reads=other runtime=own"),
];

/// Store the items an archive starts with and sync it.
async fn prefill(mut archive: Archive, rng: &mut TestRng, value: &Val) -> Archive {
    let mut key = [0u8; 64];
    for index in (0..PREFILL).chain(TIP..TIP + PREFILL) {
        rng.fill_bytes(&mut key);
        archive = archive.put(index, Key::new(key), value).await.unwrap();
    }
    archive.sync().await.unwrap()
}

/// Spawn the reading tasks on `ctx` and return once `stop` is set and all of them are done.
/// Each task reads the `PREFILL` items from `first` on through `reader` over and over.
async fn read_until(
    ctx: Context,
    reader: Reader,
    first: u64,
    stop: Arc<AtomicBool>,
    ready: Arc<Barrier>,
) {
    let tasks: Vec<_> = (0..READERS)
        .map(|task| {
            let reader = reader.clone();
            let stop = stop.clone();
            let ready = ready.clone();
            ctx.child("reader").spawn(move |_| async move {
                let mut offset = task * (PREFILL / READERS);
                // Establish reader activity before the writer starts its clock.
                black_box(reader.get(first + offset).await.unwrap());
                ready.wait().await;
                while !stop.load(Ordering::Relaxed) {
                    offset += 1;
                    black_box(reader.get(first + offset % PREFILL).await.unwrap());
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

/// Start a fresh archive so every timed write shares one section with the tip readers.
async fn measure(variant: Variant, reads: Reads, shared: bool, calls: &mut [Duration]) {
    // Open the measured archive and the archive the tasks read.
    let ctx = context::get::<Context>();
    let mut rng = test_rng();
    let mut value = vec![0u8; VALUE_SIZE];
    rng.fill_bytes(&mut value);
    let archive = Archive::init(ctx.child("archive"), variant, None).await;
    let mut archive = prefill(archive, &mut rng, &value).await;
    let other = match reads {
        Reads::Other => {
            let other = Archive::init_in(ctx.child("other"), variant, None, OTHER).await;
            Some(prefill(other, &mut rng, &value).await)
        }
        _ => None,
    };

    // Start the reading tasks, on this runtime or on one of their own. A
    // runtime of their own stores nothing, so it holds its own directory.
    let stop = Arc::new(AtomicBool::new(false));
    let reading = match reads {
        Reads::None => None,
        Reads::History => Some((archive.reader(), 0)),
        Reads::Tip => Some((archive.reader(), TIP)),
        Reads::Other => other.as_ref().map(|other| (other.reader(), 0)),
    };
    let mut on_runtime = None;
    let mut on_thread = None;
    if let Some((reader, first)) = reading {
        let stop = stop.clone();
        let ready = Arc::new(Barrier::new(READERS as usize + 1));
        let readers = ready.clone();
        if shared {
            on_runtime = Some(
                ctx.child("readers")
                    .spawn(move |ctx| read_until(ctx, reader, first, stop, readers)),
            );
        } else {
            on_thread = Some(thread::spawn(move || {
                Runner::new(Config::default().with_worker_threads(WORKERS))
                    .start(|ctx| read_until(ctx, reader, first, stop, readers));
            }));
        }
        ready.wait().await;
    }

    // Stop each timer before waiting for durability.
    let mut key = [0u8; 64];
    for (index, elapsed) in (TIP + PREFILL..).zip(calls) {
        rng.fill_bytes(&mut key);
        let key = Key::new(key);
        let start = Instant::now();
        let handle;
        (archive, handle) = archive.put_start_sync(index, key, &value).await.unwrap();
        *elapsed = start.elapsed();
        handle.await.unwrap();
    }

    // Stop the reading tasks before the archives are removed.
    stop.store(true, Ordering::Relaxed);
    if let Some(tasks) = on_runtime {
        tasks.await.unwrap();
    }
    if let Some(thread) = on_thread {
        thread.join().unwrap();
    }
    archive.destroy().await.unwrap();
    if let Some(other) = other {
        other.destroy().await.unwrap();
    }
}

fn bench_put_start_sync(c: &mut Criterion) {
    let runner = tokio::Runner::new(Config::default().with_worker_threads(WORKERS));
    for variant in [Variant::Prunable, Variant::Immutable] {
        for (reads, shared, params) in CASES {
            let id = format!("{}/variant={} {params}", module_path!(), variant.name());
            c.bench_function(&id, |b| {
                b.iter_custom(|iters| {
                    // A sample can outgrow the prefilled section. Keep the reader offsets
                    // fixed and collect every call before computing the sample statistic.
                    let mut calls = vec![Duration::ZERO; usize::try_from(iters).unwrap()];
                    for group in calls.chunks_mut((ITEMS_PER_SECTION - PREFILL) as usize) {
                        (&runner).block_on(measure(variant, reads, shared, group));
                    }
                    typical_total(&mut calls)
                });
            });
            report_calls(&id);
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_put_start_sync
}
