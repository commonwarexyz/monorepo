//! Benchmark for reading values back shortly after they were written, through the archive and the
//! reader it hands out, with a value cache that holds all of them and with one that holds a single
//! value.

use super::utils::prunable_config;
use commonware_bench::Inputs;
use commonware_runtime::{
    Supervisor as _,
    benchmarks::{context, tokio},
    tokio::Context,
};
use commonware_storage::{
    archive::{Archive as _, Identifier, prunable},
    journal::segmented::value_cache::ValueCache,
    translator::TwoCap,
};
use commonware_utils::{NZU64, NZUsize, sequence::FixedBytes, test_rng};
use criterion::{Criterion, criterion_group};
use rand::Rng as _;
use std::{hint::black_box, sync::Arc, time::Instant};

/// Bytes of values written, then read back once per iteration.
const BYTES_PER_ITERATION: usize = 64 * 1024 * 1024;

/// Items per section.
const ITEMS_PER_SECTION: u64 = 64;

/// Capacity of the value cache in values. Appended values fill only the cache's main queue, so
/// this is twice the values written at the smallest size, leaving room to hold all of them.
const CACHE_CAPACITY: usize = 2 * BYTES_PER_ITERATION / (64 * 1024);

type Key = FixedBytes<32>;

/// A value that clones by reference count, as blocks shared behind an `Arc` do.
type Value = Arc<Vec<u8>>;

fn value_sizes() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Smoke => &[64 * 1024],
        Inputs::Standard | Inputs::Full => &[64 * 1024, 1024 * 1024],
    }
}

/// How the timed reads reach the archive.
#[derive(Clone, Copy)]
enum Source {
    /// [commonware_storage::archive::Archive::get] by index.
    Archive,
    /// The reader the archive hands out.
    Reader,
}

impl Source {
    const ALL: [Self; 2] = [Self::Archive, Self::Reader];

    const fn name(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Reader => "reader",
        }
    }
}

async fn init(
    context: Context,
    cache: &ValueCache<Value>,
) -> prunable::Archive<TwoCap, Context, Key, Value> {
    let cfg = prunable_config(
        "archive-read-back",
        NZU64!(ITEMS_PER_SECTION),
        None,
        cache.clone(),
    );
    prunable::Archive::init(context, cfg).await.unwrap()
}

/// Read every index below `count` once through `source`.
async fn read(
    archive: &prunable::Archive<TwoCap, Context, Key, Value>,
    source: Source,
    count: u64,
) {
    match source {
        Source::Archive => {
            for index in 0..count {
                black_box(
                    archive
                        .get(Identifier::Index(index))
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
        }
        Source::Reader => {
            let reader = archive.reader();
            for index in 0..count {
                black_box(reader.get(index).await.unwrap().unwrap());
            }
        }
    }
}

fn bench_read_back(c: &mut Criterion) {
    let runner = tokio::Runner::default();
    for &size in value_sizes() {
        for (cached, source) in [false, true]
            .into_iter()
            .flat_map(|cached| Source::ALL.map(|source| (cached, source)))
        {
            let label = format!(
                "{}/value={} cache={} source={}",
                module_path!(),
                size,
                if cached { "all" } else { "one" },
                source.name(),
            );
            c.bench_function(&label, |b| {
                b.to_async(&runner).iter_custom(move |iters| async move {
                    let ctx = context::get::<Context>();
                    let capacity = if cached { CACHE_CAPACITY } else { 1 };
                    let cache = ValueCache::new(NZUsize!(capacity));
                    let mut archive = init(ctx.child("storage"), &cache).await;

                    // Write and sync the values, then time reading all of them back by index,
                    // `iters` times.
                    let count = (BYTES_PER_ITERATION / size) as u64;
                    let mut rng = test_rng();
                    for index in 0..count {
                        let mut key = [0u8; 32];
                        rng.fill_bytes(&mut key);
                        let mut value = vec![0u8; size];
                        rng.fill_bytes(&mut value);
                        archive = archive
                            .put(index, Key::new(key), &Arc::new(value))
                            .await
                            .unwrap();
                    }
                    archive = archive.sync().await.unwrap();
                    let start = Instant::now();
                    for _ in 0..iters {
                        read(&archive, source, count).await;
                    }
                    let elapsed = start.elapsed();
                    if cached {
                        // The cache served every read.
                        let stats = cache.stats();
                        assert_eq!((stats.hits, stats.misses), (count * iters, 0));
                    }
                    archive.destroy().await.unwrap();
                    elapsed
                });
            });
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_read_back
}
