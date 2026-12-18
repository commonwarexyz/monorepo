//! Cost of reading values by index from an archive that was just opened and from a warm one.

use super::utils::{Archive, Key, Variant};
use commonware_bench::Inputs;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    benchmarks::{context, tokio},
    tokio::{Config, Context, Runner},
};
use commonware_storage::archive::{Archive as _, Identifier};
use commonware_utils::{TestRng, test_rng};
use criterion::{Criterion, criterion_group};
use rand::{Rng, RngExt as _};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

/// Size of each value in bytes.
const VALUE_SIZE: usize = 1024;

/// Items pre-loaded into the archive.
fn n_items() -> u64 {
    match Inputs::current() {
        Inputs::Smoke => 1_000,
        Inputs::Standard => 10_000,
        Inputs::Full => 100_000,
    }
}

/// Reads per iteration.
fn n_reads() -> usize {
    match Inputs::current() {
        Inputs::Smoke => 100,
        Inputs::Standard | Inputs::Full => 1_000,
    }
}

/// What a read goes through.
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

/// State of the archive when the timed reads start.
#[derive(Clone, Copy)]
enum Cache {
    /// Every timed read repeats an earlier read of the same open archive.
    Hot,
    /// The archive was opened just before the timed reads and nothing was read from it.
    Cold,
}

impl Cache {
    const ALL: [Self; 2] = [Self::Hot, Self::Cold];

    const fn name(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Cold => "cold",
        }
    }
}

/// Store `items` values at consecutive indices and sync once.
async fn fill(mut archive: Archive, items: u64) {
    let mut rng = test_rng();
    let mut key = [0u8; 64];
    let mut value = vec![0u8; VALUE_SIZE];
    for index in 0..items {
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut value);
        archive = archive.put(index, Key::new(key), &value).await.unwrap();
    }
    archive.sync().await.unwrap();
}

/// Distinct indices to read, in random order.
fn select_indices(reads: usize) -> Vec<u64> {
    let mut rng = TestRng::new(42);
    let mut indices: Vec<u64> = (0..n_items()).collect();
    for i in 0..reads {
        let j = rng.random_range(i..indices.len());
        indices.swap(i, j);
    }
    indices.truncate(reads);
    indices
}

/// Read every index once through `source`.
async fn read(archive: &Archive, source: Source, indices: &[u64]) {
    match source {
        Source::Archive => {
            for index in indices {
                black_box(
                    archive
                        .get(Identifier::Index(*index))
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
        }
        Source::Reader => {
            let reader = archive.reader();
            for index in indices {
                black_box(reader.get(*index).await.unwrap());
            }
        }
    }
}

fn bench_read_index(c: &mut Criterion) {
    let cfg = Config::default();
    let runner = tokio::Runner::new(cfg.clone());
    for variant in [Variant::Prunable, Variant::Immutable] {
        let mut initialized = false;
        for cache in Cache::ALL {
            for source in Source::ALL {
                c.bench_function(
                    &format!(
                        "{}/variant={} source={} cache={} items={} reads={}",
                        module_path!(),
                        variant.name(),
                        source.name(),
                        cache.name(),
                        n_items(),
                        n_reads(),
                    ),
                    |b| {
                        // Populate the archive before the first sample of this variant.
                        if !initialized {
                            Runner::new(cfg.clone()).start(|ctx| async move {
                                fill(Archive::init(ctx, variant, None).await, n_items()).await;
                            });
                            initialized = true;
                        }

                        b.to_async(&runner).iter_custom(move |iters| async move {
                            let ctx = context::get::<Context>();
                            let indices = select_indices(n_reads());
                            match cache {
                                Cache::Hot => {
                                    // Read every index once before timing.
                                    let archive =
                                        Archive::init(ctx.child("archive"), variant, None).await;
                                    read(&archive, source, &indices).await;

                                    let start = Instant::now();
                                    for _ in 0..iters {
                                        read(&archive, source, &indices).await;
                                    }
                                    start.elapsed()
                                }
                                Cache::Cold => {
                                    // Open the archive again before each timed pass.
                                    let mut total = Duration::ZERO;
                                    for _ in 0..iters {
                                        let archive =
                                            Archive::init(ctx.child("archive"), variant, None)
                                                .await;
                                        let start = Instant::now();
                                        read(&archive, source, &indices).await;
                                        total += start.elapsed();
                                    }
                                    total
                                }
                            }
                        });
                    },
                );
            }
        }

        // Remove the stored data.
        if initialized {
            Runner::new(cfg.clone()).start(|ctx| async move {
                Archive::init(ctx, variant, None)
                    .await
                    .destroy()
                    .await
                    .unwrap();
            });
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_read_index
}
