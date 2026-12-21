//! Compare uniform keys with three orders of the same distinct keys in one partition.
//! Ascending inserts append, descending inserts shift every later entry in a leaf,
//! and hash order exercises interior splits and random lookups.

use super::DummyMetrics;
use commonware_bench::Inputs;
use commonware_cryptography::{Hasher, Sha256};
use commonware_storage::{
    index::{Unordered, partitioned},
    translator::Cap,
};
use criterion::{Criterion, criterion_group};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn n_items() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Full => &[10_000, 50_000, 200_000],
        Inputs::Standard => &[10_000, 50_000],
        Inputs::Smoke => &[1_000],
    }
}

fn new_index() -> partitioned::ordered::Index<Cap<6>, u64, 2> {
    partitioned::ordered::Index::new(DummyMetrics, Cap::<6>::new())
}

fn run_insert(keys: &[[u8; 8]]) -> Duration {
    let mut index = new_index();
    let start = Instant::now();
    for (i, k) in keys.iter().enumerate() {
        index.insert(k, i as u64);
    }
    start.elapsed()
}

fn bench_distribution(c: &mut Criterion, dist: &str, keys: &[[u8; 8]]) {
    let items = keys.len();
    c.bench_function(
        &format!("{}/op=insert dist={dist} items={items}", module_path!()),
        |b| {
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    total += run_insert(keys);
                }
                total
            });
        },
    );

    // Build once so each lookup sample measures only `get`.
    let mut index = new_index();
    for (i, k) in keys.iter().enumerate() {
        index.insert(k, i as u64);
    }
    c.bench_function(
        &format!("{}/op=lookup dist={dist} items={items}", module_path!()),
        |b| {
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    for k in keys {
                        for v in index.get(k) {
                            black_box(v);
                        }
                    }
                    total += start.elapsed();
                }
                total
            });
        },
    );
}

fn bench_grinding(c: &mut Criterion) {
    for &items in n_items() {
        // Hash the whole key for the uniform control.
        let mut keys: Vec<[u8; 8]> = (0..items as u64)
            .map(|i| {
                Sha256::hash(&[&i.to_be_bytes()]).as_ref()[..8]
                    .try_into()
                    .unwrap()
            })
            .collect();
        bench_distribution(c, "uniform", &keys);

        // Zero just the partition prefix, preserving the random order of the suffixes.
        for key in &mut keys {
            key[..2].fill(0);
        }
        bench_distribution(c, "grinding", &keys);

        // Replay the same distinct suffixes in both extreme insertion orders.
        keys.sort_unstable();
        assert!(keys.windows(2).all(|pair| pair[0] != pair[1]));
        bench_distribution(c, "ascending", &keys);
        keys.reverse();
        bench_distribution(c, "descending", &keys);
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_grinding
}
