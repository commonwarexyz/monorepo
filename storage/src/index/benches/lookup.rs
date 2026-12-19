use super::{Digest, DummyMetrics};
use commonware_bench::Inputs;
use commonware_cryptography::{Hasher, Sha256};
use commonware_storage::{
    index::{Unordered, partitioned, unordered},
    translator::{Cap, EightCap, FourCap, OneCap, Translator, TwoCap},
};
use commonware_utils::TestRng;
use criterion::{Criterion, criterion_group};
use rand::seq::SliceRandom;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn n_items() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Full => &[10_000, 50_000, 100_000, 500_000, 1_000_000],
        _ => &[10_000, 50_000],
    }
}

fn run_lookup<T: Translator>(
    c: &mut Criterion,
    translator: T,
    name: &str,
    items: usize,
    keys: &[Digest],
) {
    // Populate the index
    let mut index = unordered::Index::new(DummyMetrics, translator);
    for (i, key) in keys.iter().enumerate().take(items) {
        index.insert(key.as_ref(), i as u64);
    }

    // Shuffle lookup order
    let mut rng = TestRng::new(1);
    let mut lookup_keys: Vec<_> = keys.iter().take(items).cloned().collect();
    lookup_keys.shuffle(&mut rng);

    let label = format!("{}/translator={name} items={items}", module_path!());
    c.bench_function(&label, |b| {
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                let start = Instant::now();
                for key in &lookup_keys {
                    black_box(index.get(key.as_ref()).next().is_some());
                }
                total += start.elapsed();
            }
            total
        });
    });
}

/// Benchmark `get` on an index the caller constructs, after populating it with `items` keys.
fn run_lookup_prebuilt<I: Unordered<Value = u64>>(
    c: &mut Criterion,
    mut index: I,
    name: &str,
    items: usize,
    keys: &[Digest],
) {
    for (i, key) in keys.iter().enumerate().take(items) {
        index.insert(key.as_ref(), i as u64);
    }

    let mut rng = TestRng::new(1);
    let mut lookup_keys: Vec<_> = keys.iter().take(items).cloned().collect();
    lookup_keys.shuffle(&mut rng);

    let label = format!("{}/variant={name} items={items}", module_path!());
    c.bench_function(&label, |b| {
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                let start = Instant::now();
                for key in &lookup_keys {
                    black_box(index.get(key.as_ref()).next().is_some());
                }
                total += start.elapsed();
            }
            total
        });
    });
}

fn bench_lookup(c: &mut Criterion) {
    let max_items = *n_items().last().unwrap();
    let keys: Vec<_> = (0..max_items)
        .map(|i| Sha256::hash(&[&i.to_be_bytes()]))
        .collect();

    for &items in n_items() {
        // Sweep translators and benchmark both partitioned variants at P=2. The P=3 / huge-scale
        // lookup characterization lives in the standalone `index_scale` bench.
        run_lookup(c, OneCap, "one_cap", items, &keys);
        run_lookup(c, TwoCap, "two_cap", items, &keys);
        run_lookup(c, FourCap, "four_cap", items, &keys);
        run_lookup(c, EightCap, "eight_cap", items, &keys);
        run_lookup_prebuilt(
            c,
            partitioned::ordered::Index::<_, _, 2>::new(DummyMetrics, Cap::<6>::new()),
            "partitioned_ordered_2",
            items,
            &keys,
        );
        run_lookup_prebuilt(
            c,
            partitioned::unordered::Index::<_, _, 2>::new(DummyMetrics, Cap::<6>::new()),
            "partitioned_unordered_2",
            items,
            &keys,
        );
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_lookup,
}
