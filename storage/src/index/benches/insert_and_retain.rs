use super::DummyMetrics;
use commonware_bench::Inputs;
use commonware_cryptography::{Hasher, Sha256};
use commonware_storage::{
    index::{Unordered, unordered},
    translator::FourCap,
};
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand::seq::SliceRandom;
use std::time::{Duration, Instant};

fn n_items() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Full => &[10_000, 50_000, 100_000, 500_000],
        _ => &[10_000, 50_000],
    }
}

fn bench_insert_and_retain(c: &mut Criterion) {
    for &items in n_items() {
        let mut rng = test_rng();
        let mut kvs = Vec::with_capacity(items);
        for i in 0..items {
            kvs.push((Sha256::hash(&[&i.to_be_bytes()]), i as u64));
        }
        kvs.shuffle(&mut rng);

        c.bench_function(&format!("{}/items={items}", module_path!()), |b| {
            let kvs_data = kvs.clone();
            b.iter_custom(move |iters| {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let mut index = unordered::Index::new(DummyMetrics, FourCap);
                    total += run_benchmark(&mut index, &kvs_data);
                }
                total
            });
        });
    }
}

fn run_benchmark<I: Unordered<Value = u64>>(
    index: &mut I,
    kvs: &[(<Sha256 as Hasher>::Digest, u64)],
) -> Duration {
    // Seed the index with initial values.
    for (k, v) in kvs {
        index.insert(k.as_ref(), *v);
    }

    // Overwrite every key using insert_and_retain: drop the old value, insert the new one.
    let start = Instant::now();
    for (k, v) in kvs {
        index.insert_and_retain(k.as_ref(), *v + 1, |old| *old != *v);
    }
    start.elapsed()
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_insert_and_retain
}
