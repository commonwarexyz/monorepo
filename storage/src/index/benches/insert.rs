use super::DummyMetrics;
use commonware_bench::Inputs;
use commonware_cryptography::{Hasher, Sha256};
use commonware_storage::{
    index::{Unordered, ordered, partitioned, unordered},
    translator::{Cap, EightCap, Hashed},
};
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand::seq::SliceRandom;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
enum Variant {
    Ordered,
    Unordered,
    PartitionedOrdered1,
    PartitionedOrdered2,
    PartitionedUnordered1,
    PartitionedUnordered2,
    HashedUnordered,
    HashedPartitionedUnordered1,
    HashedPartitionedUnordered2,
}

impl Variant {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ordered => "ordered",
            Self::Unordered => "unordered",
            Self::PartitionedOrdered1 => "partitioned_ordered_1",
            Self::PartitionedOrdered2 => "partitioned_ordered_2",
            Self::PartitionedUnordered1 => "partitioned_unordered_1",
            Self::PartitionedUnordered2 => "partitioned_unordered_2",
            Self::HashedUnordered => "hashed_unordered",
            Self::HashedPartitionedUnordered1 => "hashed_partitioned_unordered_1",
            Self::HashedPartitionedUnordered2 => "hashed_partitioned_unordered_2",
        }
    }
}

const VARIANTS: [Variant; 9] = [
    Variant::Ordered,
    Variant::Unordered,
    Variant::PartitionedOrdered1,
    Variant::PartitionedOrdered2,
    Variant::PartitionedUnordered1,
    Variant::PartitionedUnordered2,
    Variant::HashedUnordered,
    Variant::HashedPartitionedUnordered1,
    Variant::HashedPartitionedUnordered2,
];

fn n_items() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Full => &[10_000, 50_000, 100_000, 500_000, 1_000_000],
        _ => &[10_000, 50_000],
    }
}

fn bench_insert(c: &mut Criterion) {
    for &items in n_items() {
        // Setup items
        let mut rng = test_rng();
        let mut kvs = Vec::with_capacity(items);
        for i in 0..items {
            kvs.push((Sha256::hash(&[&i.to_be_bytes()]), i as u64));
        }
        // Shuffle items and setup Index
        kvs.shuffle(&mut rng);
        for variant in VARIANTS {
            let label = format!(
                "{}/variant={} items={}",
                module_path!(),
                variant.name(),
                items,
            );
            c.bench_function(&label, |b| {
                let kvs_data = kvs.clone();
                b.iter_custom(move |iters| {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        match variant {
                            Variant::Ordered => {
                                let mut index = ordered::Index::new(DummyMetrics, EightCap);
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::Unordered => {
                                let mut index = unordered::Index::new(DummyMetrics, EightCap);
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::PartitionedOrdered1 => {
                                let mut index = partitioned::ordered::Index::<_, _, 1>::new(
                                    DummyMetrics,
                                    Cap::<7>::new(),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::PartitionedOrdered2 => {
                                let mut index = partitioned::ordered::Index::<_, _, 2>::new(
                                    DummyMetrics,
                                    Cap::<6>::new(),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::PartitionedUnordered1 => {
                                let mut index = partitioned::unordered::Index::<_, _, 1>::new(
                                    DummyMetrics,
                                    Cap::<7>::new(),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::PartitionedUnordered2 => {
                                let mut index = partitioned::unordered::Index::<_, _, 2>::new(
                                    DummyMetrics,
                                    Cap::<6>::new(),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::HashedUnordered => {
                                let mut index = unordered::Index::new(
                                    DummyMetrics,
                                    Hashed::from_seed(0, EightCap),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::HashedPartitionedUnordered1 => {
                                let mut index = partitioned::unordered::Index::<_, _, 1>::new(
                                    DummyMetrics,
                                    Hashed::from_seed(0, Cap::<7>::new()),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                            Variant::HashedPartitionedUnordered2 => {
                                let mut index = partitioned::unordered::Index::<_, _, 2>::new(
                                    DummyMetrics,
                                    Hashed::from_seed(0, Cap::<6>::new()),
                                );
                                total += run_benchmark(&mut index, &kvs_data);
                            }
                        };
                    }
                    total
                });
            });
        }
    }
}

fn run_benchmark<I: Unordered<Value = u64>>(
    index: &mut I,
    kvs: &[(<Sha256 as Hasher>::Digest, u64)],
) -> Duration {
    let start = Instant::now();
    for (k, v) in kvs {
        index.insert(k.as_ref(), *v);
    }
    start.elapsed()
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_insert
}
