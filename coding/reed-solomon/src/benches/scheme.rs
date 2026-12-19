//! Matched SHA-256 benchmarks for the authenticated coding schemes.

use super::{cases, input};
use commonware_bench::Inputs;
use commonware_coding::{Config, ReedSolomon as Reference, Scheme};
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_cryptography::Sha256;
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::{NZU16, NZUsize};
use criterion::{BatchSize, Criterion, criterion_group};
use std::hint::black_box;

const fn config(k: u16, m: u16) -> Config {
    Config {
        minimum_shards: NZU16!(k),
        extra_shards: NZU16!(m),
    }
}

fn sequential<C: Scheme>(c: &mut Criterion, implementation: &str, cfg: &Config, data: &[u8]) {
    let name = |op| {
        format!(
            "{}/op={op} implementation={implementation} k={} m={} bytes={}",
            module_path!(),
            cfg.minimum_shards,
            cfg.extra_shards,
            data.len()
        )
    };
    c.bench_function(&name("encode"), |b| {
        b.iter(|| {
            black_box(C::encode(cfg, data, &Sequential).unwrap());
        })
    });

    // Isolate decode by verifying the first k parity shards before timing.
    let k = cfg.minimum_shards.get();
    let (root, shards) = C::encode(cfg, data, &Sequential).unwrap();
    let checked: Vec<_> = (k..2 * k)
        .map(|i| C::check(cfg, &root, i, &shards[usize::from(i)], &Sequential).unwrap())
        .collect();
    c.bench_function(&name("decode"), |b| {
        b.iter(|| {
            black_box(C::decode(cfg, &root, checked.iter(), &Sequential).unwrap());
        })
    });
}

fn parallel<C: Scheme>(
    c: &mut Criterion,
    implementation: &str,
    data: &[u8],
    workers: usize,
    strategy: &Rayon,
) {
    let name = |op, cfg: &Config| {
        format!(
            "{}/op={op} implementation={implementation} k={} m={} bytes={} workers={workers}",
            module_path!(),
            cfg.minimum_shards,
            cfg.extra_shards,
            data.len()
        )
    };

    // Include all proofs, batch verification and recovery with no originals.
    for cfg in [config(16, 34), config(17, 33), config(83, 167)] {
        let k = cfg.minimum_shards.get();
        c.bench_function(&name("round_trip", &cfg), |b| {
            b.iter(|| {
                let (root, shards) = C::encode(&cfg, data, strategy).unwrap();
                let parity: Vec<_> = (k..2 * k).map(|i| (i, &shards[usize::from(i)])).collect();
                let checked: Vec<_> = C::check_many(&cfg, &root, &parity, strategy)
                    .into_iter()
                    .map(Result::unwrap)
                    .collect();
                C::decode(&cfg, &root, checked.iter(), strategy).unwrap()
            })
        });
    }

    // With all originals, decode must still regenerate parity to verify the root.
    let cfg = config(83, 167);
    c.bench_function(&name("originals", &cfg), |b| {
        b.iter_batched(
            || {
                let (root, shards) = C::encode(&cfg, data, strategy).unwrap();
                let checked: Vec<_> = (0..cfg.minimum_shards.get())
                    .map(|i| C::check(&cfg, &root, i, &shards[usize::from(i)], strategy).unwrap())
                    .collect();
                (root, checked)
            },
            |(root, checked)| C::decode(&cfg, &root, checked.iter(), strategy).unwrap(),
            BatchSize::PerIteration,
        )
    });
}

fn benchmark(c: &mut Criterion) {
    let sizes: &[usize] = match Inputs::current() {
        Inputs::Smoke => &[1024],
        Inputs::Standard => &[1 << 20],
        Inputs::Full => &[1 << 16, 1 << 20, 4 << 20],
    };
    for &bytes in sizes {
        let data = input(bytes);
        for (k, m) in cases() {
            let cfg = config(k as u16, m as u16);
            sequential::<Reference<Sha256>>(c, "coding", &cfg, &data);
            sequential::<ReedSolomon<Sha256>>(c, "simd", &cfg, &data);
        }
    }

    // Share the same worker pool and payload across both implementations.
    let (bytes, workers): (_, &[usize]) = match Inputs::current() {
        Inputs::Smoke => (1024, &[2]),
        Inputs::Standard => (1 << 23, &[16]),
        Inputs::Full => (1 << 23, &[8, 16]),
    };
    let data = input(bytes);
    for &workers in workers {
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(workers))).unwrap();
        parallel::<Reference<Sha256>>(c, "coding", &data, workers, &strategy);
        parallel::<ReedSolomon<Sha256>>(c, "simd", &data, workers, &strategy);
    }
}

criterion_group!(benches, benchmark);
