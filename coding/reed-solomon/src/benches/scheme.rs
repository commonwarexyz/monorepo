//! Compare codecs with the same SHA-256 backend, then vary the hasher on the SIMD codec.

use super::{cases, input};
use commonware_bench::Inputs;
use commonware_coding::{Config, ReedSolomon as Reference, Scheme};
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_cryptography::Sha256;
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_sha2::Sha256 as NativeSha256;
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

/// Time encoding and recovery separately with one worker.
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

    // The sender builds the commitment and a proof for every shard.
    c.bench_function(&name("encode"), |b| {
        b.iter(|| {
            black_box(C::encode(cfg, data, &Sequential).unwrap());
        })
    });

    // Check independent proofs for the first k parity shards against one commitment.
    let k = cfg.minimum_shards.get();
    let (root, shards) = C::encode(cfg, data, &Sequential).unwrap();
    let parity: Vec<_> = (k..2 * k).map(|i| (i, &shards[usize::from(i)])).collect();
    let check = || C::check_many(cfg, &root, &parity, &Sequential);
    c.bench_function(&name("check_many"), |b| b.iter(check));

    // Recovery starts with checked shards and still has to recompute the root.
    let checked: Vec<_> = check().into_iter().map(Result::unwrap).collect();
    c.bench_function(&name("decode"), |b| {
        b.iter(|| {
            black_box(C::decode(cfg, &root, checked.iter(), &Sequential).unwrap());
        })
    });
}

/// Time a full round trip from parity and a separate decode from checked originals.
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

    // At 50 shards, raising the threshold from 16 to 17 doubles the FFT block size.
    // The 250-shard round trip and the originals-only case use the same layout.
    for cfg in [config(16, 34), config(17, 33), config(83, 167)] {
        let k = cfg.minimum_shards.get();
        c.bench_function(&name("round_trip", &cfg), |b| {
            b.iter(|| {
                // Time the sender's proof generation as part of the round trip.
                let (root, shards) = C::encode(&cfg, data, strategy).unwrap();

                // The receiver checks a batch of k parity shards and recovers all originals.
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
                // Prepare fresh checked originals outside the timed decode.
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
    // Vary payload size and shard count independently in the single-worker cases.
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
            sequential::<ReedSolomon<NativeSha256>>(c, "simd_sha256", &cfg, &data);
            sequential::<ReedSolomon<Blake3>>(c, "simd_blake3", &cfg, &data);
        }
    }

    // Use the same worker pool and payload for every codec and hasher.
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
        parallel::<ReedSolomon<NativeSha256>>(c, "simd_sha256", &data, workers, &strategy);
        parallel::<ReedSolomon<Blake3>>(c, "simd_blake3", &data, workers, &strategy);
    }
}

criterion_group!(benches, benchmark);
