//! Recover every missing shard from the same k parity shards with reusable plans.

use super::{cases, input, sizes};
use commonware_coding_reed_solomon::{Plan, Workspace};
use commonware_cryptography::reed_solomon as reference;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

fn benchmark(c: &mut Criterion) {
    for (k, m) in cases() {
        for &bytes in sizes() {
            let name = |implementation| {
                format!(
                    "{}/implementation={implementation} k={k} m={m} bytes={bytes}",
                    module_path!()
                )
            };

            // Both decoders read parity produced by the reference encoder.
            let data = input(k * bytes);
            let mut encoder = reference::Encoder::new(k, m, bytes).unwrap();
            for shard in data.chunks_exact(bytes) {
                encoder.add_original_shard(shard).unwrap();
            }
            let parity = encoder.encode().unwrap();
            let inputs: Vec<_> = parity.recovery_iter().take(k).collect();

            // Each iteration includes loading the inputs and rebuilding all missing positions.
            let mut decoder = reference::Decoder::new(k, m, bytes).unwrap();
            let plan = reference::Plan::new(k, m, [], 0..k).unwrap();
            c.bench_function(&name("cryptography"), |b| {
                b.iter(|| {
                    for (i, shard) in inputs.iter().enumerate() {
                        decoder.add_recovery_shard(i, shard).unwrap();
                    }
                    black_box(decoder.decode_with_recovery_plan(&plan).unwrap().unwrap());
                })
            });
            let plan = Plan::decode(k, m, k..2 * k).unwrap();
            let mut work = Workspace::default();
            c.bench_function(&name("simd"), |b| {
                b.iter(|| {
                    let _ = black_box(plan.apply(&inputs, &mut work).unwrap());
                })
            });
        }
    }
}

criterion_group!(benches, benchmark);
