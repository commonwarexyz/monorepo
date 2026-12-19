//! Encode the same original shards with both GF(2^16) implementations.

use super::{cases, input, sizes};
use commonware_coding_reed_solomon::{Plan, Workspace};
use commonware_cryptography::reed_solomon::Encoder;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

fn benchmark(c: &mut Criterion) {
    for (k, m) in cases() {
        for &bytes in sizes() {
            let data = input(k * bytes);
            let shards: Vec<_> = data.chunks_exact(bytes).collect();
            let name = |implementation| {
                format!(
                    "{}/implementation={implementation} k={k} m={m} bytes={bytes}",
                    module_path!()
                )
            };

            // Both encoders reuse their scratch allocation between iterations.
            let mut encoder = Encoder::new(k, m, bytes).unwrap();
            c.bench_function(&name("cryptography"), |b| {
                b.iter(|| {
                    for shard in &shards {
                        encoder.add_original_shard(shard).unwrap();
                    }
                    black_box(encoder.encode().unwrap());
                })
            });
            let plan = Plan::encode(k, m).unwrap();
            let mut work = Workspace::default();
            c.bench_function(&name("simd"), |b| {
                b.iter(|| {
                    let _ = black_box(plan.apply(&shards, &mut work).unwrap());
                })
            });
        }
    }
}

criterion_group!(benches, benchmark);
