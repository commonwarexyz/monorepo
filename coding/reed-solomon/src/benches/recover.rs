//! Recover all originals and the remaining parity from the first k parity shards.
//!
//! ```text
//! parity shard        first    second    ...    kth
//! reference index       0        1       ...    k - 1
//! wire index            k      k + 1     ...   2k - 1
//! ```

use super::{cases, input, sizes};
use commonware_coding_reed_solomon::{Plan, Workspace};
use commonware_cryptography::reed_solomon as reference;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Time input loading and reconstruction with the same erasure pattern.
/// Generate parity and build both recovery plans outside the timed loops.
fn benchmark(c: &mut Criterion) {
    for (k, m) in cases() {
        for &bytes in sizes() {
            let name = |implementation| {
                format!(
                    "{}/implementation={implementation} k={k} m={m} bytes={bytes}",
                    module_path!()
                )
            };

            // Give both decoders the same parity bytes from the reference encoder.
            let data = input(k * bytes);
            let mut encoder = reference::Encoder::new(k, m, bytes).unwrap();
            for shard in data.chunks_exact(bytes) {
                encoder.add_original_shard(shard).unwrap();
            }
            let parity = encoder.encode().unwrap();
            let inputs: Vec<_> = parity.recovery_iter().take(k).collect();

            // Ask the reference decoder to rebuild missing parity as well as originals.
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

            // Applying the plan rebuilds all missing shards before returning the iterator.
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
