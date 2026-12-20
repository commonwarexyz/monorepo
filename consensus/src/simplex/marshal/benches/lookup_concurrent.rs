//! Throughput of lookups of stored blocks by height from concurrent callers, reported as the
//! time per lookup.

use super::utils::{Node, operations, run, scaled, stored};
use criterion::{Criterion, criterion_group};
use futures::future::join_all;
use std::time::Instant;

fn bench_lookup_concurrent(c: &mut Criterion) {
    for &blocks in stored() {
        for callers in [1u64, 8, 64] {
            c.bench_function(
                &format!("{}/blocks={blocks} callers={callers}", module_path!()),
                |b| {
                    b.iter_custom(|iters| {
                        run(move |context| async move {
                            let (node, _) = Node::start(&context, blocks).await;

                            // Every caller is its own task and makes the same number of
                            // lookups, one after another.
                            let each = operations(iters).div_ceil(callers);
                            let start = Instant::now();
                            let tasks = node.readers(&context, callers, 0..each);
                            for task in join_all(tasks).await {
                                task.expect("caller must finish");
                            }
                            scaled(start.elapsed(), each * callers, iters)
                        })
                    });
                },
            );
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_lookup_concurrent
}
