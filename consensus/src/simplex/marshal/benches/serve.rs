//! Throughput of peer requests for a stored finalized height, reported as the time per request.
//!
//! No network is involved. A request enters marshal through its resolver handler, which is
//! the call the resolver engine makes for a request it received from a peer.

use super::utils::{Node, operations, run, scaled, stored};
use criterion::{Criterion, criterion_group};
use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
use std::time::Instant;

fn bench_serve(c: &mut Criterion) {
    for &blocks in stored() {
        for concurrent in [1u64, 64] {
            c.bench_function(
                &format!("{}/blocks={blocks} concurrent={concurrent}", module_path!()),
                |b| {
                    b.iter_custom(|iters| {
                        run(move |context| async move {
                            let (mut node, _) = Node::start(&context, blocks).await;

                            // Keep up to `concurrent` requests in flight, one batch after
                            // another.
                            let mut rng = StdRng::seed_from_u64(0);
                            let requests = operations(iters);
                            let mut remaining = requests;
                            let start = Instant::now();
                            while remaining > 0 {
                                let batch = remaining.min(concurrent);
                                let responses: Vec<_> = (0..batch)
                                    .map(|_| node.request(rng.random_range(1..=blocks)))
                                    .collect();
                                for response in responses {
                                    response.await.expect("a stored height must be served");
                                }
                                remaining -= batch;
                            }
                            scaled(start.elapsed(), requests, iters)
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
    targets = bench_serve
}
