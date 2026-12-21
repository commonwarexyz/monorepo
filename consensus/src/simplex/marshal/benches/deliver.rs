//! Time from the report of a finalization to the delivery of its block to the application,
//! with and without callers looking up stored blocks.

use super::utils::{Node, calls, percentile, run, stop, stored};
use criterion::{Criterion, criterion_group};

fn bench_deliver(c: &mut Criterion) {
    for &blocks in stored() {
        for readers in [0u64, 8] {
            c.bench_function(
                &format!(
                    "{}/blocks={blocks} readers={readers} stat=p50",
                    module_path!()
                ),
                |b| {
                    b.iter_custom(|iters| {
                        run(move |context| async move {
                            // Start marshal and the callers that look up stored blocks.
                            let (node, mut finalizer) = Node::start(&context, blocks).await;
                            let reading = node.readers(&context, readers, 0..);

                            // Finalize one block at a time and time each delivery.
                            let mut deliveries = Vec::new();
                            for _ in 0..calls(iters, 256) {
                                deliveries.push(finalizer.finalize().await);
                            }

                            // Stop the callers while marshal still runs.
                            stop(reading).await;
                            percentile(&mut deliveries, 50, iters)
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
    targets = bench_deliver
}
