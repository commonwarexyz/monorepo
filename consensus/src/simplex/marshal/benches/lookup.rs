//! Latency of one lookup of a stored block by height, with the actor idle or finalizing.
//!
//! The caller issues one lookup after another, so a stalled lookup delays the ones behind it
//! without adding slow samples. The mean shows that time. The percentiles alone do not.

use super::utils::{Node, calls, mean, percentile, run, stop, stored};
use commonware_runtime::Supervisor as _;
use criterion::{Criterion, criterion_group};

fn bench_lookup(c: &mut Criterion) {
    for &blocks in stored() {
        for actor in ["idle", "busy"] {
            for stat in ["mean", "p50", "p99"] {
                c.bench_function(
                    &format!(
                        "{}/blocks={blocks} actor={actor} stat={stat}",
                        module_path!()
                    ),
                    |b| {
                        b.iter_custom(|iters| {
                            run(move |context| async move {
                                // Start marshal. A busy actor finalizes one block after
                                // another for as long as the lookups run.
                                let (node, finalizer) = Node::start(&context, blocks).await;
                                let finalizing = (actor == "busy")
                                    .then(|| finalizer.run(context.child("finalizer")));

                                // Warm the read path, then time each lookup.
                                node.lookups(1, 64).await;
                                let mut lookups = node.lookups(0, calls(iters, 2048)).await;

                                // Stop the finalizer while marshal still runs.
                                stop(finalizing).await;
                                match stat {
                                    "mean" => mean(&lookups, iters),
                                    "p50" => percentile(&mut lookups, 50, iters),
                                    _ => percentile(&mut lookups, 99, iters),
                                }
                            })
                        });
                    },
                );
            }
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_lookup
}
