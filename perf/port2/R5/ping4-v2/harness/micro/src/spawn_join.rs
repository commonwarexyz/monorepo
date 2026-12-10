//! Ready task spawn and join throughput at representative batch widths.

use commonware_runtime::{Runner, Spawner, Supervisor as _};
use futures::future::join_all;
use std::time::{Duration, Instant};

/// Measure batches inside one runtime root.
pub(super) fn measure<R, F>(iters: u64, width: usize, runner: F) -> Duration
where
    R: Runner,
    R::Context: Spawner,
    F: FnOnce() -> R,
{
    runner().start(move |context| async move {
        let start = Instant::now();
        for _ in 0..iters {
            let mut handles = Vec::with_capacity(width);
            for _ in 0..width {
                handles.push(context.child("ready").spawn(|_| async {}));
            }
            for result in join_all(handles).await {
                result.expect("ready task failed");
            }
        }
        start.elapsed()
    })
}
