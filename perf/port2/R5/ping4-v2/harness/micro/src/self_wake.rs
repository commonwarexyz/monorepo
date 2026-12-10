//! Fixed-total self-wake throughput at narrow and wide task counts.

use super::support::SelfWake;
use commonware_runtime::{Runner, Spawner, Supervisor as _};
use futures::future::join_all;
use std::time::{Duration, Instant};

pub(super) const TOTAL_WAKES: usize = 65_536;

/// Measure self-wake work inside one runtime root.
pub(super) fn measure<R, F>(iters: u64, width: usize, runner: F) -> Duration
where
    R: Runner,
    R::Context: Spawner,
    F: FnOnce() -> R,
{
    let wakes_per_task = TOTAL_WAKES / width;
    runner().start(move |context| async move {
        let start = Instant::now();
        for _ in 0..iters {
            let mut handles = Vec::with_capacity(width);
            for _ in 0..width {
                handles.push(
                    context
                        .child("self_wake")
                        .spawn(move |_| SelfWake::new(wakes_per_task)),
                );
            }
            for result in join_all(handles).await {
                result.expect("self-wake task failed");
            }
        }
        start.elapsed()
    })
}
