//! Spawned timer consumer latency under a persistent self-waking task load.

use super::support::ReadyLoad;
use commonware_runtime::{Clock, Runner, Spawner, Supervisor as _};
use futures::future::join_all;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const DELAY: Duration = Duration::from_millis(1);
const LOAD_WIDTH: usize = 1024;

/// Sum timer-consumer latencies under persistent ready load.
pub(super) fn measure<R, F>(iters: u64, runner: F) -> Duration
where
    R: Runner,
    R::Context: Clock + Spawner,
    F: FnOnce() -> R,
{
    runner().start(move |context| async move {
        let stop = Arc::new(AtomicBool::new(false));
        let mut load = Vec::with_capacity(LOAD_WIDTH);
        for _ in 0..LOAD_WIDTH {
            load.push(context.child("load").spawn({
                let stop = Arc::clone(&stop);
                move |_| ReadyLoad::new(stop)
            }));
        }

        let mut elapsed = Duration::ZERO;
        for _ in 0..iters {
            let timer = context.child("timer").spawn(|context| async move {
                // Start inside the consumer so queueing before its first poll is setup.
                let start = Instant::now();
                context.sleep(DELAY).await;
                start.elapsed()
            });
            elapsed += timer.await.expect("timer task failed");
        }

        stop.store(true, Ordering::Relaxed);
        for result in join_all(load).await {
            result.expect("load task failed");
        }
        elapsed
    })
}
