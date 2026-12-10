//! Fixed-total mass cancellation of registered long-deadline sleeps.
//!
//! Runtime construction, root entry, and batch construction are setup. The
//! timed work polls every sleep exactly once, verifies that it is pending, and
//! drops the batch. Polling registers the timers. Dropping measures future
//! destruction and cancellation, including io_uring tombstone accounting and
//! heap compaction.

use super::iouring_runner;
use commonware_runtime::{Clock as _, Runner as _};
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

pub(super) const TOTAL_SLEEPS: usize = 65_536;
const DEADLINE: Duration = Duration::from_secs(3_600);

/// Measure io_uring timer registration and cancellation inside one runtime root.
pub(super) fn measure(iters: u64) -> Duration {
    iouring_runner().start(move |context| async move {
        let mut elapsed = Duration::ZERO;
        for _ in 0..iters {
            let mut sleeps = Vec::with_capacity(TOTAL_SLEEPS);
            for _ in 0..TOTAL_SLEEPS {
                sleeps.push(Box::pin(context.sleep(DEADLINE)));
            }

            elapsed += poll_and_cancel(sleeps).await;
        }
        elapsed
    })
}

/// Poll every sleep once, verify registration remains pending, and cancel it.
async fn poll_and_cancel<F>(mut sleeps: Vec<Pin<Box<F>>>) -> Duration
where
    F: Future<Output = ()>,
{
    let start = Instant::now();
    for sleep in &mut sleeps {
        assert!(futures::poll!(sleep.as_mut()).is_pending());
    }
    drop(sleeps);
    start.elapsed()
}
