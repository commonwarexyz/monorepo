//! Shared primitives for scheduler benchmarks.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

/// Future that wakes itself a fixed number of times before completing.
pub(super) struct SelfWake {
    /// Number of pending polls that still issue a self-wake.
    remaining: usize,
}

impl SelfWake {
    /// Create a future that performs exactly `wakes` self-wakes.
    pub(super) const fn new(wakes: usize) -> Self {
        Self { remaining: wakes }
    }
}

impl Future for SelfWake {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining == 0 {
            return Poll::Ready(());
        }
        self.remaining -= 1;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Persistent self-waking load that stops when its shared flag is set.
pub(super) struct ReadyLoad {
    /// Shared completion flag controlled by the benchmark root.
    stop: Arc<AtomicBool>,
}

impl ReadyLoad {
    /// Create a ready-load future controlled by `stop`.
    pub(super) const fn new(stop: Arc<AtomicBool>) -> Self {
        Self { stop }
    }
}

impl Future for ReadyLoad {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.stop.load(Ordering::Relaxed) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
