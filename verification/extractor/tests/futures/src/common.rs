//! Futures and values that the cases share.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A future that is ready at its first poll.
pub struct Now(pub u64);

impl Future for Now {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        Poll::Ready(self.0)
    }
}

/// Appends its id to a decimal log when it drops: the drops of 1, then 2 leave 12.
pub struct Noisy<'a> {
    pub log: &'a AtomicUsize,
    pub id: usize,
}

impl Drop for Noisy<'_> {
    // The log v becomes 10 v + id. The models of atomics have load and fetch_add.
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}
