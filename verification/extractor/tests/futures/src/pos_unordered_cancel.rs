// A set of futures whose poll is generated, each waiting on its inner future. The collector is
// polled once: the set polls each future once, in the order they were pushed, and links each at
// its head again, so its head is the future polled last. Then the frame is dropped while it
// waits: the set drops from its head (3), the drop of the next future panics (2), the future
// after it is not dropped (the loop of the set's Drop stops), and the frame's local drops while
// that panic unwinds (9). The log is 329 in Rust (lib.rs) and in the model
// (tests/lean/futures_pos_unordered_cancel.lean).
use crate::common::Noisy;
use core::sync::atomic::{AtomicUsize, Ordering};
use futures::stream::{FuturesUnordered, StreamExt as _};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Appends its id to the log when it drops, then panics when boom is set.
pub struct Loud<'a> {
    log: &'a AtomicUsize,
    id: usize,
    boom: bool,
}

impl Drop for Loud<'_> {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.boom {
            panic!("boom");
        }
    }
}

/// Waits on y.
pub struct Wait<'a, F> {
    y: F,
    d: Loud<'a>,
}

impl<F: Future<Output = ()> + Unpin> Future for Wait<'_, F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        match Pin::new(&mut self.y).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Poll::Ready(0),
        }
    }
}

/// The first output of its set.
pub struct First<'a, F> {
    futures: FuturesUnordered<Wait<'a, F>>,
}

impl<F: Future<Output = ()> + Unpin> Future for First<'_, F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        match self.futures.poll_next_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(v)) => Poll::Ready(v),
            Poll::Ready(None) => Poll::Ready(0),
        }
    }
}

pub async fn f<F: Future<Output = ()> + Unpin>(log: &AtomicUsize, y1: F, y2: F, y3: F) -> u64 {
    let _x = Noisy { log, id: 9 };
    let mut v = Vec::new();
    v.push(Wait { y: y1, d: Loud { log, id: 1, boom: false } });
    v.push(Wait { y: y2, d: Loud { log, id: 2, boom: true } });
    v.push(Wait { y: y3, d: Loud { log, id: 3, boom: false } });
    First { futures: v.into_iter().collect() }.await
}
