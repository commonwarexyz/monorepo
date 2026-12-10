// A set of futures whose poll is generated. The future pushed first moves a field out and is
// ready with a value whose drop logs 8: the moved field drops as its poll returns (5), then the
// set drops the finished future at once (the task's Bomb), whose field panics in its drop (6).
// The value is in the return place of the set's poll, which the unwind does not drop: it leaks,
// and 8 is never logged. The collector hands back its state, and the frame drops it, the future
// left in the set (34), then its local (9). The log is 56349 in Rust (lib.rs) and in the model
// (tests/lean/futures_pos_unordered_ready.lean).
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

/// Moves its field a out and is ready with a value whose drop logs 8.
pub struct Give<'a> {
    a: Option<Noisy<'a>>,
    b: Loud<'a>,
}

impl<'a> Future for Give<'a> {
    type Output = Noisy<'a>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Noisy<'a>> {
        let _t = self.a.take();
        let log = self.b.log;
        Poll::Ready(Noisy { log, id: 8 })
    }
}

/// The id of the first output of its set.
pub struct First<'a> {
    futures: FuturesUnordered<Give<'a>>,
}

impl Future for First<'_> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        match self.futures.poll_next_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(v)) => Poll::Ready(v.id),
            Poll::Ready(None) => Poll::Ready(0),
        }
    }
}

pub async fn f(log: &AtomicUsize) -> usize {
    let _x = Noisy { log, id: 9 };
    let mut v = Vec::new();
    v.push(Give { a: Some(Noisy { log, id: 5 }), b: Loud { log, id: 6, boom: true } });
    v.push(Give { a: Some(Noisy { log, id: 3 }), b: Loud { log, id: 4, boom: false } });
    First { futures: v.into_iter().collect() }.await
}
