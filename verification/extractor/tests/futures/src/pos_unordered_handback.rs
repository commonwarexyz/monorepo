// A set of futures whose poll is generated, polled by a generated poll. The set polls the future
// pushed first (futures-util's ready queue). Its poll moves a field out and panics: its own
// unwind drops what it moved (1), the set drops the future at once (the task's Bomb releases it:
// 2), the collector hands back its state, and the frame drops it, the future left in the set
// (34), then its local (9). The log is 12349 in Rust (lib.rs) and in the model
// (tests/lean/futures_pos_unordered_handback.lean).
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::stream::{FuturesUnordered, StreamExt as _};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Moves its field a out, then panics.
pub struct Take<'a> {
    a: Option<Noisy<'a>>,
    b: Noisy<'a>,
}

fn boom() {
    panic!("boom");
}

impl Future for Take<'_> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        let _t = self.a.take();
        boom();
        Poll::Ready(0)
    }
}

/// The first output of its set.
pub struct First<'a> {
    futures: FuturesUnordered<Take<'a>>,
}

impl Future for First<'_> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        match self.futures.poll_next_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(v)) => Poll::Ready(v),
            Poll::Ready(None) => Poll::Ready(0),
        }
    }
}

pub async fn f(log: &AtomicUsize) -> u64 {
    let _x = Noisy { log, id: 9 };
    let mut v = Vec::new();
    v.push(Take { a: Some(Noisy { log, id: 1 }), b: Noisy { log, id: 2 } });
    v.push(Take { a: Some(Noisy { log, id: 3 }), b: Noisy { log, id: 4 } });
    First { futures: v.into_iter().collect() }.await
}
