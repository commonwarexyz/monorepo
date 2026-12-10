// A set of futures whose poll is generated, polled by a generated poll. The set polls the futures
// in the order they were pushed (futures-util's ready queue). The first waits on its inner
// future and is linked at the head of the set again. The second moves a field out and panics:
// its own unwind drops what it moved (3), the set drops it at once (the task's Bomb: 4), the
// collector hands back its state, and the frame drops it, the waiting future left in the set
// (12), then its local (9). The log is 34129 in Rust (lib.rs) and in the model
// (tests/lean/futures_pos_unordered_second.lean).
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::stream::{FuturesUnordered, StreamExt as _};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

fn boom() {
    panic!("boom");
}

/// Waits on y, or moves its field a out and panics when boom is set.
pub struct Step<'a, F> {
    y: F,
    boom: bool,
    a: Option<Noisy<'a>>,
    b: Noisy<'a>,
}

impl<F: Future<Output = ()> + Unpin> Future for Step<'_, F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if self.boom {
            let _t = self.a.take();
            boom();
        }
        match Pin::new(&mut self.y).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Poll::Ready(0),
        }
    }
}

/// The first output of its set.
pub struct First<'a, F> {
    futures: FuturesUnordered<Step<'a, F>>,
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

pub async fn f<F: Future<Output = ()> + Unpin>(log: &AtomicUsize, y1: F, y2: F) -> u64 {
    let _x = Noisy { log, id: 9 };
    let mut v = Vec::new();
    v.push(Step { y: y1, boom: false, a: Some(Noisy { log, id: 1 }), b: Noisy { log, id: 2 } });
    v.push(Step { y: y2, boom: true, a: Some(Noisy { log, id: 3 }), b: Noisy { log, id: 4 } });
    First { futures: v.into_iter().collect() }.await
}
