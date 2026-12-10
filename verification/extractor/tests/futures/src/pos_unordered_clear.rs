// A generated poll that clears a set of futures: FuturesUnordered::clear is *self = Self::new(),
// so the old set drops from its head, the future pushed last first (3). The drop of the next one
// panics (2), the futures after it are not dropped (the loop of the set's Drop stops), and the
// cleanup of the assignment moves the new, empty set in before the unwind goes on. The frame
// drops the collector with the empty set and its own value (7), then its local (9). The log is
// 3279 in Rust (lib.rs) and in the model (tests/lean/futures_pos_unordered_clear.lean).
use crate::common::Noisy;
use core::sync::atomic::{AtomicUsize, Ordering};
use futures::stream::FuturesUnordered;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A future that is ready at once, whose drop appends its id to the log and then panics when
/// boom is set.
pub struct Bang<'a> {
    log: &'a AtomicUsize,
    id: usize,
    boom: bool,
}

impl Drop for Bang<'_> {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.boom {
            panic!("boom");
        }
    }
}

impl Future for Bang<'_> {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        Poll::Ready(0)
    }
}

/// Clears its set at its first poll.
pub struct Clear<'a> {
    futures: FuturesUnordered<Bang<'a>>,
    n: Noisy<'a>,
}

impl Future for Clear<'_> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        self.futures.clear();
        Poll::Ready(0)
    }
}

pub async fn f(log: &AtomicUsize) -> u64 {
    let _x = Noisy { log, id: 9 };
    let mut v = Vec::new();
    v.push(Bang { log, id: 1, boom: false });
    v.push(Bang { log, id: 2, boom: true });
    v.push(Bang { log, id: 3, boom: false });
    Clear { futures: v.into_iter().collect(), n: Noisy { log, id: 7 } }.await
}
