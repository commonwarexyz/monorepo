// A generated poll that calls a function which changes the poll's state by &mut and may panic
// after: the state the poll would hand back is the one from before the call, and Rust's owner
// drops it as the callee left it. Vec::truncate sets the length, then drops the tail.
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

/// A value whose drop appends its number to the log.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub struct Trunc {
    pub v: Vec<D>,
}

impl Future for Trunc {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        self.v.truncate(0);
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let mut v = Vec::new();
    v.push(D { log, id: 1 });
    Trunc { v }.await;
}
