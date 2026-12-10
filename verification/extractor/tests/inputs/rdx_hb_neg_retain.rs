// A generated poll that filters a vector of its state: Vec::retain drops the first element, then
// its predicate panics at the second, and its guard moves the rest back. Rust's owner drops the
// vector without the first element. The poll would hand back the state from before the call.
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

fn boom() {
    panic!("boom");
}

pub struct Keep {
    pub v: Vec<D>,
    pub n: D,
}

fn keep(d: &D) -> bool {
    if d.id == 2 {
        boom();
    }
    d.id != 1
}

impl Future for Keep {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        self.v.retain(keep);
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(D { log, id: 1 });
    v.push(D { log, id: 2 });
    v.push(D { log, id: 3 });
    Keep { v, n: D { log, id: 7 } }.await;
}
