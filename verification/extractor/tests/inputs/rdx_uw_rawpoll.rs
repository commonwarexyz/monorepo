// An await of a future whose generated poll panics: Rust drops the future as the poll left it
// on the unwind edge of the await, before the awaiting frame's other values. The generated poll
// hands its state back, and the loop of the await drops it first.
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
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

pub struct Boom {
    pub d: D,
}

impl Future for Boom {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        panic!("boom");
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _a = D { log, id: 1 };
    Boom { d: D { log, id: 2 } }.await;
}

/// The same future behind an impl Future whose hidden type it is.
fn make(log: &'static AtomicUsize) -> impl Future<Output = ()> {
    Boom { d: D { log, id: 2 } }
}

pub async fn h(log: &'static AtomicUsize) {
    let _a = D { log, id: 1 };
    make(log).await;
}
