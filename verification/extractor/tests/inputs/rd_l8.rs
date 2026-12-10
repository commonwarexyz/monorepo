// A lending future is made into a local and awaited later, then another future.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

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

pub struct S {
    pub a: Option<D>,
    pub b: D,
}

async fn inner<W: Future<Output = ()>>(s: &mut S, w: W) {
    let _t = s.a.take();
    w.await;
}

pub async fn f<W: Future<Output = ()>, A: Future<Output = ()>>(log: &'static AtomicUsize, w: W, other: A) {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    let f1 = inner(&mut s, w);
    let _ = f1.await;
    let _ = other.await;
}
