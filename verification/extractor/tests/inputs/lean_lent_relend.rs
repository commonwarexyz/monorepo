// A value lent by &mut to a callee that lends a part of it on to a second callee that waits.
// Rust, the future of f dropped while w waits: the second callee's future drops the part it
// took (1), the first callee's future drops _h (5), then f drops _g (3) and s (a: none, b: 2).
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

async fn take_part<F: core::future::Future<Output = ()>>(a: &mut Option<D>, w: F) {
    let t = a.take();
    w.await;
    *a = t;
}

async fn inner<F: core::future::Future<Output = ()>>(s: &mut S, w: F) {
    let _h = D { log: s.b.log, id: 5 };
    take_part(&mut s.a, w).await;
}

pub async fn f<F: core::future::Future<Output = ()>>(log: &'static AtomicUsize, w: F) {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    let _g = D { log, id: 3 };
    inner(&mut s, w).await;
}
