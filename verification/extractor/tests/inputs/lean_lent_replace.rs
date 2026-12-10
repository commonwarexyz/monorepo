// A value lent by &mut across an await where the callee replaces it before it waits.
// Rust: the assignment drops the old value in the poll (a: 1, b: 2). The future of f dropped
// while w waits drops _g (3) and the new value (a: none, b: 4).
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

async fn inner<F: core::future::Future<Output = ()>>(s: &mut S, w: F) {
    let log = s.b.log;
    *s = S { a: None, b: D { log, id: 4 } };
    w.await;
}

pub async fn f<F: core::future::Future<Output = ()>>(log: &'static AtomicUsize, w: F) {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    let _g = D { log, id: 3 };
    inner(&mut s, w).await;
}
