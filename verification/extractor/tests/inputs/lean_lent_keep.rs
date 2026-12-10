// A value lent by &mut across an await where the callee changes nothing before it waits.
// Rust, the future of f dropped while w waits: the callee's future first (it owns nothing that
// logs), then the locals of f, the last declared first: _g (3), then s (a: 1, b: 2).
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
    w.await;
    s.b.id = 4;
}

pub async fn f<F: core::future::Future<Output = ()>>(log: &'static AtomicUsize, w: F) {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    let _g = D { log, id: 3 };
    inner(&mut s, w).await;
}
