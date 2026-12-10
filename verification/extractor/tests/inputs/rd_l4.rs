// A value lent by &mut: the callee returns early on one path, before any await.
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

async fn inner<W: Future<Output = ()>>(s: &mut S, early: bool, w: W) -> u32 {
    if early {
        s.a = None;
        return 1;
    }
    let _t = s.a.take();
    w.await;
    2
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, early: bool, w: W) -> u32 {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    inner(&mut s, early, w).await
}
