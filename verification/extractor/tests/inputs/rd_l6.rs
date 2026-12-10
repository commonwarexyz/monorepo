// The lent value is reached through a write-back borrow (BTreeMap::get_mut).
use core::future::Future;
use std::collections::BTreeMap;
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

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut m: BTreeMap<u64, S> = BTreeMap::new();
    m.insert(0, S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } });
    if let Some(v) = m.get_mut(&0) {
        inner(v, w).await;
    }
}
