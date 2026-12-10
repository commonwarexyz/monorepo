// A value lent by &mut in a loop: the callee takes a part out before it waits.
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

async fn step<W: Future<Output = ()>>(s: &mut S, w: W) {
    let _taken = s.a.take();
    w.await;
}

pub async fn f<W: Future<Output = ()> + Copy>(log: &'static AtomicUsize, w: W) {
    let mut s = S { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
    let mut i = 0u32;
    while i < 2 {
        step(&mut s, w).await;
        i += 1;
    }
}
