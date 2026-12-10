// A future lent its lender's drops calls a function that changes the borrowed value and may
// panic after: the lent entries would drop the value from before the call. Refused.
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
    pub d: D,
}

fn set_then_panic(s: &mut S, log: &'static AtomicUsize) {
    s.d = D { log, id: 2 };
    panic!("boom");
}

async fn inner<W: Future<Output = ()>>(s: &mut S, log: &'static AtomicUsize, w: W) {
    w.await;
    set_then_panic(s, log);
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = S { d: D { log, id: 1 } };
    inner(&mut s, log, w).await;
}
