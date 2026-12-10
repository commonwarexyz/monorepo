// An early return by ? drops the locals made before it, and a future dropped before its
// first poll drops only what it captured.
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

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, fail: bool, w: W) -> Result<(), ()> {
    let _a = D { log, id: 1 };
    let r: Result<(), ()> = if fail { Err(()) } else { Ok(()) };
    r?;
    let _b = D { log, id: 2 };
    w.await;
    Ok(())
}

pub async fn h<W: Future<Output = ()>>(log: &'static AtomicUsize, d: D, w: W) {
    let _e = D { log, id: 5 };
    w.await;
    drop(d);
}
