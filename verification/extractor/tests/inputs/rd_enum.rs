// A part of an enum's payload moved out on one path: the drop of the enum tests its variant at
// run time and drops the parts left.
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

fn sink(_d: D) {}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, give: bool, w: W) {
    let o = if give { Some((D { log, id: 1 }, D { log, id: 2 })) } else { None };
    if let Some((k, _)) = o {
        sink(k);
    }
    w.await;
}

/// The same in a synchronous function.
pub fn g(log: &'static AtomicUsize, give: bool) {
    let o = if give { Some((D { log, id: 1 }, D { log, id: 2 })) } else { None };
    if let Some((k, _)) = o {
        sink(k);
    }
}
