// A value moved into a closure that is called on one path only: the closure value owns it, a
// call consumes the closure, and a drop of the closure drops what it captured.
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

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, call: bool, w: W) {
    let d = D { log, id: 1 };
    let k = move || {
        let _d = d;
    };
    let _e = D { log, id: 2 };
    if call {
        k();
    }
    w.await;
}

/// The same in a synchronous function.
pub fn g(log: &'static AtomicUsize, call: bool) {
    let d = D { log, id: 1 };
    let k = move || {
        let _d = d;
    };
    let _e = D { log, id: 2 };
    if call {
        k();
    }
}
