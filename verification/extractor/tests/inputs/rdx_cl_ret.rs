// A closure returned by a function carries the drop of what it owns to its caller.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log: the log v becomes 10 v + id.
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

pub fn mk(log: &'static AtomicUsize) -> impl FnOnce() -> usize {
    let d = D { log, id: 1 };
    move || {
        let x = d;
        x.id + 1
    }
}

/// Dropped by the caller uncalled. 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let _k = mk(log);
    0
}

/// Called by the caller: the call drops d, then the caller drops e. 12, returns 2.
pub fn p_call(log: &'static AtomicUsize) -> usize {
    let k = mk(log);
    let _e = D { log, id: 2 };
    k()
}
