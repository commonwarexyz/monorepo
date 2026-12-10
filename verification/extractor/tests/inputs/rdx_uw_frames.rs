// A panic unwinds through two frames: the callee's values drop first, then the caller's.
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

fn inner(log: &'static AtomicUsize) {
    let _c = D { log, id: 3 };
    panic!("boom");
}

pub fn f(log: &'static AtomicUsize) {
    let _a = D { log, id: 1 };
    inner(log);
}
