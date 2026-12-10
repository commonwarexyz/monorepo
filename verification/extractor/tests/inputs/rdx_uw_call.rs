// A call panics while the frame owns two values with destructors: the unwind drops both,
// the later one first.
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

fn boom(fail: bool) {
    if fail {
        panic!("boom");
    }
}

pub fn f(log: &'static AtomicUsize, fail: bool) {
    let _a = D { log, id: 1 };
    let _b = D { log, id: 2 };
    boom(fail);
}
