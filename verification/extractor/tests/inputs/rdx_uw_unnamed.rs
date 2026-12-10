// A callee that changes a value it borrows by &mut, then panics, and that the targets key
// sync_lent does not name: it takes no lent, so the caller's unwind edge is refused.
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

fn replace_then_panic(s: &mut S, log: &'static AtomicUsize) {
    s.d = D { log, id: 2 };
    panic!("boom");
}

pub fn f(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 1 } };
    replace_then_panic(&mut s, log);
}
