// A function item given to a callable that takes lent over its &mut arguments. Rust drops the
// value as the call left it: P 5. Only a closure made in the caller takes that lent: refused.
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

pub fn reset_slot<F: FnOnce(&mut D)>(log: &'static AtomicUsize, reset: F) {
    let mut v = D { log, id: 2 };
    reset(&mut v)
}

fn bump(d: &mut D) {
    d.id = 5;
    panic!("boom")
}

pub fn f(log: &'static AtomicUsize) {
    reset_slot(log, bump)
}
