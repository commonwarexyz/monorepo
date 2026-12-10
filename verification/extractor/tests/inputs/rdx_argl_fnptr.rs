// A function pointer that changes its &mut argument, then panics. Rust drops the value as the
// call left it: P 5. A function pointer has no Lean value that takes lent: refused.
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

pub fn via_ptr(log: &'static AtomicUsize, f: fn(&mut D)) {
    let mut v = D { log, id: 2 };
    f(&mut v)
}

fn bump(d: &mut D) {
    d.id = 5;
    panic!("boom")
}

pub fn f(log: &'static AtomicUsize) {
    via_ptr(log, bump)
}
