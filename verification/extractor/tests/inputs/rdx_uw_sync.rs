// A callee that takes its caller's drops as lent: it changes a value it borrows by &mut and
// panics, and the caller's unwind drops the value as the callee left it.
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

/// Drops its own value, then the caller's s as it left it, then the caller's _a.
fn change_then_panic(s: &mut S, log: &'static AtomicUsize) {
    let _c = D { log, id: 3 };
    s.d = D { log, id: 2 };
    panic!("boom");
}

pub fn f(log: &'static AtomicUsize) {
    let _a = D { log, id: 4 };
    let mut s = S { d: D { log, id: 1 } };
    change_then_panic(&mut s, log);
}

/// Two frames between the change and the owner: through hands on what b lent it.
fn set_d(d: &mut D, log: &'static AtomicUsize) {
    *d = D { log, id: 2 };
    panic!("boom");
}

fn through(s: &mut S, log: &'static AtomicUsize) {
    set_d(&mut s.d, log);
}

pub fn b(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 1 } };
    through(&mut s, log);
}

/// A trait method whose impl rustc resolves to a function of this crate.
pub trait Fill {
    fn fill(&mut self, log: &'static AtomicUsize);
}

impl Fill for S {
    fn fill(&mut self, log: &'static AtomicUsize) {
        self.d = D { log, id: 2 };
        panic!("boom");
    }
}

pub fn c(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 1 } };
    s.fill(log);
}

/// A drop of the caller under a flag: x is dropped by the unwind only when it was not moved.
fn set_then_panic(s: &mut S, log: &'static AtomicUsize) {
    s.d = D { log, id: 2 };
    panic!("boom");
}

pub fn e(log: &'static AtomicUsize, give: bool) {
    let x = D { log, id: 5 };
    if give {
        core::mem::drop(x);
    }
    let mut s = S { d: D { log, id: 1 } };
    set_then_panic(&mut s, log);
}
