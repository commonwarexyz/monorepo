// Two values of one closure type at one type parameter drop what each owns: the drop is in the
// value, not in the type.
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

pub fn mk(log: &'static AtomicUsize, id: usize) -> impl FnOnce() -> usize {
    let d = D { log, id };
    move || {
        let x = d;
        x.id
    }
}

pub fn pick<F: FnOnce() -> usize>(c: bool, a: F, b: F) -> usize {
    if c { a() } else { b() }
}

/// a is called and drops its 1, b drops its 2 at the end of pick. 12, returns 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    pick(true, mk(log, 1), mk(log, 2))
}

/// b is called and drops its 2, a drops its 1. 21, returns 2.
pub fn p_second(log: &'static AtomicUsize) -> usize {
    pick(false, mk(log, 1), mk(log, 2))
}
