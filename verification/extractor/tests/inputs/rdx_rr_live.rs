// A drop and replace through a reference whose old value panics when it drops: Rust moves the
// new value in through the reference, then drops the owner with it.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::cell::RefCell;

/// A value whose drop appends its id to the log: the log v becomes 10 v + id. The one with id 9
/// panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

/// Panics when the flag says so.
#[inline(never)]
pub fn boom(b: bool) {
    if b {
        panic!("boom")
    }
}

/// A reference out of a RefMut that lives across a call that may panic: each write goes through
/// it into the cell at once, and the drop of the guard on an unwind edge leaves it there.
pub fn f(c: &RefCell<(bool, Option<D>)>, log: &'static AtomicUsize, b: bool) {
    let mut s = c.borrow_mut();
    let r = &mut *s;
    r.0 = true;
    boom(b);
    r.1 = Some(D { log, id: 3 });
}
