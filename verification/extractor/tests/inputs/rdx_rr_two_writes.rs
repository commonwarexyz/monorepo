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

/// Two replaces through one guard: the first old part drops quietly (4), and the part the first
/// moved in panics at the second (9). The cell holds the second new part.
pub fn f(c: &RefCell<(bool, Option<D>)>, log: &'static AtomicUsize) {
    let mut s = c.borrow_mut();
    s.1 = Some(D { log, id: 9 });
    s.0 = true;
    s.1 = Some(D { log, id: 2 });
}
