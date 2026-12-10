// A closure whose body unwind_edges does not select and that cannot unwind, given to a callable
// that takes lent over its &mut arguments: it never panics, so it never owes that lent. Accepted.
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

/// A lent giver: its callable takes the drops of the edge of its call as lent over the value.
pub fn reset_slot<F: FnOnce(&mut D) -> usize>(log: &'static AtomicUsize, reset: F) -> usize {
    let mut v = D { log, id: 2 };
    reset(&mut v)
}

pub fn f(log: &'static AtomicUsize) -> usize {
    reset_slot(log, |_| 0)
}
