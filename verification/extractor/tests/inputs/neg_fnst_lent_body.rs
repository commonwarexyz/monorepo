// A closure handed to a root with its maker's drop of the vector it borrows, which changes the
// vector through a model that gives no state back at a panic (Vec::truncate drops the tail):
// the closure would run the drops it is lent on the vector as it was before the call.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log.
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

pub fn fill<F: FnMut() -> u64>(mut make: F) -> u64 {
    make()
}

pub fn f(log: &'static AtomicUsize) -> u64 {
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    fill(|| {
        v.truncate(0);
        1
    })
}
