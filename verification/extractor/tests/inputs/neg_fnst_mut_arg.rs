// A callable that borrows its argument by &mut and panics: Rust drops the argument as the call
// left it, and the drops lent to a callable see the callable alone.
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

pub fn f<F: FnMut(&mut D) -> u64>(log: &'static AtomicUsize, mut make: F) -> u64 {
    let mut x = D { log, id: 7 };
    make(&mut x)
}
