// A function of a dependency changes the value it borrows by &mut, then panics: Vec::truncate
// sets the length, then drops the tail, and the third element's drop panics. Rust drops the
// vector as truncate left it while it unwinds. The extractor refuses the unwind edge.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id. The drop of 3 panics after it logged.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 3 {
            panic!("boom");
        }
    }
}

pub fn f(log: &'static AtomicUsize) {
    let _a = D { log, id: 1 };
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    v.push(D { log, id: 3 });
    v.truncate(1);
}
