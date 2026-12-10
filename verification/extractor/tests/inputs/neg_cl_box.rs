// A boxed closure that owns a value whose drop runs code is refused: the model of Box::new
// cannot run that drop.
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

/// Rust: 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let _b: Box<dyn FnOnce() -> usize> = Box::new(move || {
        let x = d;
        x.id
    });
    0
}
