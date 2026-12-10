// An Fn closure that owns d, given where the bound of another callable parameter takes it: that
// callable calls it inside Rust's shim, which drops d (1, returns 1). The callee takes it as a
// plain function there: refused at the call.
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

pub struct Hold<G> {
    pub g: G,
}

pub fn feed<F: FnOnce() -> usize, H: FnOnce(F) -> usize>(f: F, h: H) -> usize {
    h(f)
}

/// h calls f by reference inside Rust's shim, which drops d: 1, returns 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    feed(
        move || {
            let r = &d;
            r.id
        },
        |g| g(),
    )
}
