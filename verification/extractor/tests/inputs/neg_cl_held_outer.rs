// A callable parameter that its function puts in a struct for a generic callee, given a closure
// that owns d (1, returns 1). The callee takes it as a plain function, so outer does too, and
// the closure is refused at the call of outer.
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

pub fn run_hold<G: FnOnce() -> usize>(h: Hold<G>) -> usize {
    (h.g)()
}

pub fn outer<G: FnOnce() -> usize>(g: G) -> usize {
    run_hold(Hold { g })
}

/// The call runs the closure, which drops d: 1, returns 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    outer(move || {
        let x = d;
        x.id
    })
}
