// An Fn closure that owns d, inside a struct, handed to an FnOnce bound: Rust's shim calls it
// by reference, then drops it with d (12, returns 1). The callee takes the callable inside
// another type as a plain function, which carries no destructor: refused at the call.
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

/// Called by reference inside Rust's shim, which then drops d; then e. 12, returns 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let h = Hold {
        g: move || {
            let r = &d;
            r.id
        },
    };
    let _e = D { log, id: 2 };
    run_hold(h)
}
