// A closure that owns d, inside a struct that the generic callee drops uncalled: d drops with it
// (1, returns 7). The callee takes the callable inside another type as a plain function, which
// carries no destructor: refused at the call.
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

pub fn drop_hold<G: FnOnce() -> usize>(h: Hold<G>) -> usize {
    let _h = h;
    7
}

/// The struct drops with the closure and d: 1, returns 7.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    drop_hold(Hold {
        g: move || {
            let x = d;
            x.id
        },
    })
}
