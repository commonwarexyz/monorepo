// The callable of a generic function drops with what it owns where Rust drops it: uncalled,
// after its calls, or not at all when it owns nothing whose drop runs code.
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

pub fn maybe<F: FnOnce() -> usize>(c: bool, f: F) -> usize {
    if c { f() } else { 0 }
}

pub fn twice<F: FnMut() -> usize>(mut f: F) -> usize {
    f() + f()
}

/// Dropped uncalled at the end of maybe. 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    maybe(false, move || {
        let x = d;
        x.id
    })
}

/// Called: its body drops d, then e drops. 12, returns 1.
pub fn p_called(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let _e = D { log, id: 2 };
    maybe(true, move || {
        let x = d;
        x.id
    })
}

/// A Copy closure owns nothing: d drops at the end of p_copy. 1.
pub fn p_copy(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let r = &d;
    maybe(false, move || r.id)
}

/// Called twice by reference, then dropped at the end of twice. 1, returns 2.
pub fn p_twice(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    twice(move || {
        let r = &d;
        r.id
    })
}
