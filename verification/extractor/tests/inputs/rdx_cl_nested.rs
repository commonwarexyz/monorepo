// Callables that own nothing whose drop runs code, at the places of a generic signature where
// the value crosses the call as it is: each Lean value is the function, as in Rust.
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

/// A callable parameter of the caller put in a struct and handed on.
pub fn outer<G: FnOnce() -> usize>(g: G) -> usize {
    run_hold(Hold { g })
}

/// A callable parameter handed by value to a model that drops it on None, or dropped here.
pub fn m<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F, take: bool) -> bool {
    if take {
        o.is_some_and(f)
    } else {
        false
    }
}

/// A struct with a callable dropped uncalled.
pub fn drop_hold<G: FnOnce() -> usize>(h: Hold<G>) -> usize {
    let _h = h;
    7
}

/// A callable returned inside a struct.
pub fn wrap<G: FnOnce() -> usize>(g: G) -> Hold<G> {
    Hold { g }
}

/// A callable that another callable takes.
pub fn feed<F: FnOnce(u32) -> bool, H: FnOnce(F) -> bool>(f: F, h: H) -> bool {
    h(f)
}

impl<G: FnOnce() -> usize> Hold<G> {
    /// A method of a generic struct with a callable field.
    pub fn run(self) -> usize {
        (self.g)()
    }
}

/// outer 3, m 1 + 0 + 0, drop_hold 7, wrap 4, feed 1, run 5: 21; e drops: 1.
pub fn f(log: &'static AtomicUsize) -> usize {
    let _e = D { log, id: 1 };
    let k = 3usize;
    let mut n = outer(move || k);
    if m(Some(4), move |x| x as usize > k, true) {
        n += 1;
    }
    if m(None, move |x| x as usize > k, true) {
        n += 100;
    }
    if m(Some(4), move |x| x as usize > k, false) {
        n += 1000;
    }
    n += drop_hold(Hold { g: move || k });
    n += (wrap(move || k + 1).g)();
    if feed(move |x: u32| x as usize > k, |f| f(4)) {
        n += 1;
    }
    n += Hold { g: move || k + 2 }.run();
    n
}
