// Callables with state whose call panics: the caller hands the drops of its unwind edge to the
// callable, which runs them on its state as the call left it (Std/FnState.lean FnSt.run).
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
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

/// An entry built around a value its callable makes, as utils Cache::prefill builds a slot:
/// the key is made first.
pub struct Pair {
    pub key: D,
    pub value: D,
}

/// The callable runs after the key is made: its panic drops the key, then the callable.
pub fn fill<F: FnMut() -> D>(log: &'static AtomicUsize, mut make: F) -> Pair {
    Pair { key: D { log, id: 1 }, value: make() }
}

/// The same with a callable it may call once, which the call uses up.
pub fn fill_once<F: FnOnce() -> D>(log: &'static AtomicUsize, make: F) -> Pair {
    Pair { key: D { log, id: 1 }, value: make() }
}

/// A closure that pushes into the caller's vector, then panics: the caller drops the vector
/// with the new value. P 123: the key, then 2 and 3.
pub fn f(log: &'static AtomicUsize) {
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    let _p = fill(log, || {
        v.push(D { log, id: 3 });
        panic!("boom")
    });
}

/// A closure that takes the caller's value out and panics while it holds it: the closure drops
/// it, and the caller's slot is empty then. P 21.
pub fn p_take(log: &'static AtomicUsize) {
    let mut slot = Some(D { log, id: 2 });
    let _p = fill(log, || {
        let _d = slot.take();
        panic!("boom")
    });
}

/// A closure that holds a guard of its own when it panics: the guard drops in the closure,
/// before the key. P 41.
pub fn p_guard(log: &'static AtomicUsize) -> u64 {
    let mut n = 0u64;
    let _p = fill(log, || {
        let _g = D { log, id: 4 };
        n += 1;
        panic!("boom")
    });
    n
}

/// A closure that owns a guard, called once: the call uses the closure up, so the guard drops
/// in the call, before the key. P 41.
pub fn p_once(log: &'static AtomicUsize) {
    let g = D { log, id: 4 };
    let _p = fill_once(log, move || {
        let _r = &g;
        panic!("boom")
    });
}

/// The callable of its caller, called by a closure that fill calls: the closure's guard (5),
/// fill's key (1), the outer key (6), then the caller's vector with the new value (2, 3).
/// P 51623.
pub fn outer<F: FnMut() -> D>(log: &'static AtomicUsize, mut f: F) -> Pair {
    let _k = D { log, id: 6 };
    fill(log, || {
        let _g = D { log, id: 5 };
        f()
    })
}

pub fn p_nested(log: &'static AtomicUsize) {
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    let _p = outer(log, || {
        v.push(D { log, id: 3 });
        panic!("boom")
    });
}
