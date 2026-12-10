// Closures without state given to a root whose callable has state: each is an FnSt over the
// state (), which runs the drops its caller lends it where it panics (Std/FnState.lean ofFn1).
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

/// An entry built around a value its callable makes, as utils Cache::prefill builds a slot.
pub struct Pair {
    pub key: D,
    pub value: D,
}

/// The key is made first: a panic of the callable drops the key, then the callable.
pub fn fill<F: FnMut() -> D>(log: &'static AtomicUsize, mut make: F) -> Pair {
    Pair { key: D { log, id: 1 }, value: make() }
}

/// Two calls of the callable: a panic of the second drops the first value, then the callable.
pub fn fill_twice<F: FnMut() -> D>(mut make: F) -> (D, D) {
    let a = make();
    let b = make();
    (a, b)
}

/// A callable of two arguments, called twice.
pub fn fold2<F: FnMut(usize, usize) -> usize>(mut add: F, x: usize, y: usize) -> usize {
    let s = add(x, y);
    add(s, y)
}

/// A closure that captures nothing but the log: the pair drops its key, then its value. 12.
pub fn f(log: &'static AtomicUsize) {
    let _p = fill(log, || D { log, id: 2 });
}

/// A closure that reads the caller's vector: the pair drops first (1, then the value 2 made from
/// the length), then the vector (3). 123.
pub fn p_ref(log: &'static AtomicUsize) {
    let mut v = Vec::new();
    v.push(D { log, id: 3 });
    let _p = fill(log, || D { log, id: v.len() + 1 });
}

/// A closure that panics while it borrows the caller's guard: fill drops its key (1), then the
/// caller drops the guard (5). P 15.
pub fn p_panic(log: &'static AtomicUsize) {
    let g = D { log, id: 5 };
    let _p = fill(log, || {
        let _r = &g;
        panic!("boom")
    });
}

/// A closure whose state lives in a cell of the caller: its second call panics, and fill_twice
/// drops the first value (2). P 2.
pub fn p_cell(log: &'static AtomicUsize) {
    let calls = AtomicUsize::new(0);
    let _p = fill_twice(|| {
        if calls.fetch_add(1, Ordering::Relaxed) == 1 {
            panic!("boom")
        }
        D { log, id: 2 }
    });
}

/// A closure of two arguments: 3 + 4, then 7 + 4, added to the log. 11.
pub fn p_two(log: &'static AtomicUsize) {
    let r = fold2(|a, b| a + b, 3, 4);
    log.fetch_add(r, Ordering::Relaxed);
}
