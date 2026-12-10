// A function that takes an Arc and an Option by value and asserts on them, the shape of
// PageReader::new (runtime/src/utils/buffer/paged/read.rs): a failed assertion drops the
// arguments before the panic leaves the function, and the drop of the last Arc runs the
// destructor of its content there.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

/// Two assertions, the second on the Option it was given, as PageReader::new.
fn new(blob: Arc<D>, size: u64, tail: Option<D>, tail_ok: bool) -> u64 {
    assert_eq!(size % 4, 0);
    if let Some(t) = &tail {
        assert!(tail_ok && t.id != 0, "frozen tail");
    }
    let n = blob.id as u64;
    size / 4 + n
}

/// The Arc given is the last one.
pub fn f(log: &'static AtomicUsize, size: u64, tail_ok: bool) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    new(a, size, Some(D { log, id: 2 }), tail_ok)
}

/// The caller keeps the Arc and a value of its own, and gives a clone.
pub fn g(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let _z = D { log, id: 3 };
    new(a.clone(), size, Some(D { log, id: 2 }), true)
}

/// A tail made by a call, which can panic while the clone of the Arc is held.
fn tail(log: &'static AtomicUsize) -> Option<D> {
    Some(D { log, id: 2 })
}

/// As g, with a call between the clone and the call that takes it: the unwind edge of that
/// call drops the clone, and the unwind edge of new does not, since new owns it then.
pub fn h(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let _z = D { log, id: 3 };
    new(a.clone(), size, tail(log), true)
}

/// A call that returns true.
fn ok(log: &'static AtomicUsize) -> bool {
    log.load(Ordering::Relaxed) < 1_000_000
}

/// Two operands made before a last call: both are under flags, and new takes both.
pub fn h2(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let _z = D { log, id: 3 };
    new(a.clone(), size, tail(log), ok(log))
}

/// The clone is a named local, moved into new after a call. A statement moves it into the
/// operand of new, and rustc clears its flag at that statement, not at the call.
pub fn h3(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let c = a.clone();
    let t = tail(log);
    new(c, size, t, true)
}

/// A clone moved in each turn of a loop: the second turn fails when size does.
pub fn h4(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let mut n = 0;
    for s in [8, size] {
        n += new(a.clone(), s, tail(log), true);
    }
    n
}

/// A value made by a call.
fn make(log: &'static AtomicUsize, id: usize) -> D {
    D { log, id }
}

impl D {
    /// Takes self and an Option by value, and asserts.
    fn eat(self, t: Option<D>, fail: bool) -> usize {
        assert!(!fail, "eat");
        let _keep = t;
        self.id
    }
}

/// A method that takes self, given a value made by a call, then an Option made by a call.
pub fn h5(log: &'static AtomicUsize, fail: bool) -> usize {
    let _z = D { log, id: 3 };
    make(log, 4).eat(tail(log), fail)
}

/// A tail made by a call that panics when fail is true.
fn tail_or_fail(log: &'static AtomicUsize, fail: bool) -> Option<D> {
    assert!(!fail, "tail");
    Some(D { log, id: 2 })
}

/// As h, with the call between the clone and new panicking, the shape of Sealed::replay: it
/// clones the blob Arc, then the partial page, for PageReader::new. The unwind edge of that call
/// drops the clone (not the last Arc), then the caller drops its value and the last Arc.
pub fn h6(log: &'static AtomicUsize, fail: bool) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let _z = D { log, id: 3 };
    new(a.clone(), 8, tail_or_fail(log, fail), true)
}
