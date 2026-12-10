// Drop flags set or cleared at a terminator. A temporary that a call moves is under a drop flag
// when another call that can panic runs between its making and the call that moves it: the two
// unwind edges share the cleanup that drops it. rustc clears the flag before the call that moves
// it, so the unwind edge of that call does not drop it again (drops_table.rs). Each function
// below moves such a temporary at a call that can panic.
use core::future::Future;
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

/// Asserts on size, then drops the Option and the Arc.
fn new(blob: Arc<D>, size: u64, tail: Option<D>) -> u64 {
    assert_eq!(size % 4, 0);
    let _keep = tail;
    blob.id as u64
}

/// A call that returns an Option, made while the moved temporary is held.
fn tail(log: &'static AtomicUsize) -> Option<D> {
    Some(D { log, id: 2 })
}

/// A value made by a call that panics when fail holds.
fn make(log: &'static AtomicUsize, id: usize, fail: bool) -> D {
    assert!(!fail, "make");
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

/// A closure that owns a clone of the Arc, called with an Option made by a call: call_once moves
/// the closure's temporary, which the unwind edge of tail drops.
pub fn f(log: &'static AtomicUsize, size: u64) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    let c = a.clone();
    let k = move |t: Option<D>| new(c, size, t);
    k(tail(log))
}

/// Asserts on size, then gives a future that owns the Arc and the Option and asserts again when
/// polled.
fn start(blob: Arc<D>, size: u64, t: Option<D>, late: bool) -> impl Future<Output = u64> {
    assert_eq!(size % 4, 0);
    async move {
        let _keep = t;
        assert!(!late, "late");
        blob.id as u64
    }
}

/// A clone moved into the call whose future is awaited, after a call that makes an Option.
pub async fn f_await<W: Future<Output = ()>>(
    log: &'static AtomicUsize,
    size: u64,
    late: bool,
    w: W,
) -> u64 {
    let a = Arc::new(D { log, id: 1 });
    w.await;
    start(a.clone(), size, tail(log), late).await
}

/// A holder whose method takes the moved values through a shared reference.
pub struct Sink {
    pub id: usize,
}

impl Sink {
    /// Takes an Arc and an Option by value through &self, and asserts.
    fn put(&self, x: Arc<D>, t: Option<D>, fail: bool) -> usize {
        assert!(!fail, "put");
        let _keep = t;
        x.id + self.id
    }
}

/// A method called through a reference, given a clone and an Option made by a call.
pub fn f_ref(log: &'static AtomicUsize, fail: bool) -> usize {
    let a = Arc::new(D { log, id: 1 });
    let s = Sink { id: 5 };
    let r = &s;
    r.put(a.clone(), tail(log), fail)
}

/// A value moved on one branch only, as the receiver of a method that takes self: its flag
/// decides the drop at the end, and the receiver's flag the unwind edge of eat.
pub fn f_cond(log: &'static AtomicUsize, mv: bool, fail: bool) -> usize {
    let x = make(log, 4, false);
    if mv { x.eat(tail(log), fail) } else { 0 }
}

/// A value moved in each turn of a loop and made again by a call: eat fails in turn e, make in
/// turn m. The flag is cleared before the call that moves the value and set after the call that
/// makes it.
pub fn f_loop(log: &'static AtomicUsize, e: usize, m: usize) -> usize {
    let _z = D { log, id: 3 };
    let mut c = make(log, 4, false);
    let mut n = 0;
    for i in 0..2 {
        n += c.eat(tail(log), i == e);
        c = make(log, 5, i == m);
    }
    n
}
