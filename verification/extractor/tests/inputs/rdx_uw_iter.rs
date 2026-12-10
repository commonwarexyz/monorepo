// Iterator::next at an unwind edge: the class field takes the caller's drops as lent, so a panic
// inside next drops the caller's values with the iterator as next left it (Std/Iter.lean).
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

/// Pops from the back, and panics after it popped the value 2.
pub struct Countdown {
    pub left: Vec<D>,
}

impl Iterator for Countdown {
    type Item = D;
    fn next(&mut self) -> Option<D> {
        let d = self.left.pop()?;
        if d.id == 2 {
            panic!("boom");
        }
        Some(d)
    }
}

/// The values of the ids, in order, in a new vector. Built by push: the vec! macro of this
/// toolchain writes its elements through MaybeUninit, which the extractor refuses.
fn ds1(log: &'static AtomicUsize, a: usize) -> Vec<D> {
    let mut v = Vec::new();
    v.push(D { log, id: a });
    v
}

fn ds2(log: &'static AtomicUsize, a: usize, b: usize) -> Vec<D> {
    let mut v = ds1(log, a);
    v.push(D { log, id: b });
    v
}

fn ds3(log: &'static AtomicUsize, a: usize, b: usize, c: usize) -> Vec<D> {
    let mut v = ds2(log, a, b);
    v.push(D { log, id: c });
    v
}

/// Asks a generic iterator twice, then drops what it gave, the second first.
fn twice<I: Iterator>(mut it: I) {
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}

/// Map over a Vec: the closure panics at 2 after the inner iterator moved past it.
pub fn f(log: &'static AtomicUsize) {
    let v = ds3(log, 1, 2, 3);
    let mut it = v.into_iter().map(|d| {
        if d.id == 2 {
            panic!("boom");
        }
        d
    });
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}

/// A generic function over a local iterator whose next pops, then panics.
pub fn g(log: &'static AtomicUsize) {
    twice(Countdown { left: ds3(log, 1, 2, 3) })
}

/// Take over the local iterator: Take counts before it asks.
pub fn h(log: &'static AtomicUsize) {
    twice(Countdown { left: ds3(log, 4, 2, 5) }.take(5))
}

/// Filter over a Vec: the predicate panics at 2, which find holds and drops.
pub fn k(log: &'static AtomicUsize) {
    let v = ds3(log, 1, 2, 3);
    let mut it = v.into_iter().filter(|d| {
        if d.id == 2 {
            panic!("boom");
        }
        true
    });
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}

/// Chain: the first iterator ends, then the second, the local one, pops 2 and panics.
pub fn m(log: &'static AtomicUsize) {
    let second = Countdown { left: ds2(log, 3, 2) };
    let mut it = ds1(log, 1).into_iter().chain(second);
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}
