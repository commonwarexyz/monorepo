// Iterator::next and next_back at unwind edges, more programs of the class of rdx_uw_iter: a
// next or next_back that changes the iterator and then panics, at an edge that drops the
// iterator as next left it.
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

/// The values of the ids, in order, in a new vector. Built by push: the vec! macro of this
/// toolchain writes its elements through MaybeUninit, which the extractor refuses.
fn ds3(log: &'static AtomicUsize, a: usize, b: usize, c: usize) -> Vec<D> {
    let mut v = Vec::new();
    v.push(D { log, id: a });
    v.push(D { log, id: b });
    v.push(D { log, id: c });
    v
}

/// next pops from back and next_back from front, and each panics after it took a value 2.
pub struct Ends {
    pub back: Vec<D>,
    pub front: Vec<D>,
}

impl Iterator for Ends {
    type Item = D;
    fn next(&mut self) -> Option<D> {
        let d = self.back.pop()?;
        if d.id == 2 {
            panic!("boom");
        }
        Some(d)
    }
}

impl DoubleEndedIterator for Ends {
    fn next_back(&mut self) -> Option<D> {
        let d = self.front.pop()?;
        if d.id == 2 {
            panic!("boom");
        }
        Some(d)
    }
}

fn one_way(log: &'static AtomicUsize) -> Ends {
    Ends { back: ds3(log, 1, 2, 3), front: Vec::new() }
}

/// A local iterator over a local iterator: its next asks the inner next, which panics, so the
/// outer next hands its caller's drops on with itself as the inner left it.
pub struct Outer {
    pub inner: Ends,
    pub tag: D,
}

impl Iterator for Outer {
    type Item = D;
    fn next(&mut self) -> Option<D> {
        self.inner.next()
    }
}

/// A for loop: each turn calls next on the loop's iterator, which the unwind edge drops.
pub fn f(log: &'static AtomicUsize) {
    let mut last = D { log, id: 9 };
    for d in one_way(log) {
        last = d;
    }
    drop(last);
}

/// Rev asks next_back, which pops 5, then 2 and panics.
pub fn g(log: &'static AtomicUsize) {
    let mut it = Ends { back: ds3(log, 1, 2, 3), front: ds3(log, 4, 2, 5) }.rev();
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}

/// next_back called directly.
pub fn h(log: &'static AtomicUsize) {
    let mut it = Ends { back: ds3(log, 1, 2, 3), front: ds3(log, 4, 2, 5) };
    let a = it.next_back();
    let b = it.next_back();
    drop(b);
    drop(a);
}

/// The outer local iterator over the inner one.
pub fn k(log: &'static AtomicUsize) {
    let mut it = Outer { inner: one_way(log), tag: D { log, id: 4 } };
    let a = it.next();
    let b = it.next();
    drop(b);
    drop(a);
}
