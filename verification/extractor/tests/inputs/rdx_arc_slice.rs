// Arc<[T]>::from(&[T]) at elements that are not Copy: std clones each element in order into a
// new counted allocation. When a clone panics, the clones made so far drop in order, then the
// panic leaves through the caller, which drops its vector.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A value whose drop appends its id to the log and whose clone appends 7, one decimal digit
/// per event: the log v becomes 10 v + digit. A clone has the id plus 3. The clone of the value
/// whose id is boom panics after it logs.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub boom: usize,
}

fn append(log: &'static AtomicUsize, digit: usize) {
    let v = log.load(Ordering::Relaxed);
    log.fetch_add(v * 9 + digit, Ordering::Relaxed);
}

impl Clone for D {
    fn clone(&self) -> Self {
        append(self.log, 7);
        if self.id == self.boom {
            panic!("boom");
        }
        D { log: self.log, id: self.id + 3, boom: self.boom }
    }
}

impl Drop for D {
    fn drop(&mut self) {
        append(self.log, self.id);
    }
}

/// The values 1, 2 and 3, built by push: the vec! macro writes through MaybeUninit, which the
/// extractor refuses.
fn three(log: &'static AtomicUsize, boom: usize) -> Vec<D> {
    let mut v = Vec::new();
    v.push(D { log, id: 1, boom });
    v.push(D { log, id: 2, boom });
    v.push(D { log, id: 3, boom });
    v
}

/// The Arc of the clones of three values, dropped, then the values.
pub fn f(log: &'static AtomicUsize, boom: usize) {
    let v = three(log, boom);
    let a: Arc<[D]> = Arc::from(v.as_slice());
    drop(a);
}

/// The conversion in a generic function: its instance takes the Clone of the caller's type.
pub fn h<T: Clone>(s: &[T]) -> Arc<[T]> {
    Arc::from(s)
}

/// f through the generic function.
pub fn k(log: &'static AtomicUsize, boom: usize) {
    let v = three(log, boom);
    let a = h(v.as_slice());
    drop(a);
}

/// f through Into, whose impl for a From conversion calls it.
pub fn i(log: &'static AtomicUsize, boom: usize) {
    let v = three(log, boom);
    let a: Arc<[D]> = v.as_slice().into();
    drop(a);
}

/// The same with a second handle of the Arc, which keeps the clones while the values drop.
pub fn g(log: &'static AtomicUsize, boom: usize) {
    let v = three(log, boom);
    let a: Arc<[D]> = Arc::from(v.as_slice());
    let b = a.clone();
    drop(a);
    drop(v);
    drop(b);
}
