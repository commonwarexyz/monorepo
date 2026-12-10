// Drop impls whose drop method changes a field that the destructor drops after it. The method
// takes the drops of the fields as lent (sync_lent), so where it panics the fields drop as it
// left them, and after it returns they drop as it left them. Rust's logs: tests/droplogs.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log: the log v becomes 10 v + id. The one with
/// id 9 panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom");
        }
    }
}

/// Its drop method replaces the first part and returns.
pub struct Write {
    pub a: D,
    pub b: D,
}

impl Drop for Write {
    fn drop(&mut self) {
        self.a = D { log: self.a.log, id: 7 };
    }
}

/// Its drop method takes the first part out, then panics while it holds it.
pub struct Take {
    pub a: Option<D>,
    pub b: D,
}

impl Drop for Take {
    fn drop(&mut self) {
        let t = self.a.take();
        if t.is_some() {
            panic!("take");
        }
    }
}

fn reset(d: &mut D) {
    *d = D { log: d.log, id: 7 };
    panic!("reset");
}

/// Its drop method replaces the second part in a callee that then panics.
pub struct Second {
    pub a: D,
    pub b: D,
}

impl Drop for Second {
    fn drop(&mut self) {
        reset(&mut self.b);
    }
}

/// Its drop method calls a method that borrows the whole value, replaces the first part and
/// panics.
pub struct Whole {
    pub a: D,
    pub b: D,
}

impl Whole {
    fn bump(&mut self) {
        self.a = D { log: self.a.log, id: 7 };
        panic!("bump");
    }
}

impl Drop for Whole {
    fn drop(&mut self) {
        self.bump();
    }
}

/// Its drop method replaces the first part, whose old value panics when it drops: the cleanup
/// block moves the new value in, then the method unwinds.
pub struct Refill {
    pub a: D,
    pub b: D,
}

impl Drop for Refill {
    fn drop(&mut self) {
        self.a = D { log: self.a.log, id: 7 };
    }
}

/// A part with such a destructor, then a part after it.
pub struct Outer {
    pub s: Second,
    pub c: D,
}

/// A generic value whose drop method takes its first part out, then panics while it holds it.
pub struct Held<T> {
    pub a: Option<T>,
    pub b: D,
}

impl<T> Drop for Held<T> {
    fn drop(&mut self) {
        let t = self.a.take();
        if t.is_some() {
            panic!("held");
        }
    }
}

/// Write: the old first part drops in the method, then 7 and 2 at the end: 172.
pub fn f(log: &'static AtomicUsize) {
    let _w = Write { a: D { log, id: 1 }, b: D { log, id: 2 } };
}

/// Take: the taken part drops with the method's frame, then the parts as it left them: P 12.
pub fn g(log: &'static AtomicUsize) {
    let _t = Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
}

/// Second: 2 drops in reset, then 1 and the new 7: P 217.
pub fn h(log: &'static AtomicUsize) {
    let _s = Second { a: D { log, id: 1 }, b: D { log, id: 2 } };
}

/// Whole: 1 drops in bump, then the new 7 and 2: P 172.
pub fn k(log: &'static AtomicUsize) {
    let _w = Whole { a: D { log, id: 1 }, b: D { log, id: 2 } };
}

/// Refill: 9 drops and panics, then the new 7 and 2: P 972.
pub fn m(log: &'static AtomicUsize) {
    let _r = Refill { a: D { log, id: 9 }, b: D { log, id: 2 } };
}

/// Outer: the part s unwinds as in h, then the part c: P 2173.
pub fn n(log: &'static AtomicUsize) {
    let _o = Outer { s: Second { a: D { log, id: 1 }, b: D { log, id: 2 } }, c: D { log, id: 3 } };
}

/// Held at D: the taken part drops with the method's frame, then 2: P 12.
pub fn p(log: &'static AtomicUsize) {
    let _h = Held { a: Some(D { log, id: 1 }), b: D { log, id: 2 } };
}
