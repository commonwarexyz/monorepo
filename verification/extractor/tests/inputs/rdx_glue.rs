// The drop glue of values with parts. rustc drops each part with a drop call of its own: when
// the drop of a part panics, the later parts still drop, and the panic goes on after the last.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id. Then it panics when boom is set.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub boom: bool,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.boom {
            panic!("boom");
        }
    }
}

pub struct Three {
    pub a: D,
    pub b: D,
    pub c: D,
}

pub struct Tuple(pub D, pub D, pub D);

pub enum Either {
    One(D),
    Three(D, D, D),
}

pub struct Inner {
    pub a: D,
    pub b: D,
}

pub struct Outer {
    pub x: Inner,
    pub y: D,
}

/// A Drop impl whose drop method logs 9 and panics. It changes n, which has no destructor.
pub struct Wired {
    pub log: &'static AtomicUsize,
    pub n: usize,
    pub a: D,
    pub b: D,
}

impl Drop for Wired {
    fn drop(&mut self) {
        self.n += 1;
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + 9, Ordering::Relaxed);
        if self.n > 0 {
            panic!("the drop method panics");
        }
    }
}

fn d(log: &'static AtomicUsize, id: usize, boom: bool) -> D {
    D { log, id, boom }
}

/// Drops the value of case k: 0 a struct whose parts do not panic, 1 a struct whose second part
/// panics, 2 a tuple struct, 3 an enum, 4 a struct whose first part is a struct whose first
/// part panics, 5 a struct whose drop method panics, 6 the enum's variant of one part.
pub fn f(log: &'static AtomicUsize, k: usize) {
    match k {
        0 => drop(Three { a: d(log, 1, false), b: d(log, 2, false), c: d(log, 3, false) }),
        1 => drop(Three { a: d(log, 1, false), b: d(log, 2, true), c: d(log, 3, false) }),
        2 => drop(Tuple(d(log, 1, false), d(log, 2, true), d(log, 3, false))),
        3 => drop(Either::Three(d(log, 1, false), d(log, 2, true), d(log, 3, false))),
        4 => drop(Outer { x: Inner { a: d(log, 1, true), b: d(log, 2, false) }, y: d(log, 3, false) }),
        5 => drop(Wired { log, n: 0, a: d(log, 1, false), b: d(log, 2, false) }),
        _ => drop(Either::One(d(log, 1, true))),
    }
}
