// A Drop impl of an enum whose drop method replaces the part of a variant: the destructor of an
// enum drops the parts of the value it was given, and takes no drops of them as lent, so the
// extractor refuses it. Rust drops the part as the method left it.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log: the log v becomes 10 v + id.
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

/// An enum whose drop method replaces the part of its first variant.
pub enum E {
    A(D),
    B,
}

impl Drop for E {
    fn drop(&mut self) {
        if let E::A(d) = self {
            *d = D { log: d.log, id: 7 };
        }
    }
}

/// The old part 1 drops in the method, then the new 7: 17 in Rust.
pub fn f(log: &'static AtomicUsize) {
    let _e = E::A(D { log, id: 1 });
}
