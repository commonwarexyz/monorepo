// A drop and replace through a reference whose old value panics when it drops: Rust moves the
// new value in through the reference, then drops the owner with it.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log: the log v becomes 10 v + id. The one with id 9
/// panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

/// A vector in a field of a struct.
pub struct S {
    pub items: Vec<D>,
    pub n: usize,
}

/// An element of the vector field of a local struct replaced through IndexMut: the struct drops
/// the new element. P 92.
pub fn f(log: &'static AtomicUsize) {
    let mut s = S { items: Vec::new(), n: 0 };
    s.items.push(D { log, id: 9 });
    s.items[0] = D { log, id: 2 };
    s.n = 1;
}
