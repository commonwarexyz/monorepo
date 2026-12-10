// A Drop impl whose body writes a field, then panics (the shape of a paged Subscription whose drop
// resets a part): Rust drops the fields as the body left them. A drop method that takes the drops
// of the fields as lent runs them where it panics. Without that lent the extractor refuses it.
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

/// A subscription whose drop resets its first part, then panics.
pub struct Sub {
    pub a: D,
    pub b: D,
}

fn reset(d: &mut D) {
    *d = D { log: d.log, id: 7 };
    panic!("reset");
}

impl Drop for Sub {
    fn drop(&mut self) {
        reset(&mut self.a);
    }
}

/// The drop of s writes a, panics, then its parts drop as reset left them: P 172 in Rust.
pub fn f(log: &'static AtomicUsize) {
    let _s = Sub { a: D { log, id: 1 }, b: D { log, id: 2 } };
}
