// A drop and replace of a part of a local whose other part was moved out, where the old value
// panics when it drops: Rust moves the new value into the part, then drops that part alone.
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

/// The old part panics (9), the new part lands in x.1, then a drops (1) and x.1 drops (2).
/// P 912.
pub fn f(log: &'static AtomicUsize) {
    let mut x = (Some(D { log, id: 1 }), Some(D { log, id: 9 }));
    let a = x.0;
    x.1 = Some(D { log, id: 2 });
    drop(a);
}

/// The old part drops without a panic (3), then a (1) and x.1 (2): 312.
pub fn p_quiet(log: &'static AtomicUsize) {
    let mut x = (Some(D { log, id: 1 }), Some(D { log, id: 3 }));
    let a = x.0;
    x.1 = Some(D { log, id: 2 });
    drop(a);
}
