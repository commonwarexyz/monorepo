// A drop and replace of a part of a local whose old value panics when it drops: Rust moves the
// new value into the part, then drops the local with it (drops_gen.rs local_refills). The shape
// of utils thread_local.rs Cached::take, whose guard reads the part it is given back.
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

/// A guard that appends 5 when its part holds a value, 6 when it holds none.
pub struct Cleanup {
    pub log: &'static AtomicUsize,
    pub cached: Option<D>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let mark = if self.cached.is_some() { 5 } else { 6 };
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + mark, Ordering::Relaxed);
    }
}

/// The old part drops and panics (9), the new one lands in the part, the guard sees it (5),
/// then the part drops (2). P 952.
pub fn f(log: &'static AtomicUsize) {
    let mut c = Cleanup { log, cached: Some(D { log, id: 9 }) };
    let v = D { log, id: 2 };
    c.cached = Some(v);
}

/// The old part drops without a panic (1), then the guard (5) with the new part (2). 152.
pub fn p_quiet(log: &'static AtomicUsize) {
    let mut c = Cleanup { log, cached: Some(D { log, id: 1 }) };
    let v = D { log, id: 2 };
    c.cached = Some(v);
}
