// An erased macro whose argument changes an atomic. Skipping the region would drop that.
use std::sync::atomic::{AtomicUsize, Ordering};

macro_rules! observe {
    ($e:expr) => {{
        let _x = $e;
    }};
}

pub fn f(a: &AtomicUsize) {
    observe!({
        a.fetch_add(1, Ordering::SeqCst);
        7usize
    });
}
