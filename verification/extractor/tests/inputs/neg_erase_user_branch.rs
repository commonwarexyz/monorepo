// An erased macro whose argument changes an atomic under a condition of the caller, not of the
// event. The change runs whether or not the event is enabled.
use std::sync::atomic::{AtomicUsize, Ordering};

macro_rules! observe {
    ($e:expr) => {{
        let _x = $e;
    }};
}

pub fn f(a: &AtomicUsize, c: bool) {
    observe!(if c { a.fetch_add(1, Ordering::SeqCst) } else { 0 });
}
