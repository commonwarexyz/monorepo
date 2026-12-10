// An erased macro hands a closure to an erased function. The closure changes an atomic, and
// removing the call would remove that change.
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod metrics {
    pub fn sink<F: FnOnce()>(f: F) {
        f();
    }
}

macro_rules! observe {
    ($e:expr) => {
        $crate::metrics::sink(|| {
            $e;
        })
    };
}

pub fn f(a: &AtomicUsize) {
    observe!(a.fetch_add(1, Ordering::SeqCst));
}
