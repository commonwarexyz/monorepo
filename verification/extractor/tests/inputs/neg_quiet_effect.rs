// An erased event whose argument calls a function that bumps an atomic, in a function under
// quiet_events: skipping the event would lose the write, so the entry is refused.
mod metrics {
    pub fn enabled() -> bool {
        true
    }
    pub fn emit(_v: u64) {}
}

macro_rules! observe {
    ($x:expr) => {{
        if metrics::enabled() {
            metrics::emit($x);
        }
    }};
}

use std::sync::atomic::{AtomicU64, Ordering};

static COUNT: AtomicU64 = AtomicU64::new(0);

fn bump() -> u64 {
    COUNT.fetch_add(1, Ordering::Relaxed)
}

pub fn f(x: u64) {
    observe!(x ^ bump())
}
