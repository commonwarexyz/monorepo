// Functions that call themselves without end. Rust overflows its stack and aborts, or loops
// where it reuses the frame. The model's outcome is div at every fuel (Core/Fix.lean).
use core::sync::atomic::{AtomicUsize, Ordering};

pub fn spin(n: u64) -> u64 {
    spin(n)
}

/// Adds one to the log at each level before the nested call.
pub fn count(log: &'static AtomicUsize) {
    log.fetch_add(1, Ordering::Relaxed);
    count(log)
}

pub fn f(n: u64) -> u64 {
    if n == 7 { 3 } else { spin(n) }
}
