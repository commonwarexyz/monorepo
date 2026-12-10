// Under the weak switch an atomic access is the weak operation of the model, with the
// ordering the MIR passes.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed)
}
