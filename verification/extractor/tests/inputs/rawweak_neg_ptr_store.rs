// AtomicPtr has no weak operation: store.
use std::sync::atomic::{AtomicPtr, Ordering};

pub fn f(a: &AtomicPtr<u8>, p: *mut u8) {
    a.store(p, Ordering::Release)
}
