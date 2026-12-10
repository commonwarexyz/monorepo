// AtomicPtr has no weak operation: load.
use std::sync::atomic::{AtomicPtr, Ordering};

pub fn f(a: &AtomicPtr<u8>) -> *mut u8 {
    a.load(Ordering::Acquire)
}
