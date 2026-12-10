// AtomicPtr has no weak operation: compare_exchange.
use std::sync::atomic::{AtomicPtr, Ordering};

pub fn f(a: &AtomicPtr<u8>, old: *mut u8, new: *mut u8) -> bool {
    a.compare_exchange(old, new, Ordering::Release, Ordering::Acquire).is_ok()
}
