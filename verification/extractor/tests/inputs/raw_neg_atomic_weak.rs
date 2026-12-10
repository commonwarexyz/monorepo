// AtomicPtr::compare_exchange_weak has no row.
use std::sync::atomic::{AtomicPtr, Ordering};
pub fn f(a: &AtomicPtr<u8>, p: *mut u8, q: *mut u8) -> bool {
    a.compare_exchange_weak(p, q, Ordering::AcqRel, Ordering::Acquire).is_ok()
}
