// AtomicPtr::swap has no row.
use std::sync::atomic::{AtomicPtr, Ordering};
pub fn f(a: &AtomicPtr<u8>, p: *mut u8) -> *mut u8 {
    a.swap(p, Ordering::AcqRel)
}
