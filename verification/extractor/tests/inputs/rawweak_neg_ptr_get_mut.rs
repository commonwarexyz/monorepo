// AtomicPtr has no weak operation: get_mut.
use std::sync::atomic::AtomicPtr;

pub fn f(a: &mut AtomicPtr<u8>) -> *mut u8 {
    *a.get_mut()
}
