// AtomicPtr has no weak operation: new.
use std::sync::atomic::AtomicPtr;

pub fn f(p: *mut u8) -> AtomicPtr<u8> {
    AtomicPtr::new(p)
}
