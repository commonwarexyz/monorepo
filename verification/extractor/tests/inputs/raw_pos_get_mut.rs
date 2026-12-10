// AtomicPtr::get_mut is the value of the cell and its write-back, applied where the &mut ends.
use std::sync::atomic::AtomicPtr;
pub struct Slot(AtomicPtr<u8>);
pub fn f(c: &mut Slot, p: *mut u8) -> *mut u8 {
    let slot = c.0.get_mut();
    let old = *slot;
    *slot = p;
    old
}
