// MaybeUninit::assume_init has no row.
use std::mem::MaybeUninit;
pub fn f(x: MaybeUninit<u64>) -> u64 {
    unsafe { x.assume_init() }
}
