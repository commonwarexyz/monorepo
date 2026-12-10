// get_mut under &mut self: a non-atomic read, and the write-back of each write through the
// reference (Core/WeakSync.lean get_mut).
use std::sync::atomic::AtomicU8;

pub fn f(a: &mut AtomicU8) -> u8 {
    let current = a.get_mut();
    if *current & 1 == 0 {
        *current |= 2;
    }
    *current
}
