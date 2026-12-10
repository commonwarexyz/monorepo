//! A callee stores a pointer into the region through a mutable reference inside a tuple.
use bytes::buf::UninitSlice;
fn stash(t: (&mut UninitSlice, &mut *mut u8)) {
    *t.1 = t.0.as_mut_ptr();
}
pub fn f(buf: &mut [u8]) {
    let mut p: *mut u8 = core::ptr::null_mut();
    let u = UninitSlice::new(buf);
    stash((u, &mut p));
    unsafe { core::ptr::write_bytes(p, 42, 1) }
}
