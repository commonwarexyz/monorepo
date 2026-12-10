//! A callee stores a pointer into the region through another argument.
use bytes::buf::UninitSlice;
fn stash(u: &mut UninitSlice, out: &mut *mut u8) {
    *out = u.as_mut_ptr();
}
pub fn f(buf: &mut [u8]) {
    let mut p: *mut u8 = core::ptr::null_mut();
    let u = UninitSlice::new(buf);
    stash(u, &mut p);
    unsafe {
        core::ptr::write_bytes(p, 42, 1);
    }
}
