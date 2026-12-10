//! The destination comes in as a parameter: the pointer leaves the body.
use bytes::buf::UninitSlice;
fn stash(u: &mut UninitSlice, out: &mut *mut u8) {
    *out = u.as_mut_ptr();
}
pub fn f(buf: &mut [u8], out: &mut *mut u8) {
    let u = UninitSlice::new(buf);
    stash(u, out);
}
