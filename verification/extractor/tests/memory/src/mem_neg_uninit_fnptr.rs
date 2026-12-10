//! A function pointer stores the pointer through its second argument.
use bytes::buf::UninitSlice;
fn stash(u: &mut UninitSlice, out: &mut *mut u8) {
    *out = u.as_mut_ptr();
}
pub fn f(buf: &mut [u8]) {
    let mut p: *mut u8 = core::ptr::null_mut();
    let st: fn(&mut UninitSlice, &mut *mut u8) = stash;
    let u = UninitSlice::new(buf);
    st(u, &mut p);
    unsafe { core::ptr::write_bytes(p, 42, 1) }
}
