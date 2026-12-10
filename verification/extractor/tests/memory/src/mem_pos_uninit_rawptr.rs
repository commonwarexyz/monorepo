//! A raw pointer made from the region: the borrow ends after its last use, the write.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8]) {
    let u = UninitSlice::new(buf);
    let p: *mut u8 = u.as_mut_ptr();
    unsafe {
        core::ptr::write_bytes(p, 42, 1);
    }
}
