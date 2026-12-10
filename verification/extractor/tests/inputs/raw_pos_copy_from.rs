// copy_nonoverlapping from a slice value into raw memory is the row copyFromValue.
use std::ptr::NonNull;
pub struct Buf { ptr: NonNull<u8>, len: usize }
pub fn f(b: &mut Buf, src: &[u8]) {
    let n = src.len();
    unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), b.ptr.as_ptr().add(b.len), n) };
    b.len += n;
}
