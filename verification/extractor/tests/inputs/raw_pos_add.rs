// Byte pointer arithmetic is the row Commonware.Raw.add.
use std::ptr::NonNull;
pub struct Buf { ptr: NonNull<u8>, len: usize }
pub fn f(b: &Buf, start: usize) -> NonNull<u8> {
    let _ = b.len;
    unsafe { b.ptr.add(start) }
}
