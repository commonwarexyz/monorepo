// A slice made from a raw pointer, written through, and one returned by AsMut: each write
// goes back through the pointer.
use std::ptr::NonNull;
pub struct Buf {
    ptr: NonNull<u8>,
    len: usize,
}
impl AsMut<[u8]> for Buf {
    fn as_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}
pub fn f(b: &mut Buf, p: *mut u8, v: u8) {
    let s = unsafe { std::slice::from_raw_parts_mut(p, 2) };
    s[1] = v;
    b.as_mut()[0] = v;
}
