// A byte slice made from a raw pointer is the row fromRawParts.
use std::ptr::NonNull;
pub struct View { ptr: NonNull<u8>, len: usize }
impl AsRef<[u8]> for View {
    fn as_ref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}
pub fn f(v: &View) -> usize {
    v.as_ref().len()
}
