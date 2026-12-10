// A Drop impl over raw memory is generated, and the destructor of the type runs it.
use std::alloc::{dealloc, Layout};
use std::ptr::NonNull;
pub struct Buf { ptr: NonNull<u8>, cap: usize }
impl Drop for Buf {
    fn drop(&mut self) {
        let layout = Layout::array::<u8>(self.cap).expect("layout");
        unsafe { dealloc(self.ptr.as_ptr(), layout) };
    }
}
pub fn f(b: Buf) -> usize {
    let n = b.cap;
    drop(b);
    n
}
