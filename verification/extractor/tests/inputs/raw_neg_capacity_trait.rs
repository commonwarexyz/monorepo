// A trait method cannot take the capacity from its caller: callers through the trait pass
// only the vector. So its own read is the vector's second.
use std::mem::ManuallyDrop;
pub struct Buf(*mut u8, usize);
impl From<Vec<u8>> for Buf {
    fn from(vec: Vec<u8>) -> Self {
        let mut vec = ManuallyDrop::new(vec);
        let cap = vec.capacity();
        Buf(vec.as_mut_ptr(), cap)
    }
}
pub fn f(vec: Vec<u8>) -> Option<Buf> {
    if vec.capacity() == 0 {
        return None;
    }
    Some(Buf::from(vec))
}
