// The reached shape of From<Vec<u8>> for IoBufMut and Owner::adopt_vec: the caller reads the
// capacity once and the adopting function takes that answer instead of reading again.
use std::mem::ManuallyDrop;
fn adopt(vec: Vec<u8>) -> (*mut u8, usize, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let len = vec.len();
    let cap = vec.capacity();
    assert!(cap > 0, "capacity must be greater than zero");
    (vec.as_mut_ptr(), len, cap)
}
pub fn f(vec: Vec<u8>) -> Option<(*mut u8, usize, usize)> {
    if vec.capacity() == 0 {
        return None;
    }
    Some(adopt(vec))
}
