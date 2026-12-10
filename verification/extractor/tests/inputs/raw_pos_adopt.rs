// A vector in ManuallyDrop whose capacity is read once and whose pointer is taken is adopted.
use std::mem::ManuallyDrop;
pub fn f(vec: Vec<u8>) -> Option<(*mut u8, usize, usize)> {
    let mut vec = ManuallyDrop::new(vec);
    let len = vec.len();
    let cap = vec.capacity();
    if cap == 0 {
        return None;
    }
    Some((vec.as_mut_ptr(), len, cap))
}
