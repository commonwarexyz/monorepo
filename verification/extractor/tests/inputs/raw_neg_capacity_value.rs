// A function that takes the capacity from its caller, named as a value.
use std::mem::ManuallyDrop;
fn adopt(vec: Vec<u8>) -> (*mut u8, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let cap = vec.capacity();
    (vec.as_mut_ptr(), cap)
}
pub fn f(vec: Vec<u8>) -> Option<(*mut u8, usize)> {
    if vec.capacity() == 0 {
        return None;
    }
    Some(vec).map(adopt)
}
