// A vector moved into a function that takes its capacity from the caller, with no read before.
use std::mem::ManuallyDrop;
fn adopt(vec: Vec<u8>) -> (*mut u8, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let cap = vec.capacity();
    (vec.as_mut_ptr(), cap)
}
pub fn f(vec: Vec<u8>) -> (*mut u8, usize) {
    adopt(vec)
}
