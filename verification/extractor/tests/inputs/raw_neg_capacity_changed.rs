// The capacity is read, then the vector changes before it moves into the adopting function.
use std::mem::ManuallyDrop;
fn adopt(vec: Vec<u8>) -> (*mut u8, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let cap = vec.capacity();
    (vec.as_mut_ptr(), cap)
}
pub fn f(mut vec: Vec<u8>) -> Option<(*mut u8, usize)> {
    if vec.capacity() == 0 {
        return None;
    }
    vec.push(1);
    Some(adopt(vec))
}
