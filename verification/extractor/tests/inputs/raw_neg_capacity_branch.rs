// The capacity read does not come before the call on every path.
use std::mem::ManuallyDrop;
fn adopt(vec: Vec<u8>) -> (*mut u8, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let cap = vec.capacity();
    (vec.as_mut_ptr(), cap)
}
pub fn f(vec: Vec<u8>, check: bool) -> Option<(*mut u8, usize)> {
    if check && vec.capacity() == 0 {
        return None;
    }
    Some(adopt(vec))
}
