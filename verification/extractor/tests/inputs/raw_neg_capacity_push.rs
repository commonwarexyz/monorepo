// A vector lent mutably after its capacity read: the borrow could move it on to another read.
pub fn f(mut vec: Vec<u8>) -> usize {
    let cap = vec.capacity();
    vec.push(1);
    cap
}
