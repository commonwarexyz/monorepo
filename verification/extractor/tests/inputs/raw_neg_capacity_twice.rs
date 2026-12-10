// Two capacity reads of one vector in one body: the model would answer each read anew.
pub fn f(vec: Vec<u8>) -> (usize, usize) {
    let a = vec.capacity();
    let b = vec.capacity();
    (a, b)
}
