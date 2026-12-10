// Two capacity reads in one body, of a vector whose elements are not bytes: the model would
// answer each read anew.
pub fn f(v: Vec<u32>) -> (usize, usize) {
    let a = v.capacity();
    let b = v.capacity();
    (a, b)
}
