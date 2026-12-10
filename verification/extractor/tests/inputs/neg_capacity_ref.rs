// One capacity read through a shared reference. The caller still holds the vector and can
// read it again, and each read would draw its own answer.
pub fn f(v: &Vec<u64>) -> bool {
    v.capacity() >= v.len()
}
