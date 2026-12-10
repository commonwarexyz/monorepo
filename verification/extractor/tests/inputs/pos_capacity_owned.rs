// One capacity read of a vector the function owns, then only shared borrows and its drop:
// the one answer this vector ever gets.
pub fn f(v: Vec<u64>) -> bool {
    v.capacity() >= v.len()
}
