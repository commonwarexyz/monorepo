// Raw pointer equality compares addresses. Two distinct arrays with equal bytes are not
// equal, so no value-level comparison in Lean can stand for it. Found by review.
pub fn f(a: *const [u8], b: *const [u8]) -> bool {
    a == b
}
