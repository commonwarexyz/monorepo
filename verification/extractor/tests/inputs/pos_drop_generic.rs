// Dropping a value of a type parameter can run any destructor, also one that panics. The
// drop must stay in the output as an uninterpreted effect. Found by review.
pub fn f<T>(_x: T) -> u8 {
    7
}
