// rustc chooses impl From<bool> for u64. The hand model of impl<T> From<T> for T has the head
// From T T, which does not meet From U64 Bool: the heads are read with their variables.
pub fn f(b: bool) -> u64 {
    u64::from(b)
}
