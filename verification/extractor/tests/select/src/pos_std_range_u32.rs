//! Step for u32 (Std/Adapters.lean): a range of u32 walked by next, its items added.
pub fn f(n: u32) -> u32 {
    (0..n).sum()
}
