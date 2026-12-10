//! Iterator::step_by and Iterator::sum (Std/IterMore.lean): the items 0, 3, 6, .. below n, added.
pub fn f(n: usize) -> usize {
    (0..n).step_by(3).sum()
}
