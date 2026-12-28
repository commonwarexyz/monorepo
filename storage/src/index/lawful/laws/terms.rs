//! The terms the laws are stated in. Lean checks every function of [`super`] as a law, so
//! these live in a module of their own.

/// Whether two lists of values are equal.
pub(crate) fn same_values(a: &[u64], b: &[u64]) -> bool {
    a == b
}

/// Whether a chain of `chain.len()` overflow values, with its inline value and one more value,
/// could not be held in a vector. Such a chain cannot exist in memory; excluding it keeps the
/// laws' lists representable.
pub(crate) const fn too_long(chain: &[u64]) -> bool {
    chain.len() > usize::MAX - 2
}
