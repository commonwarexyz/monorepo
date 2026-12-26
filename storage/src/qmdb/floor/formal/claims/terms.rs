//! What the claim is stated in. A module of its own, so that only the claim is a function of
//! [`super`].

/// Whether the values from index `i` on are strictly ascending.
pub(crate) fn ascends(values: &[u64], i: usize) -> bool {
    if i >= values.len() || values.len() - i == 1 {
        return true;
    }
    if values[i] >= values[i + 1] {
        return false;
    }
    ascends(values, i + 1)
}
