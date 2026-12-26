//! The terms the claims of `super` are stated in: prefixes and when two operations are the
//! same. Byte equality comes from the shared hash model, `crate::formal_hash`. Lean checks
//! every function of `super` as a claim, so these live in a module of their own.

use super::inputs::Operation;
use crate::formal_hash::bytes_eq;

/// Whether a part with this encoding can be in memory. Longer parts cannot exist; excluding them
/// keeps the encoding's length representable.
const fn part_fits(part: &[u8]) -> bool {
    part.len() <= usize::MAX / 4
}

/// Whether `op` can be in memory: each of its parts can.
pub(crate) fn fits(op: &Operation) -> bool {
    match op {
        Operation::Append(value) => part_fits(value),
        Operation::Commit(None, _) => true,
        Operation::Commit(Some(metadata), _) => part_fits(metadata),
    }
}

/// Whether the value/metadata of `op` has `value_size` bytes, which can be in memory.
pub(crate) const fn fixed_sizes(op: &Operation, value_size: usize) -> bool {
    if value_size > usize::MAX / 4 {
        return false;
    }
    match op {
        Operation::Append(value) => value.len() == value_size,
        Operation::Commit(None, _) => true,
        Operation::Commit(Some(metadata), _) => metadata.len() == value_size,
    }
}

/// Whether `a` is a prefix of `b`.
pub(crate) const fn is_prefix(a: &[u8], b: &[u8]) -> bool {
    if a.len() > b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `a` and `b` are the same operation: the same variant with the same parts.
pub(crate) fn same_operation(a: &Operation, b: &Operation) -> bool {
    match (a, b) {
        (Operation::Append(a), Operation::Append(b)) => bytes_eq(a, b),
        (Operation::Commit(None, a), Operation::Commit(None, b)) => a == b,
        (Operation::Commit(Some(ma), a), Operation::Commit(Some(mb), b)) => {
            bytes_eq(ma, mb) && a == b
        }
        _ => false,
    }
}

/// Whether `a` and `b` are commits that carry metadata encodings of which one is a proper prefix
/// of the other: a value codec that is not prefix-free. Commits with equal metadata are not, so
/// two that differ only in their floor are no exception to a claim.
pub(crate) fn prefix_conflict(a: &Operation, b: &Operation) -> bool {
    match (a, b) {
        (Operation::Commit(Some(a), _), Operation::Commit(Some(b), _)) => {
            a.len() != b.len() && (is_prefix(a, b) || is_prefix(b, a))
        }
        _ => false,
    }
}
