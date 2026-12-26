//! Plumbing that hands production its arguments. It adds no assumption.

use super::super::alloc::vec::Vec;
use crate::{Hash, Hasher};

/// Whether `message` has at most `isize::MAX` bytes, as every Rust slice does. The model of a slice
/// in Lean allows `usize::MAX`.
pub(crate) const fn fits(message: &[u8]) -> bool {
    message.len() <= isize::MAX as usize
}

/// Whether `bytes` can be a subtree at `offset`, as `hash_subtree_non_root` requires: it is not
/// empty, it starts at a chunk, and no larger subtree starts there. The offsets of its bytes fit in
/// `u64`.
pub(crate) const fn is_subtree(bytes: &[u8], offset: u64) -> bool {
    let len = bytes.len() as u64;
    if !fits(bytes) || len == 0 || !offset.is_multiple_of(1024) || len > u64::MAX - offset {
        return false;
    }
    // The lowest bit that is set in the offset.
    offset == 0 || len <= offset & (!offset + 1)
}

/// Appends `part` to `message`.
fn append(message: &mut Vec<u8>, part: &[u8]) {
    let mut i = 0;
    while i < part.len() {
        message.push(part[i]);
        i += 1;
    }
}

/// The concatenation of `parts`, unless its length overflows `usize`.
pub(crate) fn concat(parts: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        if parts[i].len() > usize::MAX - message.len() {
            return None;
        }
        append(&mut message, &parts[i]);
        i += 1;
    }
    Some(message)
}

/// Streams `parts` through `hasher`, one `update` for each.
pub(crate) fn stream(mut hasher: Hasher, parts: &[Vec<u8>]) -> Hash {
    let mut i = 0;
    while i < parts.len() {
        hasher.update(&parts[i]);
        i += 1;
    }
    hasher.finalize()
}

/// Whether two digests agree byte for byte.
pub(crate) const fn same(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}
