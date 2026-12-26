//! Plumbing that hands production its arguments. It adds no assumption.

use super::super::alloc::vec::Vec;
use crate::blake3::Digest;
use super::{backend::Reference, model};
use crate::Hasher;

/// Appends `part` to `message`.
pub(crate) fn append(message: &mut Vec<u8>, part: &[u8]) {
    let mut i = 0;
    while i < part.len() {
        message.push(part[i]);
        i += 1;
    }
}

/// Whether two digests agree byte for byte.
pub(crate) const fn same(left: &Digest, right: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if left.0[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The kernel of the claim about `hash_many`: it hashes whole messages one by one.
pub(crate) fn hash_whole(batch: &[Vec<u8>]) -> Vec<Digest> {
    let mut digests = Vec::new();
    let mut i = 0;
    while i < batch.len() {
        digests.push(Reference::hash(&[&batch[i]]));
        i += 1;
    }
    digests
}

/// Whether `digests` holds the digest of each message, in order.
pub(crate) fn same_digests(digests: &[Digest], messages: &[Vec<u8>]) -> bool {
    if digests.len() != messages.len() {
        return false;
    }
    let mut i = 0;
    while i < messages.len() {
        if !same(&digests[i], &model::hash(&messages[i])) {
            return false;
        }
        i += 1;
    }
    true
}

/// What `Input::hash` computes when the message is one slice, for the extraction: Aeneas rejects
/// the loops of production's `Input` over a slice of slices. `tests` compares the two.
#[cfg(any(test, lawful))]
pub(crate) fn hash_range<H: crate::blake3::Backend>(
    message: &[u8],
    range: core::ops::Range<usize>,
) -> Vec<(usize, [u8; 32])> {
    let len = message.len();
    let mut start = range.start;
    let mut end = range.end;
    if end == len / super::model::CHUNK {
        end = len.div_ceil(super::model::CHUNK);
    }
    let mut nodes = Vec::new();
    while start < end {
        let count = 1usize << start.trailing_zeros().min((end - start).ilog2());
        let offset = start * super::model::CHUNK;
        let bytes = (len - offset).min(count * super::model::CHUNK);
        nodes.push((
            count,
            H::hash_subtree(&message[offset..offset + bytes], offset as u64),
        ));
        start += count;
    }
    nodes
}
