//! Plumbing that runs the rules of the scheme for the claims. It adds no assumption.

use super::{
    model::{Commitment, Digest, Model},
    rules::{Checked, Chunk, check},
};
use crate::formal_hash::Hash;

/// A checked shard of the model.
pub(crate) type CheckedShard = Checked<Digest, Vec<u8>>;

/// Check every chunk against `root` at its own index, or `None` if one fails.
pub(crate) fn check_all<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    root: &Digest,
    chunks: &[Chunk<Vec<u8>, C::Proof>],
) -> Option<Vec<CheckedShard>> {
    let mut checked = Vec::new();
    let mut i = 0;
    while i < chunks.len() {
        let chunk = &chunks[i];
        match check(
            model,
            total,
            root,
            chunk.index,
            &chunk.shard,
            chunk.index,
            &chunk.proof,
        ) {
            Ok(c) => checked.push(c),
            Err(_) => return None,
        }
        i += 1;
    }
    Some(checked)
}

/// Check the chunks of `chunks` at `indices`, each requested at its index, or `None` if an index
/// is out of range or a check fails.
pub(crate) fn check_at<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    root: &Digest,
    chunks: &[Chunk<Vec<u8>, C::Proof>],
    indices: &[u16],
) -> Option<Vec<CheckedShard>> {
    let mut checked = Vec::new();
    let mut i = 0;
    while i < indices.len() {
        let index = indices[i] as usize;
        if index >= chunks.len() {
            return None;
        }
        let chunk = &chunks[index];
        match check(
            model,
            total,
            root,
            indices[i],
            &chunk.shard,
            chunk.index,
            &chunk.proof,
        ) {
            Ok(c) => checked.push(c),
            Err(_) => return None,
        }
        i += 1;
    }
    Some(checked)
}

/// Check `values` at `indices` against `root`, the commitment of `tree`, each with the opening
/// `tree` gives, or `None` if an index is out of range, has no opening or fails its check.
pub(crate) fn open_at<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    tree: &C::Tree,
    root: &Digest,
    values: &[Vec<u8>],
    indices: &[u16],
) -> Option<Vec<CheckedShard>> {
    let mut checked = Vec::new();
    let mut i = 0;
    while i < indices.len() {
        let index = indices[i];
        if index >= total || index as usize >= values.len() {
            return None;
        }
        match model.commitment.prove(tree, index as u32) {
            Some(proof) => match check(
                model,
                total,
                root,
                index,
                &values[index as usize],
                index,
                &proof,
            ) {
                Ok(c) => checked.push(c),
                Err(_) => return None,
            },
            None => return None,
        }
        i += 1;
    }
    Some(checked)
}

/// The shards of `chunks`, in order.
pub(crate) fn shards_of<P>(chunks: &[Chunk<Vec<u8>, P>]) -> Vec<Vec<u8>> {
    let mut shards = Vec::new();
    let mut i = 0;
    while i < chunks.len() {
        shards.push(chunks[i].shard.clone());
        i += 1;
    }
    shards
}

/// Whether `value` is none of `values` from position `from` on.
fn absent_from<T: PartialEq>(values: &[T], from: usize, value: &T) -> bool {
    let mut j = from;
    while j < values.len() {
        if values[j] == *value {
            return false;
        }
        j += 1;
    }
    true
}

/// Whether the values of `indices` are pairwise distinct.
pub(crate) fn distinct(indices: &[u16]) -> bool {
    let mut i = 0;
    while i < indices.len() {
        if !absent_from(indices, i + 1, &indices[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// The index of each of `chunks`.
pub(crate) fn indices_of<P>(chunks: &[Chunk<Vec<u8>, P>]) -> Vec<u16> {
    let mut indices = Vec::new();
    let mut i = 0;
    while i < chunks.len() {
        indices.push(chunks[i].index);
        i += 1;
    }
    indices
}

/// `chunks` with the shards at positions `i` and `j` exchanged.
pub(crate) fn swapped(chunks: &[CheckedShard], i: usize, j: usize) -> Vec<CheckedShard> {
    let mut swapped = chunks.to_vec();
    swapped.swap(i, j);
    swapped
}

/// The number of `chunks` with index `index`.
pub(crate) const fn count_index(chunks: &[CheckedShard], index: u16) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < chunks.len() {
        if chunks[i].index == index {
            count += 1;
        }
        i += 1;
    }
    count
}
