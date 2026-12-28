//! Reconstruction of the root from selected elements at strictly ascending locations and the
//! digests of a position-keyed multi-proof.
//!
//! A model of production's multi-proof verification. Every peak that holds selected elements is rebuilt from
//! them, and every other node the reconstruction needs is read from the proof by its position.
//! When a subtree holds selected elements and so does its sibling, the proof also lists the
//! subtree's digest, which production compares with the rebuilt one and this model only looks up. The peak list is folded and committed with
//! [`fold_peaks`] and `commit` as `Hasher::root` does.

use super::{
    LeafBytes,
    element::{Nodes, Peak, fold_peaks},
    range::valid_peaks,
};
use alloc::vec::Vec;
use bytes::BytesMut;

/// The inputs of a multi-proof: the selected `elements` at strictly ascending `locations`, and
/// the proof's `digests` of the nodes at strictly ascending `positions`.
pub(crate) struct Multi<'a, E, D> {
    /// Locations of the selected elements.
    pub(crate) locations: &'a [u64],
    /// The selected elements.
    pub(crate) elements: &'a [E],
    /// Positions of the proof's digests.
    pub(crate) positions: &'a [u64],
    /// The proof's digests.
    pub(crate) digests: &'a [D],
}

/// The proof's digest of the node at `position`, if the proof lists one.
pub(crate) fn witness<E, D: Copy>(inputs: &Multi<'_, E, D>, position: u64) -> Option<D> {
    let index = inputs.positions.binary_search(&position).ok()?;
    if index < inputs.digests.len() {
        Some(inputs.digests[index])
    } else {
        None
    }
}

/// The digest of the subtree at `position` with `2^height` leaves, the first at location
/// `first`, that holds the selected elements `lo..hi`: read from the proof if there are none,
/// and rebuilt otherwise. If `sibling_selected`, the proof must also list a digest for the subtree,
/// which is not compared with the rebuilt one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn child<N: Nodes, E: LeafBytes>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    hi: usize,
    sibling_selected: bool,
    scratch: &mut BytesMut,
) -> Option<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    if lo >= hi {
        return witness(inputs, position);
    }
    let digest = rebuild_multi(nodes, position, height, first, inputs, lo, hi, scratch)?;
    if sibling_selected {
        let _ = witness(inputs, position)?;
    }
    Some(digest)
}

/// Rebuilds the subtree at `position` with `2^height` leaves, the first at location `first`,
/// from its selected elements `lo..hi`, which are not empty, and the proof's digests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_multi<N: Nodes, E: LeafBytes>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    hi: usize,
    scratch: &mut BytesMut,
) -> Option<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    if height >= 64 || lo >= hi || hi > inputs.elements.len() {
        return None;
    }
    if height == 0 {
        if hi - lo != 1 {
            return None;
        }
        return Some(nodes.leaf_digest(position, inputs.elements[lo].as_bytes(scratch)));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    // Leaf locations past `u64::MAX` do not exist.
    if half > u64::MAX - first {
        return None;
    }
    let bound = first + half;
    let mid = lo + inputs.locations[lo..hi].partition_point(move |&loc| loc < bound);
    let left_digest = child(
        nodes,
        left,
        height - 1,
        first,
        inputs,
        lo,
        mid,
        mid < hi,
        scratch,
    )?;
    let right_digest = child(
        nodes,
        right,
        height - 1,
        first + half,
        inputs,
        mid,
        hi,
        lo < mid,
        scratch,
    )?;
    Some(nodes.node_digest(position, &left_digest, &right_digest))
}

/// Appends the digests of `peaks[k..]` to `list`, the selected elements from `lo` on going to
/// the peaks that hold them. Returns whether every peak has a digest and every selected element
/// a peak.
pub(crate) fn multi_peaks<N: Nodes, E: LeafBytes>(
    nodes: &N,
    peaks: &[Peak],
    k: usize,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    list: &mut Vec<N::Digest>,
    scratch: &mut BytesMut,
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    let count = inputs.locations.len();
    if k >= peaks.len() {
        return lo == count;
    }
    let peak = &peaks[k];
    let end = peak.start + (1u64 << peak.height);
    let hi = lo + inputs.locations[lo..count].partition_point(move |&loc| loc < end);
    let Some(digest) = child(
        nodes,
        peak.position,
        peak.height,
        peak.start,
        inputs,
        lo,
        hi,
        hi - lo != count,
        scratch,
    ) else {
        return false;
    };
    list.push(digest);
    multi_peaks(nodes, peaks, k + 1, inputs, hi, list, scratch)
}

/// Whether `values[i..]` is strictly ascending.
pub(crate) fn ascending(values: &[u64], i: usize) -> bool {
    if i + 1 >= values.len() {
        return true;
    }
    if values[i] >= values[i + 1] {
        return false;
    }
    ascending(values, i + 1)
}

/// The peak list of a multi-proof of `inputs` in a structure with `leaves` leaves, or `None`
/// if the proof is invalid.
pub(crate) fn multi_list<N: Nodes, E: LeafBytes>(
    nodes: &N,
    leaves: u64,
    inputs: &Multi<'_, E, N::Digest>,
) -> Option<Vec<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if inputs.locations.is_empty()
        || inputs.locations.len() != inputs.elements.len()
        || inputs.positions.len() != inputs.digests.len()
        || !ascending(inputs.locations, 0)
        || !ascending(inputs.positions, 0)
    {
        return None;
    }
    let peaks = nodes.peaks(leaves)?;
    if peaks.len() > 64 || !valid_peaks(&peaks, 0, 0, leaves) {
        return None;
    }
    let mut list = Vec::new();
    let mut scratch = BytesMut::new();
    if !multi_peaks(nodes, &peaks, 0, inputs, 0, &mut list, &mut scratch) {
        return None;
    }
    Some(list)
}

/// The root that a multi-proof of `inputs` gives, in a structure with `leaves` leaves of which
/// the proof commits `inactive` peaks as inactive, or `None` if the proof is invalid.
pub(crate) fn multi_root<N: Nodes, E: LeafBytes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    inputs: &Multi<'_, E, N::Digest>,
) -> Option<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    let list = multi_list(nodes, leaves, inputs)?;
    let folded = fold_peaks(nodes, inactive, &list)?;
    Some(nodes.commit(leaves, inactive, &folded))
}
