//! Reconstruction of the root from selected elements at strictly ascending locations and the
//! digests of a position-keyed multi-proof.
//!
//! Multi-proof verification runs this. Every peak that holds selected elements is rebuilt from
//! them, and every other node the reconstruction needs is read from the proof by its position.
//! When a subtree holds selected elements and so does its sibling, the proof also lists the
//! subtree's digest, which must equal the rebuilt one. The peak list is folded and committed with
//! [`fold_peaks`] and `commit` as `Hasher::root` does. Like `element.rs`, the file depends on
//! nothing else in the crate, so that `verification/merkle` can compile it unchanged and extract
//! it to Lean with Aeneas.

// Explicit matches keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::len_zero
)]

use super::element::{Nodes, Peak, fold_peaks};
use super::range::valid_peaks;
use alloc::vec::Vec;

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

/// The first index in `lo..hi` whose location is `bound` or more, or `hi` if there is none.
/// `locations[lo..hi]` is ascending.
pub(crate) fn split(locations: &[u64], lo: usize, hi: usize, bound: u64) -> usize {
    if lo >= hi || hi > locations.len() {
        return lo;
    }
    let mid = lo + (hi - lo) / 2;
    if locations[mid] < bound {
        split(locations, mid + 1, hi, bound)
    } else {
        split(locations, lo, mid, bound)
    }
}

/// The index in `lo..hi` of `value` in the ascending `values`, if it is there.
pub(crate) fn find(values: &[u64], value: u64, lo: usize, hi: usize) -> Option<usize> {
    if lo >= hi || hi > values.len() {
        return None;
    }
    let mid = lo + (hi - lo) / 2;
    if values[mid] == value {
        Some(mid)
    } else if values[mid] < value {
        find(values, value, mid + 1, hi)
    } else {
        find(values, value, lo, mid)
    }
}

/// The proof's digest of the node at `position`, if the proof lists one.
pub(crate) fn witness<E, D: Copy>(inputs: &Multi<'_, E, D>, position: u64) -> Option<D> {
    match find(inputs.positions, position, 0, inputs.positions.len()) {
        Some(index) => {
            if index < inputs.digests.len() {
                Some(inputs.digests[index])
            } else {
                None
            }
        }
        None => None,
    }
}

/// Whether `a[i..]` and `b[i..]` hold the same bytes. The caller ensures that both have the
/// same length.
fn bytes_equal(a: &[u8], b: &[u8], i: usize) -> bool {
    if i >= a.len() {
        return true;
    }
    if a[i] != b[i] {
        return false;
    }
    bytes_equal(a, b, i + 1)
}

/// Whether two digests have the same bytes.
pub(crate) fn digests_equal<D: AsRef<[u8]>>(a: &D, b: &D) -> bool {
    let a = a.as_ref();
    let b = b.as_ref();
    a.len() == b.len() && bytes_equal(a, b, 0)
}

/// The digest of the subtree at `position` with `2^height` leaves, the first at location
/// `first`, that holds the selected elements `lo..hi`: read from the proof if there are none,
/// and rebuilt otherwise. A rebuilt digest must also be in the proof, and equal, if
/// `sibling_selected`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn child<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    hi: usize,
    sibling_selected: bool,
) -> Option<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    if lo >= hi {
        return witness(inputs, position);
    }
    let digest = match rebuild_multi(nodes, position, height, first, inputs, lo, hi) {
        Some(digest) => digest,
        None => return None,
    };
    if sibling_selected {
        match witness(inputs, position) {
            Some(listed) => {
                if !digests_equal(&listed, &digest) {
                    return None;
                }
            }
            None => return None,
        }
    }
    Some(digest)
}

/// Rebuilds the subtree at `position` with `2^height` leaves, the first at location `first`,
/// from its selected elements `lo..hi`, which are not empty, and the proof's digests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_multi<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    hi: usize,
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
        return Some(nodes.leaf_digest(position, inputs.elements[lo].as_ref()));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    // Leaf locations past `u64::MAX` do not exist.
    if half > u64::MAX - first {
        return None;
    }
    let mid = split(inputs.locations, lo, hi, first + half);
    let left_digest = match child(nodes, left, height - 1, first, inputs, lo, mid, mid < hi) {
        Some(digest) => digest,
        None => return None,
    };
    let right_digest = match child(
        nodes,
        right,
        height - 1,
        first + half,
        inputs,
        mid,
        hi,
        lo < mid,
    ) {
        Some(digest) => digest,
        None => return None,
    };
    Some(nodes.node_digest(position, &left_digest, &right_digest))
}

/// Appends the digests of `peaks[k..]` to `list`, the selected elements from `lo` on going to
/// the peaks that hold them. Returns whether every peak has a digest and every selected element
/// a peak.
pub(crate) fn multi_peaks<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    peaks: &[Peak],
    k: usize,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    list: &mut Vec<N::Digest>,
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
    let hi = split(inputs.locations, lo, count, end);
    let digest = match child(
        nodes,
        peak.position,
        peak.height,
        peak.start,
        inputs,
        lo,
        hi,
        hi - lo != count,
    ) {
        Some(digest) => digest,
        None => return false,
    };
    list.push(digest);
    multi_peaks(nodes, peaks, k + 1, inputs, hi, list)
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
pub(crate) fn multi_list<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    leaves: u64,
    inputs: &Multi<'_, E, N::Digest>,
) -> Option<Vec<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if inputs.locations.len() == 0
        || inputs.locations.len() != inputs.elements.len()
        || inputs.positions.len() != inputs.digests.len()
        || !ascending(inputs.locations, 0)
        || !ascending(inputs.positions, 0)
    {
        return None;
    }
    let peaks = match nodes.peaks(leaves) {
        Some(peaks) => peaks,
        None => return None,
    };
    if peaks.len() > 64 || !valid_peaks(&peaks, 0, 0, leaves) {
        return None;
    }
    let mut list = Vec::new();
    if !multi_peaks(nodes, &peaks, 0, inputs, 0, &mut list) {
        return None;
    }
    Some(list)
}

/// The root that a multi-proof of `inputs` gives, in a structure with `leaves` leaves of which
/// the proof commits `inactive` peaks as inactive, or `None` if the proof is invalid.
pub(crate) fn multi_root<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    inputs: &Multi<'_, E, N::Digest>,
) -> Option<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    let list = match multi_list(nodes, leaves, inputs) {
        Some(list) => list,
        None => return None,
    };
    let folded = match fold_peaks(nodes, inactive, &list) {
        Some(folded) => folded,
        None => return None,
    };
    Some(nodes.commit(leaves, inactive, &folded))
}
