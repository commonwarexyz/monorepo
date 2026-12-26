//! The single-element reconstruction that [`super::extract_root`] runs over [`super::Pair`]:
//! the root that a proof of one element gives, from the element, the sibling digests on its path
//! and the digests of the other peaks ([`root_digest`]). It lays the proof out from the
//! structure's peaks as range verification does ([`single_layout`]), rebuilds the peak that holds
//! the element ([`reconstruct`]), bags the peak list with `fold_peaks` and commits
//! the leaf count and inactive peaks. Production does not run it: Lean proves that a one-element
//! range proof that `range_root` accepts gives the same root here, which lets the searches walk
//! two proofs in lockstep. No review is needed, for the reason `extract.rs` gives.

use super::super::proof::{
    ReconstructionError as Error,
    element::{Nodes, fold_peaks},
    range::{range_layout, to_fold, valid_peaks},
};
use alloc::vec::Vec;

/// Where the digests of a single-element proof go.
///
/// The proof's digests are the peak list without the opened peak, `before` entries and then
/// `after` entries, followed by the siblings on the path to the element. The opened peak is
/// the subtree at `position` with `2^height` leaves, the first at location `start`.
pub(crate) struct Layout {
    /// Entries of the peak list before the opened peak.
    pub(crate) before: usize,
    /// Entries of the peak list after the opened peak.
    pub(crate) after: usize,
    /// Position of the opened peak.
    pub(crate) position: u64,
    /// Height of the opened peak.
    pub(crate) height: u32,
    /// Location of the opened peak's first leaf.
    pub(crate) start: u64,
    /// Leading entries of the peak list to fold before bagging the rest.
    pub(crate) to_fold: usize,
}

/// The digest of the perfect subtree at `position` with `2^height` leaves, when `element` is
/// its leaf at `offset` from the left and the other subtrees on the path have the digests
/// `siblings[cursor..]`, read in left-first order. Returns the digest and the index of the first
/// unread sibling, or `None` if `siblings` runs out.
///
/// The caller ensures that `height < 64` and `offset < 2^height`.
#[allow(clippy::question_mark, clippy::too_many_arguments)]
pub(crate) fn reconstruct<N: Nodes>(
    nodes: &N,
    position: u64,
    height: u32,
    offset: u64,
    element: &[u8],
    siblings: &[N::Digest],
    cursor: usize,
) -> Option<(N::Digest, usize)> {
    if height == 0 {
        return Some((nodes.leaf_digest(position, element), cursor));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if offset < half {
        let (digest, cursor) =
            match reconstruct(nodes, left, height - 1, offset, element, siblings, cursor) {
                Some(result) => result,
                None => return None,
            };
        if cursor >= siblings.len() {
            return None;
        }
        Some((
            nodes.node_digest(position, &digest, &siblings[cursor]),
            cursor + 1,
        ))
    } else {
        if cursor >= siblings.len() {
            return None;
        }
        let sibling = siblings[cursor];
        let (digest, cursor) = match reconstruct(
            nodes,
            right,
            height - 1,
            offset - half,
            element,
            siblings,
            cursor + 1,
        ) {
            Some(result) => result,
            None => return None,
        };
        Some((nodes.node_digest(position, &sibling, &digest), cursor))
    }
}

/// The layout of a range proof of the one location `location`, as a single-element proof reads
/// it, in a structure with `leaves` leaves of which the proof commits `inactive` peaks as
/// inactive: the peak list before and after the opened peak, which `range_list` lists from
/// the same digests, and the entries to fold first. Returns `None` where `range_list` rejects
/// the geometry.
pub(crate) fn single_layout<N: Nodes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
) -> Option<Layout> {
    if location >= leaves {
        return None;
    }
    let peaks = match nodes.peaks(leaves) {
        Some(peaks) => peaks,
        None => return None,
    };
    if peaks.len() > 64 || !valid_peaks(&peaks, 0, 0, leaves) {
        return None;
    }
    let layout = match range_layout(&peaks, inactive, nodes.backward(), location, location + 1) {
        Some(layout) => layout,
        None => return None,
    };
    let leading = if layout.folded > 0 { 1 } else { 0 };
    let after = peaks.len() - layout.last;
    let trailing = if layout.listed_after < after { 1 } else { 0 };
    let peak = &peaks[layout.first];
    Some(Layout {
        before: leading + layout.first - layout.folded,
        after: layout.listed_after + trailing,
        position: peak.position,
        height: peak.height,
        start: peak.start,
        to_fold: to_fold(layout.folded, inactive),
    })
}

/// The peak list of a single-element proof: the proof's first `before` digests, the opened
/// peak's digest `peak`, then the next `after` digests. The caller ensures that `digests` has
/// `before + after` entries or more.
pub(crate) fn peak_list<D: Copy>(digests: &[D], before: usize, after: usize, peak: D) -> Vec<D> {
    let mut peaks = Vec::new();
    let mut i = 0;
    while i < before {
        peaks.push(digests[i]);
        i += 1;
    }
    peaks.push(peak);
    while i < before + after {
        peaks.push(digests[i]);
        i += 1;
    }
    peaks
}

/// The peak list that a single-element proof with `layout` gives for `element` at `location`:
/// the peaks among the proof's `digests` with the opened peak rebuilt from `element` and the
/// siblings that follow them.
pub(crate) fn opened_peaks<N: Nodes>(
    nodes: &N,
    layout: &Layout,
    location: u64,
    element: &[u8],
    digests: &[N::Digest],
) -> Result<Vec<N::Digest>, Error> {
    if layout.before > digests.len() || layout.after > digests.len() - layout.before {
        return Err(Error::MissingDigests);
    }
    if layout.height >= 64
        || location < layout.start
        || location - layout.start >= 1u64 << layout.height
    {
        return Err(Error::InvalidProof);
    }
    match reconstruct(
        nodes,
        layout.position,
        layout.height,
        location - layout.start,
        element,
        digests,
        layout.before + layout.after,
    ) {
        None => Err(Error::MissingDigests),
        Some((peak, cursor)) => {
            if cursor != digests.len() {
                return Err(Error::ExtraDigests);
            }
            Ok(peak_list(digests, layout.before, layout.after, peak))
        }
    }
}

/// The digest that the peaks of a single-element proof fold to, for `element` at `location` in
/// a structure with `leaves` leaves of which the proof commits `inactive` peaks as inactive,
/// from the proof's `digests`. A location outside the leaves is rejected whatever the geometry.
pub(crate) fn root_folded<N: Nodes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
    element: &[u8],
    digests: &[N::Digest],
) -> Result<N::Digest, Error> {
    if location >= leaves {
        return Err(Error::InvalidProof);
    }
    let layout = match single_layout(nodes, leaves, inactive, location) {
        Some(layout) => layout,
        None => return Err(Error::InvalidSize),
    };
    let peaks = match opened_peaks(nodes, &layout, location, element, digests) {
        Ok(peaks) => peaks,
        Err(error) => return Err(error),
    };
    match fold_peaks(nodes, layout.to_fold, &peaks) {
        None => Err(Error::InvalidProof),
        Some(folded) => Ok(folded),
    }
}

/// The root that a single-element proof gives for `element` at `location`, in a structure with
/// `leaves` leaves of which the proof commits `inactive` peaks as inactive, from the proof's
/// `digests`: the commitment to the size and to what [`root_folded`] gives.
pub(crate) fn root_digest<N: Nodes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
    element: &[u8],
    digests: &[N::Digest],
) -> Result<N::Digest, Error> {
    match root_folded(nodes, leaves, inactive, location, element, digests) {
        Ok(folded) => Ok(nodes.commit(leaves, inactive, &folded)),
        Err(error) => Err(error),
    }
}
