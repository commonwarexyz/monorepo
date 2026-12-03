//! Reconstruction of the root from one element, the sibling digests on its path and the digests
//! of the other peaks.
//!
//! Production verifies every range, a single element included, with `range.rs`, which shares
//! this file's [`Nodes`], [`Peak`] and [`fold_peaks`]. [`root_digest`] reads a one-element proof
//! directly; the claims about single-element verification are stated over it, and the claim
//! `single_range` proves that `range_root` accepts a one-element proof only with the root
//! `root_digest` gives. The file depends on nothing else in the crate, so that
//! `verification/merkle` can compile it unchanged and extract it to Lean with Aeneas. It uses
//! plain integers, explicit matches instead of `?`, and no iterator adapters, which Aeneas
//! translates without hand-written models.

// Explicit matches keep the code in the subset Aeneas translates. Only the claims read
// `root_digest` and its helpers.
#![allow(clippy::option_if_let_else, clippy::question_mark)]
#![cfg_attr(not(feature = "fuzzing"), allow(dead_code))]

use alloc::vec::Vec;

/// Geometry and hashing of the nodes of one Merkle family.
pub(crate) trait Nodes {
    /// Digest of a node.
    type Digest: Copy;

    /// Positions of the two children of the node at `position`, whose subtree has `2^height`
    /// leaves.
    fn children(&self, position: u64, height: u32) -> (u64, u64);

    /// Digest of the leaf at `position` holding `element`.
    fn leaf_digest(&self, position: u64, element: &[u8]) -> Self::Digest;

    /// Digest of the node at `position` whose children have digests `left` and `right`.
    fn node_digest(&self, position: u64, left: &Self::Digest, right: &Self::Digest)
    -> Self::Digest;

    /// Where the digests of a single-element proof of `location` go, in a structure with
    /// `leaves` leaves of which the proof commits `inactive` peaks as inactive, or `None` if
    /// the structure has no such layout.
    fn layout(&self, leaves: u64, inactive: usize, location: u64) -> Option<Layout>;

    /// Folds `peak` into the accumulator `acc`.
    fn fold(&self, acc: &Self::Digest, peak: &Self::Digest) -> Self::Digest;

    /// The root of a structure with `leaves` leaves and `inactive` committed inactive peaks,
    /// whose peaks fold to `folded`.
    fn commit(&self, leaves: u64, inactive: usize, folded: &Self::Digest) -> Self::Digest;

    /// Whether the peaks after the folded prefix are bagged from the newest to the oldest.
    fn backward(&self) -> bool;

    /// The peaks of a structure with `leaves` leaves, oldest first, or `None` if there is no such
    /// structure.
    fn peaks(&self, leaves: u64) -> Option<Vec<Peak>>;
}

/// A peak of a structure: the subtree at `position` with `2^height` leaves, the first at location
/// `start`.
pub(crate) struct Peak {
    /// Position of the peak.
    pub(crate) position: u64,
    /// Height of the peak.
    pub(crate) height: u32,
    /// Location of the peak's first leaf.
    pub(crate) start: u64,
}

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

/// Why a single-element opening of a peak was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// The location is not one of the peak's leaves.
    Outside,
    /// The opening has fewer sibling digests than the path needs.
    MissingDigests,
    /// The opening has more sibling digests than the path needs.
    ExtraDigests,
    /// The structure has no layout for the proof.
    InvalidSize,
    /// The peak list is too short to fold.
    InvalidProof,
    /// A range proof has fewer elements than its range.
    MissingElements,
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

/// Folds `peaks[i..end]` into `acc`, oldest first, or `None` if `peaks` ends before `end`.
fn fold_from<N: Nodes>(
    nodes: &N,
    acc: N::Digest,
    peaks: &[N::Digest],
    i: usize,
    end: usize,
) -> Option<N::Digest> {
    if i >= end {
        return Some(acc);
    }
    if i >= peaks.len() {
        return None;
    }
    let acc = nodes.fold(&acc, &peaks[i]);
    fold_from(nodes, acc, peaks, i + 1, end)
}

/// Bags `peaks[i..]`, which is not empty, from the newest to the oldest.
fn bag_back<N: Nodes>(nodes: &N, peaks: &[N::Digest], i: usize) -> N::Digest {
    if i + 1 >= peaks.len() {
        return peaks[i];
    }
    let rest = bag_back(nodes, peaks, i + 1);
    nodes.fold(&peaks[i], &rest)
}

/// Folds the peak list into one digest as `Hasher::root_with_folded_peaks` does: the first
/// `to_fold` entries oldest first, then the rest oldest first or, if `nodes.backward()`, bagged
/// from the newest to the oldest and folded in. Returns `None` if there are fewer than
/// `to_fold` entries or none.
pub(crate) fn fold_peaks<N: Nodes>(
    nodes: &N,
    to_fold: usize,
    peaks: &[N::Digest],
) -> Option<N::Digest> {
    if peaks.is_empty() {
        return None;
    }
    let prefix = if to_fold == 0 { 1 } else { to_fold };
    if prefix > peaks.len() {
        return None;
    }
    if !nodes.backward() {
        return fold_from(nodes, peaks[0], peaks, 1, peaks.len());
    }
    let acc = match fold_from(nodes, peaks[0], peaks, 1, prefix) {
        Some(acc) => acc,
        None => return None,
    };
    if prefix >= peaks.len() {
        return Some(acc);
    }
    let bag = bag_back(nodes, peaks, prefix);
    Some(nodes.fold(&acc, &bag))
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
        return Err(Error::Outside);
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

/// The root that a single-element proof gives for `element` at `location`, in a structure with
/// `leaves` leaves of which the proof commits `inactive` peaks as inactive, from the proof's
/// `digests`. A location outside the leaves is rejected whatever the geometry.
pub(crate) fn root_digest<N: Nodes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
    element: &[u8],
    digests: &[N::Digest],
) -> Result<N::Digest, Error> {
    if location >= leaves {
        return Err(Error::Outside);
    }
    let layout = match nodes.layout(leaves, inactive, location) {
        Some(layout) => layout,
        None => return Err(Error::InvalidSize),
    };
    let peaks = match opened_peaks(nodes, &layout, location, element, digests) {
        Ok(peaks) => peaks,
        Err(error) => return Err(error),
    };
    match fold_peaks(nodes, layout.to_fold, &peaks) {
        None => Err(Error::InvalidProof),
        Some(folded) => Ok(nodes.commit(leaves, inactive, &folded)),
    }
}
