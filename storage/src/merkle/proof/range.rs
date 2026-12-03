//! Reconstruction of the root from a range of consecutive elements, the sibling digests of their
//! paths and the digests of the other peaks.
//!
//! Range verification runs this, for single elements too. It lays out the proof's digests from the structure's peaks as
//! `Blueprint` does, rebuilds every peak that overlaps the range, and folds and commits the peak
//! list with [`fold_peaks`] and `commit` as `Hasher::root_with_folded_peaks` does. Like
//! `element.rs`, the file depends on nothing else in the crate, so that `verification/merkle`
//! can compile it unchanged and extract it to Lean with Aeneas.

// Explicit matches and plain functions keep the code in the subset Aeneas translates.
#![allow(
    clippy::missing_const_for_fn,
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::implicit_saturating_sub
)]

use super::element::{Error, Layout, Nodes, Peak, fold_peaks};
use alloc::vec::Vec;

/// Where the digests of a range proof go, given the structure's peaks.
///
/// The proof's digests are, in order: one accumulator of the first `folded` peaks if `folded`
/// is positive, the other peaks before the range, the first `listed_after` peaks after the
/// range, one accumulator of the remaining peaks after the range if any, and then the sibling
/// digests of the overlapping peaks in left-first depth-first order.
pub(crate) struct RangeLayout {
    /// Index of the first peak that overlaps the range.
    pub(crate) first: usize,
    /// One past the index of the last peak that overlaps the range.
    pub(crate) last: usize,
    /// Peaks before the range folded into the leading accumulator.
    pub(crate) folded: usize,
    /// Peaks after the range listed individually.
    pub(crate) listed_after: usize,
}

/// Whether `peak`'s leaves all lie before location `start`.
const fn ends_before(peak: &Peak, start: u64) -> bool {
    peak.height < 64 && peak.start <= start && start - peak.start >= 1u64 << peak.height
}

/// The layout of a proof of the locations `[start, end)` among `peaks`, which cover the
/// structure's leaves in order, for a proof that commits `inactive` peaks as inactive. Peaks
/// before the range fold into the accumulator if they are inactive or the bagging is forward;
/// under backward bagging, the active peaks after the range collapse into the trailing
/// accumulator. Returns `None` if no peak overlaps the range or `inactive` exceeds the peaks.
pub(crate) fn range_layout(
    peaks: &[Peak],
    inactive: usize,
    backward: bool,
    start: u64,
    end: u64,
) -> Option<RangeLayout> {
    let mut first = 0;
    while first < peaks.len() && ends_before(&peaks[first], start) {
        first += 1;
    }
    let mut last = first;
    while last < peaks.len() && peaks[last].start < end {
        last += 1;
    }
    if first == last || inactive > peaks.len() {
        return None;
    }
    let after = peaks.len() - last;
    let (folded, listed_after) = if backward {
        let folded = if inactive < first { inactive } else { first };
        let listed = if inactive > last { inactive - last } else { 0 };
        (folded, if listed < after { listed } else { after })
    } else {
        (first, after)
    };
    Some(RangeLayout {
        first,
        last,
        folded,
        listed_after,
    })
}

/// The number of sibling digests a range proof holds for the subtree with `2^height` leaves, the
/// first at location `first`: one for a subtree wholly outside `[start, end)`, none for a leaf
/// inside it, and the counts of both halves otherwise.
pub(crate) fn sibling_count(height: u32, first: u64, start: u64, end: u64) -> usize {
    if height >= 64 {
        return 0;
    }
    if first >= end || (first < start && start - first >= 1u64 << height) {
        return 1;
    }
    if height == 0 {
        return 0;
    }
    let half = 1u64 << (height - 1);
    if half > u64::MAX - first {
        return 0;
    }
    let left = sibling_count(height - 1, first, start, end);
    let right = sibling_count(height - 1, first + half, start, end);
    if left > usize::MAX - right {
        return usize::MAX;
    }
    left + right
}

/// The peak list of a range proof and how to fold it. The fields after `to_fold` are read by
/// the claims in `spec.rs`.
#[cfg_attr(not(feature = "fuzzing"), allow(dead_code))]
pub(crate) struct Listed<D> {
    /// The peak list: the leading accumulator, the peaks before the range, the rebuilt peaks,
    /// the peaks after the range, and the trailing accumulator, as the proof has them.
    pub(crate) list: Vec<D>,
    /// The entries of `list` to fold oldest first before the rest is bagged.
    pub(crate) to_fold: usize,
    /// Peaks of the structure that the leading accumulator stands for.
    pub(crate) folded: usize,
    /// Index of the first peak that overlaps the range.
    pub(crate) first: usize,
    /// Index of the first peak that the trailing accumulator stands for, or the number of peaks
    /// if there is none.
    pub(crate) tail: usize,
    /// Index of the first sibling among the proof's digests.
    pub(crate) head: usize,
}

/// The number of sibling digests a range proof holds for `peaks[k..last]`, or `None` if it
/// exceeds `usize::MAX`.
pub(crate) fn total_siblings(
    peaks: &[Peak],
    k: usize,
    last: usize,
    start: u64,
    end: u64,
) -> Option<usize> {
    if k >= last || k >= peaks.len() {
        return Some(0);
    }
    let count = sibling_count(peaks[k].height, peaks[k].start, start, end);
    let rest = match total_siblings(peaks, k + 1, last, start, end) {
        Some(rest) => rest,
        None => return None,
    };
    if count > usize::MAX - rest {
        return None;
    }
    Some(count + rest)
}

/// What [`rebuild`] reads: the proven range `[start, end)`, its elements and the siblings.
pub(crate) struct Inputs<'a, E, D> {
    /// The first proven location.
    pub(crate) start: u64,
    /// One past the last proven location.
    pub(crate) end: u64,
    /// The proven elements, in location order.
    pub(crate) elements: &'a [E],
    /// The sibling digests, in left-first depth-first order.
    pub(crate) siblings: &'a [D],
}

/// Rebuilds the subtree at `position` with `2^height` leaves, the first at location `first`, from
/// the elements, which `inputs` indexes by location, and the siblings at `cursor` onward.
/// Returns the digest and the index of the first unread sibling. A subtree wholly outside the
/// range is one sibling digest. With `collect`, appends the position and digest of both children
/// of every rebuilt node to `collected`, children before parents.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    inputs: &Inputs<'_, E, N::Digest>,
    cursor: usize,
    collect: bool,
    collected: &mut Vec<(u64, N::Digest)>,
) -> Result<(N::Digest, usize), Error> {
    if height >= 64 {
        return Err(Error::InvalidSize);
    }
    let outside =
        first >= inputs.end || (first < inputs.start && inputs.start - first >= 1u64 << height);
    if outside {
        if cursor >= inputs.siblings.len() {
            return Err(Error::MissingDigests);
        }
        return Ok((inputs.siblings[cursor], cursor + 1));
    }
    if height == 0 {
        // A leaf inside the range: its location is at least `start`.
        let index = first - inputs.start;
        if index >= inputs.elements.len() as u64 {
            return Err(Error::MissingElements);
        }
        let digest = nodes.leaf_digest(position, inputs.elements[index as usize].as_ref());
        return Ok((digest, cursor));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    // Leaf locations past `u64::MAX` do not exist.
    if half > u64::MAX - first {
        return Err(Error::InvalidSize);
    }
    let (left_digest, cursor) = match rebuild(
        nodes,
        left,
        height - 1,
        first,
        inputs,
        cursor,
        collect,
        collected,
    ) {
        Ok(result) => result,
        Err(error) => return Err(error),
    };
    let (right_digest, cursor) = match rebuild(
        nodes,
        right,
        height - 1,
        first + half,
        inputs,
        cursor,
        collect,
        collected,
    ) {
        Ok(result) => result,
        Err(error) => return Err(error),
    };
    if collect {
        collected.push((left, left_digest));
        collected.push((right, right_digest));
    }
    Ok((
        nodes.node_digest(position, &left_digest, &right_digest),
        cursor,
    ))
}

/// Rebuilds `peaks[k..last]`, which overlap the range, in order from the siblings at `cursor`
/// onward, and appends their digests to `list`. Returns the index of the first unread sibling.
/// With `collect`, appends to `collected` as [`rebuild`] does, and then each peak's position and
/// digest.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_peaks<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    peaks: &[Peak],
    k: usize,
    last: usize,
    inputs: &Inputs<'_, E, N::Digest>,
    cursor: usize,
    collect: bool,
    collected: &mut Vec<(u64, N::Digest)>,
    list: &mut Vec<N::Digest>,
) -> Result<usize, Error> {
    if k >= last || k >= peaks.len() {
        return Ok(cursor);
    }
    let peak = &peaks[k];
    let (digest, cursor) = match rebuild(
        nodes,
        peak.position,
        peak.height,
        peak.start,
        inputs,
        cursor,
        collect,
        collected,
    ) {
        Ok(result) => result,
        Err(error) => return Err(error),
    };
    if collect {
        collected.push((peak.position, digest));
    }
    list.push(digest);
    rebuild_peaks(
        nodes, peaks, k + 1, last, inputs, cursor, collect, collected, list,
    )
}

/// Whether `peaks[k..]` cover the locations from `expected` to `leaves` in order: each starts
/// where the one before it ends, with a height below 64.
pub(crate) fn valid_peaks(peaks: &[Peak], k: usize, expected: u64, leaves: u64) -> bool {
    if k >= peaks.len() {
        return expected == leaves;
    }
    let peak = &peaks[k];
    if peak.start != expected || peak.height >= 64 {
        return false;
    }
    let width = 1u64 << peak.height;
    if width > u64::MAX - expected {
        return false;
    }
    valid_peaks(peaks, k + 1, expected + width, leaves)
}

/// The layout of a range proof of the one location `location`, as a single-element proof reads
/// it, in a structure with `leaves` leaves of which the proof commits `inactive` peaks as
/// inactive: the peak list before and after the opened peak, which [`range_list`] lists from
/// the same digests, and the entries to fold first. Returns `None` where [`range_list`] rejects
/// the geometry.
#[cfg_attr(not(feature = "fuzzing"), allow(dead_code))]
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
    let to_fold = if layout.folded == 0 {
        inactive
    } else if inactive > layout.folded {
        inactive - layout.folded + 1
    } else {
        1
    };
    let peak = &peaks[layout.first];
    Some(Layout {
        before: leading + layout.first - layout.folded,
        after: layout.listed_after + trailing,
        position: peak.position,
        height: peak.height,
        start: peak.start,
        to_fold,
    })
}

/// The peak list that a range proof gives for `elements` at the `count` locations from `start`,
/// in a structure with `leaves` leaves of which the proof commits `inactive` peaks as inactive,
/// from the proof's `digests`, with how to fold it. The range is `count` long whatever the
/// number of `elements`: missing and extra elements are errors. With `collect`, appends to
/// `collected` the position and digest of every peak listed individually and every node
/// rebuilt, as range verification reports them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn range_list<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    start: u64,
    count: u64,
    elements: &[E],
    digests: &[N::Digest],
    collect: bool,
    collected: &mut Vec<(u64, N::Digest)>,
) -> Result<Listed<N::Digest>, Error> {
    if count == 0 || start >= leaves || count > leaves - start {
        return Err(Error::Outside);
    }
    let end = start + count;
    let peaks = match nodes.peaks(leaves) {
        Some(peaks) => peaks,
        None => return Err(Error::InvalidSize),
    };
    // A family has at most 64 peaks (`MAX_PINNED_NODES`).
    if peaks.len() > 64 || !valid_peaks(&peaks, 0, 0, leaves) {
        return Err(Error::InvalidSize);
    }
    let layout = match range_layout(&peaks, inactive, nodes.backward(), start, end) {
        Some(layout) => layout,
        None => return Err(Error::InvalidSize),
    };

    // The digests: the leading accumulator, the other peaks before the range, the listed peaks
    // after it, the trailing accumulator, then the siblings.
    let leading = if layout.folded > 0 { 1 } else { 0 };
    let after = peaks.len() - layout.last;
    let trailing = if layout.listed_after < after { 1 } else { 0 };
    let listed_before = layout.first - layout.folded;
    let head = leading + listed_before + layout.listed_after + trailing;
    let siblings = match total_siblings(&peaks, layout.first, layout.last, start, end) {
        Some(siblings) => siblings,
        None => return Err(Error::MissingDigests),
    };
    if digests.len() < head || digests.len() - head < siblings {
        return Err(Error::MissingDigests);
    }
    if digests.len() - head > siblings {
        return Err(Error::ExtraDigests);
    }

    let mut list = Vec::new();
    let mut i = 0;
    while i < leading + listed_before {
        list.push(digests[i]);
        if collect && i >= leading {
            collected.push((peaks[layout.folded + i - leading].position, digests[i]));
        }
        i += 1;
    }
    let inputs = Inputs {
        start,
        end,
        elements,
        siblings: &digests[head..],
    };
    let cursor = match rebuild_peaks(
        nodes,
        &peaks,
        layout.first,
        layout.last,
        &inputs,
        0,
        collect,
        collected,
        &mut list,
    ) {
        Ok(result) => result,
        Err(error) => return Err(error),
    };
    let mut j = 0;
    while j < layout.listed_after {
        let digest = digests[leading + listed_before + j];
        if collect {
            collected.push((peaks[layout.last + j].position, digest));
        }
        list.push(digest);
        j += 1;
    }
    if trailing == 1 {
        list.push(digests[head - 1]);
    }
    if elements.len() as u64 > count {
        return Err(Error::ExtraDigests);
    }
    if cursor != inputs.siblings.len() {
        return Err(Error::ExtraDigests);
    }

    // The leading accumulator counts as one inactive peak, with the inactive peaks it does not
    // absorb after it.
    let to_fold = if layout.folded == 0 {
        inactive
    } else if inactive > layout.folded {
        inactive - layout.folded + 1
    } else {
        1
    };
    Ok(Listed {
        list,
        to_fold,
        folded: layout.folded,
        first: layout.first,
        tail: layout.last + layout.listed_after,
        head,
    })
}

/// The root that a range proof gives for `elements` at the `count` locations from `start`, in a
/// structure with `leaves` leaves of which the proof commits `inactive` peaks as inactive, from
/// the proof's `digests`: the peak list of [`range_list`], folded and committed. With `collect`,
/// appends to `collected` as [`range_list`] does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn range_root<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    start: u64,
    count: u64,
    elements: &[E],
    digests: &[N::Digest],
    collect: bool,
    collected: &mut Vec<(u64, N::Digest)>,
) -> Result<N::Digest, Error> {
    let listed = match range_list(
        nodes, leaves, inactive, start, count, elements, digests, collect, collected,
    ) {
        Ok(listed) => listed,
        Err(error) => return Err(error),
    };
    match fold_peaks(nodes, listed.to_fold, &listed.list) {
        None => Err(Error::InvalidProof),
        Some(folded) => Ok(nodes.commit(leaves, inactive, &folded)),
    }
}
