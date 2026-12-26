//! Searches for the collisions that the claims in [`super::super::claims`] report.
//!
//! [`extract_root`] walks two single-element proofs, [`extract_range`] two range proofs and
//! [`extract_multi`] two multi-proofs, and each returns
//! where their computations first agree on different inputs. Where the two computations take
//! the same steps, the reconstruction of `proof/` runs both at once over [`Pair`], whose hash operations
//! record the collision. Two range proofs or multi-proofs take different steps, so
//! [`single_of_range`] and [`single_of_multi`] first turn each into the single-element proof of
//! the location that it holds, for [`extract_root`]. No review is needed: a claim returns `true`
//! only if `is_collision` accepts what they return, and Lean proves that the claims return
//! `true`.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::len_zero
)]

#[path = "extract/single.rs"]
pub(crate) mod single;

use super::{
    super::claims::terms::Collision,
    proof::{
        LeafBytes,
        element::{Nodes, Peak, bag_back, fold_from},
        multi::{Multi, child, multi_list},
        range::{Inputs, Listed, range_layout, range_list, rebuild, rebuild_peaks},
    },
};
use crate::formal_hash::{bytes_eq, same};
use alloc::vec::Vec;
use bytes::BytesMut;
use single::{root_digest, root_folded};

/// Whether two node inputs `(la, ra)` and `(lb, rb)` differ while their digests `da` and `db`
/// agree, all compared by bytes.
fn differs<D: AsRef<[u8]>>(da: &D, db: &D, la: &D, ra: &D, lb: &D, rb: &D) -> bool {
    same(da, db) && !(same(la, lb) && same(ra, rb))
}

/// The lowest collision found among the hash operations of two computations, if any.
#[derive(Clone, Copy)]
pub(crate) enum Found<D> {
    /// No operation so far agreed on the digest of different inputs.
    Nothing,
    /// The lowest operation that did.
    Collision(Collision<D>),
}

/// The digests that two computations give for one node, and the lowest collision found below
/// it: two different inputs that one hash operation of the two computations maps to the same
/// digest.
#[derive(Clone, Copy)]
pub(crate) struct Both<D> {
    /// The digest of the first computation.
    pub(crate) a: D,
    /// The digest of the second computation.
    pub(crate) b: D,
    /// The lowest collision among the hash operations that made the digests.
    pub(crate) found: Found<D>,
}

/// Runs two computations over `nodes` in lockstep: every hash operation is `nodes`' own on each
/// side, and records a collision if the two sides agree on the digest but not on the inputs, so
/// the reconstruction over `Pair` walks two proofs at once. The first computation hashes the
/// element it is given and the second hashes `b`.
pub(crate) struct Pair<'a, N> {
    /// The structure's nodes.
    pub(crate) nodes: &'a N,
    /// The element of the second computation.
    pub(crate) b: &'a [u8],
}

/// `first` if it holds a collision, otherwise `second`.
const fn either<D: Copy>(first: Found<D>, second: Found<D>) -> Found<D> {
    match first {
        Found::Collision(_) => first,
        Found::Nothing => second,
    }
}

/// The collision that `found` holds, if any.
const fn collision<D: Copy>(found: Found<D>) -> Option<Collision<D>> {
    match found {
        Found::Collision(collision) => Some(collision),
        Found::Nothing => None,
    }
}

impl<N: Nodes> Nodes for Pair<'_, N>
where
    N::Digest: AsRef<[u8]>,
{
    type Digest = Both<N::Digest>;

    fn children(&self, position: u64, height: u32) -> (u64, u64) {
        self.nodes.children(position, height)
    }

    fn leaf_digest(&self, position: u64, element: &[u8]) -> Self::Digest {
        let a = self.nodes.leaf_digest(position, element);
        let b = self.nodes.leaf_digest(position, self.b);
        let found = if !bytes_eq(element, self.b) && same(&a, &b) {
            Found::Collision(Collision::Leaf(position))
        } else {
            Found::Nothing
        };
        Both { a, b, found }
    }

    fn node_digest(
        &self,
        position: u64,
        left: &Self::Digest,
        right: &Self::Digest,
    ) -> Self::Digest {
        let a = self.nodes.node_digest(position, &left.a, &right.a);
        let b = self.nodes.node_digest(position, &left.b, &right.b);
        let here = if differs(&a, &b, &left.a, &right.a, &left.b, &right.b) {
            Found::Collision(Collision::Node(position, left.a, right.a, left.b, right.b))
        } else {
            Found::Nothing
        };
        let found = either(left.found, either(right.found, here));
        Both { a, b, found }
    }

    fn fold(&self, acc: &Self::Digest, peak: &Self::Digest) -> Self::Digest {
        let a = self.nodes.fold(&acc.a, &peak.a);
        let b = self.nodes.fold(&acc.b, &peak.b);
        let here = if differs(&a, &b, &acc.a, &peak.a, &acc.b, &peak.b) {
            Found::Collision(Collision::Fold(acc.a, peak.a, acc.b, peak.b))
        } else {
            Found::Nothing
        };
        let found = either(acc.found, either(peak.found, here));
        Both { a, b, found }
    }

    fn commit(&self, leaves: u64, inactive: usize, folded: &Self::Digest) -> Self::Digest {
        let a = self.nodes.commit(leaves, inactive, &folded.a);
        let b = self.nodes.commit(leaves, inactive, &folded.b);
        let here = if same(&a, &b) && !same(&folded.a, &folded.b) {
            Found::Collision(Collision::Commit(
                leaves, inactive, folded.a, leaves, inactive, folded.b,
            ))
        } else {
            Found::Nothing
        };
        let found = either(folded.found, here);
        Both { a, b, found }
    }

    fn backward(&self) -> bool {
        self.nodes.backward()
    }

    fn peaks(&self, leaves: u64) -> Option<Vec<Peak>> {
        self.nodes.peaks(leaves)
    }
}

/// The digests `pa` and `pb` side by side, with no collision found, or `None` if the lists
/// differ in length.
fn both<D: Copy>(pa: &[D], pb: &[D]) -> Option<Vec<Both<D>>> {
    if pa.len() != pb.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < pa.len() {
        out.push(Both {
            a: pa[i],
            b: pb[i],
            found: Found::Nothing,
        });
        i += 1;
    }
    Some(out)
}

/// Given two single-element proofs, of `a` at `la` with `na` leaves, `ia` inactive peaks and
/// digests `da`, and of `b` at `lb` with `nb`, `ib` and `db`, finds where their computations of the
/// root first agree on different inputs. If the sizes differ, that is the commitment to the
/// size, whatever the locations. Otherwise, for one location, the layouts are the same, and
/// `root_digest` of `extract/single.rs` computes both roots at once over [`Pair`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_root<N: Nodes>(
    nodes: &N,
    la: u64,
    a: &[u8],
    na: u64,
    ia: usize,
    da: &[N::Digest],
    lb: u64,
    b: &[u8],
    nb: u64,
    ib: usize,
    db: &[N::Digest],
) -> Option<Collision<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if !(na == nb && ia == ib) {
        let fa = match root_folded(nodes, na, ia, la, a, da) {
            Ok(folded) => folded,
            Err(_) => return None,
        };
        let fb = match root_folded(nodes, nb, ib, lb, b, db) {
            Ok(folded) => folded,
            Err(_) => return None,
        };
        return Some(Collision::Commit(na, ia, fa, nb, ib, fb));
    }
    if la != lb {
        return None;
    }
    let digests = match both(da, db) {
        Some(digests) => digests,
        None => return None,
    };
    match root_digest(&Pair { nodes, b }, na, ia, la, a, &digests) {
        Ok(root) => collision(root.found),
        Err(_) => None,
    }
}

/// Walks one range proof from the subtree at `position` with `2^height` leaves, the first at
/// location `first`, down to its leaf at `location`, and appends to `out` the digests that
/// `rebuild` gives the subtrees off the path, from the siblings at `cursor` onward, in the order
/// `reconstruct` reads them. Returns the index of the first unread sibling, or `None` if the
/// proof is rejected.
#[allow(clippy::too_many_arguments)]
fn open_range<N: Nodes, E: LeafBytes>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    location: u64,
    inputs: &Inputs<'_, E, N::Digest>,
    cursor: usize,
    out: &mut Vec<N::Digest>,
) -> Option<usize> {
    if height >= 64 {
        return None;
    }
    if height == 0 {
        return Some(cursor);
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if half > u64::MAX - first {
        return None;
    }
    let mut unused = Vec::new();
    let mut scratch = BytesMut::new();
    if location < first || location - first < half {
        let cursor = match open_range(
            nodes,
            left,
            height - 1,
            first,
            location,
            inputs,
            cursor,
            out,
        ) {
            Some(cursor) => cursor,
            None => return None,
        };
        match rebuild(
            nodes,
            right,
            height - 1,
            first + half,
            inputs,
            cursor,
            false,
            &mut unused,
            &mut scratch,
        ) {
            Ok((digest, cursor)) => {
                out.push(digest);
                Some(cursor)
            }
            Err(_) => None,
        }
    } else {
        let cursor = match rebuild(
            nodes,
            left,
            height - 1,
            first,
            inputs,
            cursor,
            false,
            &mut unused,
            &mut scratch,
        ) {
            Ok((digest, cursor)) => {
                out.push(digest);
                cursor
            }
            Err(_) => return None,
        };
        open_range(
            nodes,
            right,
            height - 1,
            first + half,
            location,
            inputs,
            cursor,
            out,
        )
    }
}

/// The peak list of a range proof cut to fold its first `cut` peaks into the leading
/// accumulator and to bag the peaks from `tail` onward into the trailing one, as its own fold
/// does: `cut` is at least the peaks its leading accumulator stands for, `tail` is at most
/// where its trailing accumulator starts, and `cut` is below `tail`. Returns `None` if the list
/// is too short for the cut.
fn recut<N: Nodes>(
    nodes: &N,
    listed: &Listed<N::Digest>,
    cut: usize,
    tail: usize,
) -> Option<Vec<N::Digest>> {
    // Entry `g - offset` of the list holds peak `g` for the peaks listed or rebuilt.
    let offset = if listed.folded > 0 {
        listed.folded - 1
    } else {
        0
    };
    let list = &listed.list;
    if list.len() == 0 || cut < offset || tail < offset || tail - offset > list.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    if cut > 0 {
        if cut - offset > list.len() {
            return None;
        }
        match fold_from(nodes, list[0], list, 1, cut - offset) {
            Some(acc) => out.push(acc),
            None => return None,
        }
        i = cut - offset;
    }
    while i < tail - offset {
        out.push(list[i]);
        i += 1;
    }
    if tail - offset < list.len() {
        out.push(bag_back(nodes, list, tail - offset));
    }
    Some(out)
}

/// Appends `list[i..end]` to `out`, without the entry at index `at`.
fn push_without<D: Copy>(list: &[D], mut i: usize, end: usize, at: usize, out: &mut Vec<D>) {
    while i < end {
        if i != at {
            out.push(list[i]);
        }
        i += 1;
    }
}

/// The single-element proof of `location` that a range proof holds: the digests that
/// `root_digest` of `extract/single.rs` reads for `location` in a structure with `leaves` leaves and
/// `inactive` inactive peaks, from the range proof of `elements` from `start` with `digests`.
/// They are the range proof's peak list, cut as the layout of the one location folds it, without
/// the peak that holds `location`, and then the opening of that peak. Returns `None` if the
/// range proof is rejected or does not hold `location`.
fn single_of_range<N: Nodes, E: LeafBytes>(
    nodes: &N,
    location: u64,
    leaves: u64,
    inactive: usize,
    start: u64,
    elements: &[E],
    digests: &[N::Digest],
) -> Option<Vec<N::Digest>> {
    let mut unused = Vec::new();
    let listed = match range_list(
        nodes,
        leaves,
        inactive,
        start,
        elements.len() as u64,
        elements,
        digests,
        false,
        &mut unused,
    ) {
        Ok(listed) => listed,
        Err(_) => return None,
    };
    let peaks = match nodes.peaks(leaves) {
        Some(peaks) => peaks,
        None => return None,
    };
    if location >= leaves || elements.len() as u64 > u64::MAX - start {
        return None;
    }
    // The layout of the one location: its first peak holds `location`.
    let layout = match range_layout(&peaks, inactive, nodes.backward(), location, location + 1) {
        Some(layout) => layout,
        None => return None,
    };
    let k = layout.first;
    let tail = layout.last + layout.listed_after;
    if k < listed.first || tail > listed.tail {
        return None;
    }
    let list = match recut(nodes, &listed, layout.folded, tail) {
        Some(list) => list,
        None => return None,
    };
    let leading = if layout.folded > 0 { 1 } else { 0 };
    let mut out = Vec::new();
    push_without(&list, 0, list.len(), leading + k - layout.folded, &mut out);
    let inputs = Inputs {
        start,
        end: start + elements.len() as u64,
        elements,
        siblings: &digests[listed.head..],
    };
    let mut rebuilt = Vec::new();
    let mut scratch = BytesMut::new();
    let cursor = match rebuild_peaks(
        nodes,
        &peaks,
        listed.first,
        k,
        &inputs,
        0,
        false,
        &mut unused,
        &mut rebuilt,
        &mut scratch,
    ) {
        Ok(cursor) => cursor,
        Err(_) => return None,
    };
    match open_range(
        nodes,
        peaks[k].position,
        peaks[k].height,
        peaks[k].start,
        location,
        &inputs,
        cursor,
        &mut out,
    ) {
        Some(_) => Some(out),
        None => None,
    }
}

/// Given two range proofs whose ranges both hold `location`, of the elements `ea` from `sa`
/// with `na` leaves, `ia` inactive peaks and digests `da`, and of `eb` from `sb` with `nb`, `ib`
/// and `db`, finds where their computations of the root first agree on different inputs: each
/// holds a single-element proof of `location`, where the proofs give the elements `a` and `b`,
/// and [`extract_root`] searches the two.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_range<N: Nodes, E: LeafBytes>(
    nodes: &N,
    location: u64,
    a: &[u8],
    b: &[u8],
    na: u64,
    ia: usize,
    sa: u64,
    ea: &[E],
    da: &[N::Digest],
    nb: u64,
    ib: usize,
    sb: u64,
    eb: &[E],
    db: &[N::Digest],
) -> Option<Collision<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    let pa = match single_of_range(nodes, location, na, ia, sa, ea, da) {
        Some(digests) => digests,
        None => return None,
    };
    let pb = match single_of_range(nodes, location, nb, ib, sb, eb, db) {
        Some(digests) => digests,
        None => return None,
    };
    extract_root(nodes, location, a, na, ia, &pa, location, b, nb, ib, &pb)
}

/// Walks one multi-proof from the subtree at `position` with `2^height` leaves, the first at
/// location `first`, that holds the selected elements `lo..hi`, down to its leaf at `location`,
/// and appends to `out` the digests that `child` gives the subtrees off the path, in the order
/// `reconstruct` reads them. Returns whether the proof gives them all.
#[allow(clippy::too_many_arguments)]
fn open_multi<N: Nodes, E: LeafBytes>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    location: u64,
    inputs: &Multi<'_, E, N::Digest>,
    lo: usize,
    hi: usize,
    out: &mut Vec<N::Digest>,
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    if height >= 64 {
        return false;
    }
    if height == 0 {
        return true;
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if half > u64::MAX - first {
        return false;
    }
    let bound = first + half;
    let mid = lo + inputs.locations[lo..hi].partition_point(move |&loc| loc < bound);
    if location < first || location - first < half {
        if !open_multi(
            nodes,
            left,
            height - 1,
            first,
            location,
            inputs,
            lo,
            mid,
            out,
        ) {
            return false;
        }
        let mut scratch = BytesMut::new();
        match child(
            nodes,
            right,
            height - 1,
            first + half,
            inputs,
            mid,
            hi,
            lo < mid,
            &mut scratch,
        ) {
            Some(digest) => {
                out.push(digest);
                true
            }
            None => false,
        }
    } else {
        let mut scratch = BytesMut::new();
        match child(
            nodes,
            left,
            height - 1,
            first,
            inputs,
            lo,
            mid,
            mid < hi,
            &mut scratch,
        ) {
            Some(digest) => out.push(digest),
            None => return false,
        }
        open_multi(
            nodes,
            right,
            height - 1,
            first + half,
            location,
            inputs,
            mid,
            hi,
            out,
        )
    }
}

/// The single-element proof of `location` that a multi-proof holds: the digests that
/// `root_digest` of `extract/single.rs` reads for `location` in a structure with `leaves` leaves and
/// `inactive` inactive peaks, from the multi-proof `inputs`. They are the multi-proof's peak
/// list, cut as the layout of the one location folds it, without the peak that holds `location`,
/// and then the opening of that peak. Returns `None` if the multi-proof is rejected.
fn single_of_multi<N: Nodes, E: LeafBytes>(
    nodes: &N,
    location: u64,
    leaves: u64,
    inactive: usize,
    inputs: &Multi<'_, E, N::Digest>,
) -> Option<Vec<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    let list = match multi_list(nodes, leaves, inputs) {
        Some(list) => list,
        None => return None,
    };
    let peaks = match nodes.peaks(leaves) {
        Some(peaks) => peaks,
        None => return None,
    };
    if location >= leaves {
        return None;
    }
    // The layout of the one location: its first peak holds `location`.
    let layout = match range_layout(&peaks, inactive, nodes.backward(), location, location + 1) {
        Some(layout) => layout,
        None => return None,
    };
    let k = layout.first;
    let tail = layout.last + layout.listed_after;
    // A multi-proof lists every peak: fold the first, skip the opened one and bag the last.
    let mut out = Vec::new();
    if layout.folded > 0 {
        match fold_from(nodes, list[0], &list, 1, layout.folded) {
            Some(acc) => out.push(acc),
            None => return None,
        }
    }
    push_without(&list, layout.folded, tail, k, &mut out);
    if tail < list.len() {
        out.push(bag_back(nodes, &list, tail));
    }
    let peak = &peaks[k];
    let end = peak.start + (1u64 << peak.height);
    let start = peak.start;
    let lo = inputs.locations.partition_point(move |&loc| loc < start);
    let hi = inputs.locations.partition_point(move |&loc| loc < end);
    if !open_multi(
        nodes,
        peak.position,
        peak.height,
        peak.start,
        location,
        inputs,
        lo,
        hi,
        &mut out,
    ) {
        return None;
    }
    Some(out)
}

/// Searches two multi-proofs that both select `location`, `a` in a structure with `na` leaves
/// and `ia` inactive peaks and `b` with `nb` and `ib`, for where they first agree on different
/// inputs: each holds a single-element proof of `location`, where the proofs give the elements
/// `ea` and `eb`, and [`extract_root`] searches the two.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_multi<N: Nodes, E: LeafBytes>(
    nodes: &N,
    location: u64,
    ea: &[u8],
    eb: &[u8],
    na: u64,
    ia: usize,
    a: &Multi<'_, E, N::Digest>,
    nb: u64,
    ib: usize,
    b: &Multi<'_, E, N::Digest>,
) -> Option<Collision<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    let pa = match single_of_multi(nodes, location, na, ia, a) {
        Some(digests) => digests,
        None => return None,
    };
    let pb = match single_of_multi(nodes, location, nb, ib, b) {
        Some(digests) => digests,
        None => return None,
    };
    extract_root(nodes, location, ea, na, ia, &pa, location, eb, nb, ib, &pb)
}
