//! Searches for the collisions that the claims in [`super`] report.
//!
//! [`extract`] walks two openings of one peak, [`extract_root`] two single-element proofs,
//! [`extract_range`] two range proofs and [`extract_multi`] two multi-proofs, and each returns where their computations first agree on different inputs. No review is
//! needed: a claim returns `true` only if `is_collision` accepts what they return, and Lean
//! proves that the claims return `true`.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::len_zero
)]

use super::{
    super::proof::{
        element::{Nodes, Peak, fold_peaks, opened_peaks},
        multi::{Multi, child, digests_equal, multi_list, split, witness},
        range::{Inputs, Listed, range_list, rebuild, rebuild_peaks},
    },
    Collision, bytes_eq, same,
};
use alloc::vec::Vec;

/// One step of [`walk`]: the digests both openings give for a subtree, the indices of their
/// first unread siblings, and the lowest collision found on the way up.
type Walk<D> = (D, usize, D, usize, Option<Collision<D>>);

/// Whether two node inputs `(la, ra)` and `(lb, rb)` differ while their digests `da` and `db`
/// agree, all compared by bytes.
fn differs<D: AsRef<[u8]>>(da: &D, db: &D, la: &D, ra: &D, lb: &D, rb: &D) -> bool {
    same(da, db) && !(same(la, lb) && same(ra, rb))
}

/// `below` if a collision was found there, otherwise the collision at this node if `here`.
fn lowest<D>(
    below: Option<Collision<D>>,
    here: bool,
    collision: impl FnOnce() -> Collision<D>,
) -> Option<Collision<D>> {
    match below {
        Some(found) => Some(found),
        None => {
            if here {
                Some(collision())
            } else {
                None
            }
        }
    }
}

/// Rebuilds the subtree at `position` with `2^height` leaves from two openings of its leaf at
/// `offset`, as `reconstruct` does for each: `a` with the siblings `pa[ca..]` and `b` with
/// `pb[cb..]`. Returns `None` if an opening runs out of siblings. If `a != b`, the walk records
/// the lowest node or leaf where the two openings agree on the digest, which is a collision.
#[allow(clippy::too_many_arguments)]
fn walk<N: Nodes>(
    nodes: &N,
    position: u64,
    height: u32,
    offset: u64,
    a: &[u8],
    pa: &[N::Digest],
    ca: usize,
    b: &[u8],
    pb: &[N::Digest],
    cb: usize,
) -> Option<Walk<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if height == 0 {
        let da = nodes.leaf_digest(position, a);
        let db = nodes.leaf_digest(position, b);
        let found = if !bytes_eq(a, b) && same(&da, &db) {
            Some(Collision::Leaf(position))
        } else {
            None
        };
        return Some((da, ca, db, cb, found));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if offset < half {
        let (la, ca, lb, cb, found) =
            match walk(nodes, left, height - 1, offset, a, pa, ca, b, pb, cb) {
                Some(result) => result,
                None => return None,
            };
        if ca >= pa.len() || cb >= pb.len() {
            return None;
        }
        let ra = pa[ca];
        let rb = pb[cb];
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, ca + 1, db, cb + 1, found))
    } else {
        if ca >= pa.len() || cb >= pb.len() {
            return None;
        }
        let la = pa[ca];
        let lb = pb[cb];
        let (ra, ca, rb, cb, found) = match walk(
            nodes,
            right,
            height - 1,
            offset - half,
            a,
            pa,
            ca + 1,
            b,
            pb,
            cb + 1,
        ) {
            Some(result) => result,
            None => return None,
        };
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, ca, db, cb, found))
    }
}

/// Given two openings at `location` of the peak at `position` with `2^height` leaves from
/// location `start`, finds where their computations of the peak digest first agree on
/// different inputs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract<N: Nodes>(
    nodes: &N,
    position: u64,
    height: u32,
    start: u64,
    location: u64,
    a: &[u8],
    pa: &[N::Digest],
    b: &[u8],
    pb: &[N::Digest],
) -> Option<Collision<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if height >= 64 || location < start || location - start >= 1u64 << height {
        return None;
    }
    match walk(
        nodes,
        position,
        height,
        location - start,
        a,
        pa,
        0,
        b,
        pb,
        0,
    ) {
        None => None,
        Some((_, _, _, _, found)) => found,
    }
}

/// `first` if it holds a collision, otherwise `second`.
fn either<D>(first: Option<Collision<D>>, second: Option<Collision<D>>) -> Option<Collision<D>> {
    match first {
        Some(found) => Some(found),
        None => second,
    }
}

/// Folds `pa[i..end]` into `acc_a` and `pb[i..end]` into `acc_b` as `fold_from` does, and
/// records the first fold whose digests agree on different inputs.
type Folded<D> = (D, D, Option<Collision<D>>);

/// See [`Folded`]. Returns `None` if a list ends before `end`.
#[allow(clippy::too_many_arguments)]
fn walk_fold<N: Nodes>(
    nodes: &N,
    acc_a: N::Digest,
    acc_b: N::Digest,
    pa: &[N::Digest],
    pb: &[N::Digest],
    i: usize,
    end: usize,
) -> Option<Folded<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if i >= end {
        return Some((acc_a, acc_b, None));
    }
    if i >= pa.len() || i >= pb.len() {
        return None;
    }
    let next_a = nodes.fold(&acc_a, &pa[i]);
    let next_b = nodes.fold(&acc_b, &pb[i]);
    let here = if differs(&next_a, &next_b, &acc_a, &pa[i], &acc_b, &pb[i]) {
        Some(Collision::Fold(acc_a, pa[i], acc_b, pb[i]))
    } else {
        None
    };
    match walk_fold(nodes, next_a, next_b, pa, pb, i + 1, end) {
        None => None,
        Some((fa, fb, found)) => Some((fa, fb, either(here, found))),
    }
}

/// Bags `pa[i..]` and `pb[i..]`, which have equal and positive lengths, as `bag_back` does,
/// and records the lowest fold whose digests agree on different inputs.
fn walk_bag<N: Nodes>(nodes: &N, pa: &[N::Digest], pb: &[N::Digest], i: usize) -> Folded<N::Digest>
where
    N::Digest: AsRef<[u8]>,
{
    if i + 1 >= pa.len() {
        return (pa[i], pb[i], None);
    }
    let (ra, rb, found) = walk_bag(nodes, pa, pb, i + 1);
    let da = nodes.fold(&pa[i], &ra);
    let db = nodes.fold(&pb[i], &rb);
    let here = if differs(&da, &db, &pa[i], &ra, &pb[i], &rb) {
        Some(Collision::Fold(pa[i], ra, pb[i], rb))
    } else {
        None
    };
    (da, db, either(found, here))
}

/// Folds the peak lists `pa` and `pb`, which have equal lengths, as `fold_peaks` does, and
/// records a fold whose digests agree on different inputs. Returns `None` if `fold_peaks`
/// would.
fn walk_peaks<N: Nodes>(
    nodes: &N,
    to_fold: usize,
    pa: &[N::Digest],
    pb: &[N::Digest],
) -> Option<Folded<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if pa.is_empty() || pa.len() != pb.len() {
        return None;
    }
    let prefix = if to_fold == 0 { 1 } else { to_fold };
    if prefix > pa.len() {
        return None;
    }
    if !nodes.backward() {
        return walk_fold(nodes, pa[0], pb[0], pa, pb, 1, pa.len());
    }
    let (aa, ab, prefix_found) = match walk_fold(nodes, pa[0], pb[0], pa, pb, 1, prefix) {
        Some(result) => result,
        None => return None,
    };
    if prefix >= pa.len() {
        return Some((aa, ab, prefix_found));
    }
    let (ba, bb, bag_found) = walk_bag(nodes, pa, pb, prefix);
    let da = nodes.fold(&aa, &ba);
    let db = nodes.fold(&ab, &bb);
    let here = if differs(&da, &db, &aa, &ba, &ab, &bb) {
        Some(Collision::Fold(aa, ba, ab, bb))
    } else {
        None
    };
    Some((da, db, either(prefix_found, either(bag_found, here))))
}

/// Given two single-element proofs at `location`, of `a` with `na` leaves, `ia` inactive peaks
/// and digests `da`, and of `b` with `nb`, `ib` and `db`, finds where their computations of the
/// root first agree on different inputs: the commitment to the leaf count, the folding of the
/// peaks, or the opened peak.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_root<N: Nodes>(
    nodes: &N,
    location: u64,
    a: &[u8],
    na: u64,
    ia: usize,
    da: &[N::Digest],
    b: &[u8],
    nb: u64,
    ib: usize,
    db: &[N::Digest],
) -> Option<Collision<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    let la = match nodes.layout(na, ia, location) {
        Some(layout) => layout,
        None => return None,
    };
    let lb = match nodes.layout(nb, ib, location) {
        Some(layout) => layout,
        None => return None,
    };
    let peaks_a = match opened_peaks(nodes, &la, location, a, da) {
        Ok(peaks) => peaks,
        Err(_) => return None,
    };
    let peaks_b = match opened_peaks(nodes, &lb, location, b, db) {
        Ok(peaks) => peaks,
        Err(_) => return None,
    };
    let fa = match fold_peaks(nodes, la.to_fold, &peaks_a) {
        Some(folded) => folded,
        None => return None,
    };
    let fb = match fold_peaks(nodes, lb.to_fold, &peaks_b) {
        Some(folded) => folded,
        None => return None,
    };
    // Different leaf counts, inactive boundaries or folded peaks: the commitments collide.
    if !(na == nb && ia == ib && same(&fa, &fb)) {
        return Some(Collision::Commit(na, ia, fa, nb, ib, fb));
    }
    // The same leaf count and boundary give the same layout, so the peak lists line up.
    match walk_peaks(nodes, la.to_fold, &peaks_a, &peaks_b) {
        None => None,
        Some((_, _, Some(collision))) => Some(collision),
        Some((_, _, None)) => {
            let cursor = la.before + la.after;
            match walk(
                nodes,
                la.position,
                la.height,
                location - la.start,
                a,
                da,
                cursor,
                b,
                db,
                cursor,
            ) {
                None => None,
                Some((_, _, _, _, found)) => found,
            }
        }
    }
}

/// Given two single-element proofs, of `a` at `la` with `na` leaves, `ia` inactive peaks and
/// digests `da`, and of `b` at `lb` with `nb`, `ib` and `db`, that claim different leaf counts or
/// inactive peaks, returns the collision in the root's commitment to the size. The locations may
/// differ.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_commit<N: Nodes>(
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
) -> Option<Collision<N::Digest>> {
    let layout_a = match nodes.layout(na, ia, la) {
        Some(layout) => layout,
        None => return None,
    };
    let layout_b = match nodes.layout(nb, ib, lb) {
        Some(layout) => layout,
        None => return None,
    };
    let peaks_a = match opened_peaks(nodes, &layout_a, la, a, da) {
        Ok(peaks) => peaks,
        Err(_) => return None,
    };
    let peaks_b = match opened_peaks(nodes, &layout_b, lb, b, db) {
        Ok(peaks) => peaks,
        Err(_) => return None,
    };
    let fa = match fold_peaks(nodes, layout_a.to_fold, &peaks_a) {
        Some(folded) => folded,
        None => return None,
    };
    let fb = match fold_peaks(nodes, layout_b.to_fold, &peaks_b) {
        Some(folded) => folded,
        None => return None,
    };
    if na == nb && ia == ib {
        return None;
    }
    Some(Collision::Commit(na, ia, fa, nb, ib, fb))
}

/// One step of [`walk_range`]: the digests both proofs give for a subtree, the indices of their
/// first unread siblings, and the lowest collision found on the way up.
type RangeWalk<D> = (D, usize, D, usize, Option<Collision<D>>);

/// Rebuilds, as `rebuild` does for each, the subtree at `position` with `2^height` leaves, the
/// first at location `first`, from two range proofs whose ranges both hold `location`, a leaf of
/// the subtree: `a` from its siblings at `cursor_a` onward, and `b` likewise. Returns `None` if a
/// proof is rejected. If the elements the two proofs give for `location` differ, the walk
/// records the lowest node or leaf on the path to `location` where they agree on the digest,
/// which is a collision.
#[allow(clippy::too_many_arguments)]
fn walk_range<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    location: u64,
    a: &Inputs<'_, E, N::Digest>,
    cursor_a: usize,
    b: &Inputs<'_, E, N::Digest>,
    cursor_b: usize,
) -> Option<RangeWalk<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if height >= 64 {
        return None;
    }
    if height == 0 {
        if location < a.start
            || location - a.start >= a.elements.len() as u64
            || location < b.start
            || location - b.start >= b.elements.len() as u64
        {
            return None;
        }
        let ea = a.elements[(location - a.start) as usize].as_ref();
        let eb = b.elements[(location - b.start) as usize].as_ref();
        let da = nodes.leaf_digest(position, ea);
        let db = nodes.leaf_digest(position, eb);
        let found = if !bytes_eq(ea, eb) && same(&da, &db) {
            Some(Collision::Leaf(position))
        } else {
            None
        };
        return Some((da, cursor_a, db, cursor_b, found));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if half > u64::MAX - first {
        return None;
    }
    let mut unused = Vec::new();
    if location < first || location - first < half {
        let (la, cursor_a, lb, cursor_b, found) = match walk_range(
            nodes, left, height - 1, first, location, a, cursor_a, b, cursor_b,
        ) {
            Some(result) => result,
            None => return None,
        };
        let (ra, cursor_a) = match rebuild(
            nodes,
            right,
            height - 1,
            first + half,
            a,
            cursor_a,
            false,
            &mut unused,
        ) {
            Ok(result) => result,
            Err(_) => return None,
        };
        let (rb, cursor_b) = match rebuild(
            nodes,
            right,
            height - 1,
            first + half,
            b,
            cursor_b,
            false,
            &mut unused,
        ) {
            Ok(result) => result,
            Err(_) => return None,
        };
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, cursor_a, db, cursor_b, found))
    } else {
        let (la, cursor_a) =
            match rebuild(nodes, left, height - 1, first, a, cursor_a, false, &mut unused) {
                Ok(result) => result,
                Err(_) => return None,
            };
        let (lb, cursor_b) =
            match rebuild(nodes, left, height - 1, first, b, cursor_b, false, &mut unused) {
                Ok(result) => result,
                Err(_) => return None,
            };
        let (ra, cursor_a, rb, cursor_b, found) = match walk_range(
            nodes,
            right,
            height - 1,
            first + half,
            location,
            a,
            cursor_a,
            b,
            cursor_b,
        ) {
            Some(result) => result,
            None => return None,
        };
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, cursor_a, db, cursor_b, found))
    }
}

/// The peak list of a range proof cut to fold its first `cut` peaks into the leading
/// accumulator and to bag the peaks from `tail` onward into the trailing one, as its own fold
/// does: `cut` is at least the peaks its leading accumulator stands for and at most `first`,
/// and `tail` is at least `last` and at most where its trailing accumulator starts. Returns
/// `None` if the list is too short for the cut.
fn recut<N: Nodes>(
    nodes: &N,
    listed: &Listed<N::Digest>,
    cut: usize,
    tail: usize,
) -> Option<Vec<N::Digest>> {
    // Entry `g - offset` of the list holds peak `g` for the peaks listed or rebuilt.
    let offset = if listed.folded > 0 { listed.folded - 1 } else { 0 };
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
        let mut acc = list[0];
        let mut j = 1;
        while j < cut - offset {
            acc = nodes.fold(&acc, &list[j]);
            j += 1;
        }
        out.push(acc);
        i = cut - offset;
    }
    while i < tail - offset {
        out.push(list[i]);
        i += 1;
    }
    if tail - offset < list.len() {
        out.push(bag_tail(nodes, list, tail - offset));
    }
    Some(out)
}

/// Bags `list[i..]`, which is not empty, from the newest to the oldest, as `fold_peaks` does.
fn bag_tail<N: Nodes>(nodes: &N, list: &[N::Digest], i: usize) -> N::Digest {
    if i + 1 >= list.len() {
        return list[i];
    }
    let rest = bag_tail(nodes, list, i + 1);
    nodes.fold(&list[i], &rest)
}

/// The number of entries to fold oldest first in a peak list whose leading accumulator stands
/// for `cut` peaks, for a proof that commits `inactive` peaks as inactive, as `range_list`
/// computes it.
const fn fold_count(cut: usize, inactive: usize) -> usize {
    if cut == 0 {
        inactive
    } else if inactive > cut {
        inactive - cut + 1
    } else {
        1
    }
}

/// Given two range proofs whose ranges both hold `location`, of the elements `ea` from `sa`
/// with `na` leaves, `ia` inactive peaks and digests `da`, and of `eb` from `sb` with `nb`, `ib`
/// and `db`, finds where their computations of the root first agree on different inputs: the
/// commitment to the size, the folding of the peaks, or the peak that holds `location`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_range<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    location: u64,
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
    let mut unused = Vec::new();
    let la = match range_list(nodes, na, ia, sa, ea.len() as u64, ea, da, false, &mut unused) {
        Ok(listed) => listed,
        Err(_) => return None,
    };
    let lb = match range_list(nodes, nb, ib, sb, eb.len() as u64, eb, db, false, &mut unused) {
        Ok(listed) => listed,
        Err(_) => return None,
    };
    let fa = match fold_peaks(nodes, la.to_fold, &la.list) {
        Some(folded) => folded,
        None => return None,
    };
    let fb = match fold_peaks(nodes, lb.to_fold, &lb.list) {
        Some(folded) => folded,
        None => return None,
    };
    // Different sizes or folds: the commitments collide.
    if !(na == nb && ia == ib && same(&fa, &fb)) {
        return Some(Collision::Commit(na, ia, fa, nb, ib, fb));
    }
    // The same size gives the same peaks. Cut both lists alike, then compare them.
    let cut = if la.folded > lb.folded { la.folded } else { lb.folded };
    let tail = if la.tail < lb.tail { la.tail } else { lb.tail };
    let pa = match recut(nodes, &la, cut, tail) {
        Some(list) => list,
        None => return None,
    };
    let pb = match recut(nodes, &lb, cut, tail) {
        Some(list) => list,
        None => return None,
    };
    match walk_peaks(nodes, fold_count(cut, ia), &pa, &pb) {
        None => return None,
        Some((_, _, Some(collision))) => return Some(collision),
        Some((_, _, None)) => {}
    }
    // The peak lists agree, so the peak that holds `location` does: walk into it.
    let peaks = match nodes.peaks(na) {
        Some(peaks) => peaks,
        None => return None,
    };
    let mut k = 0;
    while k < peaks.len()
        && !(peaks[k].height < 64
            && peaks[k].start <= location
            && location - peaks[k].start < 1u64 << peaks[k].height)
    {
        k += 1;
    }
    if k >= peaks.len() || k < la.first || k < lb.first {
        return None;
    }
    if ea.len() as u64 > u64::MAX - sa || eb.len() as u64 > u64::MAX - sb {
        return None;
    }
    let inputs_a = Inputs {
        start: sa,
        end: sa + ea.len() as u64,
        elements: ea,
        siblings: &da[la.head..],
    };
    let inputs_b = Inputs {
        start: sb,
        end: sb + eb.len() as u64,
        elements: eb,
        siblings: &db[lb.head..],
    };
    let mut list = Vec::new();
    let cursor_a = match rebuild_peaks(
        nodes, &peaks, la.first, k, &inputs_a, 0, false, &mut unused, &mut list,
    ) {
        Ok(cursor) => cursor,
        Err(_) => return None,
    };
    let cursor_b = match rebuild_peaks(
        nodes, &peaks, lb.first, k, &inputs_b, 0, false, &mut unused, &mut list,
    ) {
        Ok(cursor) => cursor,
        Err(_) => return None,
    };
    match walk_range(
        nodes,
        peaks[k].position,
        peaks[k].height,
        peaks[k].start,
        location,
        &inputs_a,
        cursor_a,
        &inputs_b,
        cursor_b,
    ) {
        None => None,
        Some((_, _, _, _, found)) => found,
    }
}

/// One step of [`walk_multi`]: the digests both multi-proofs give for a subtree, and the lowest
/// collision found on the way up.
type MultiWalk<D> = (D, D, Option<Collision<D>>);

/// Whether a subtree's rebuilt `digest` passes the check that `child` makes when its sibling
/// also holds selected elements: the proof lists the subtree's digest, and it is equal.
fn listed_equal<E, D: Copy + AsRef<[u8]>>(
    inputs: &Multi<'_, E, D>,
    position: u64,
    digest: &D,
    sibling_selected: bool,
) -> bool {
    if !sibling_selected {
        return true;
    }
    match witness(inputs, position) {
        Some(listed) => digests_equal(&listed, digest),
        None => false,
    }
}

/// Rebuilds the subtree at `position` with `2^height` leaves, the first at location `first`, from
/// two multi-proofs, as `rebuild_multi` does for each: `a` from its selected elements
/// `alo..ahi` and `b` from `blo..bhi`, which both hold `location`. Returns `None` if a proof is
/// rejected. The walk records the lowest node or leaf where the two proofs agree on the digest
/// but not on the inputs, which is a collision.
#[allow(clippy::too_many_arguments)]
fn walk_multi<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    position: u64,
    height: u32,
    first: u64,
    location: u64,
    a: &Multi<'_, E, N::Digest>,
    alo: usize,
    ahi: usize,
    b: &Multi<'_, E, N::Digest>,
    blo: usize,
    bhi: usize,
) -> Option<MultiWalk<N::Digest>>
where
    N::Digest: AsRef<[u8]>,
{
    if height >= 64
        || alo >= ahi
        || ahi > a.elements.len()
        || blo >= bhi
        || bhi > b.elements.len()
    {
        return None;
    }
    if height == 0 {
        if ahi - alo != 1 || bhi - blo != 1 {
            return None;
        }
        let ea = a.elements[alo].as_ref();
        let eb = b.elements[blo].as_ref();
        let da = nodes.leaf_digest(position, ea);
        let db = nodes.leaf_digest(position, eb);
        let found = if !bytes_eq(ea, eb) && same(&da, &db) {
            Some(Collision::Leaf(position))
        } else {
            None
        };
        return Some((da, db, found));
    }
    let (left, right) = nodes.children(position, height);
    let half = 1u64 << (height - 1);
    if half > u64::MAX - first {
        return None;
    }
    let amid = split(a.locations, alo, ahi, first + half);
    let bmid = split(b.locations, blo, bhi, first + half);
    if location < first || location - first < half {
        let (la, lb, found) = match walk_multi(
            nodes,
            left,
            height - 1,
            first,
            location,
            a,
            alo,
            amid,
            b,
            blo,
            bmid,
        ) {
            Some(result) => result,
            None => return None,
        };
        if !listed_equal(a, left, &la, amid < ahi) || !listed_equal(b, left, &lb, bmid < bhi) {
            return None;
        }
        let ra = match child(nodes, right, height - 1, first + half, a, amid, ahi, alo < amid) {
            Some(digest) => digest,
            None => return None,
        };
        let rb = match child(nodes, right, height - 1, first + half, b, bmid, bhi, blo < bmid) {
            Some(digest) => digest,
            None => return None,
        };
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, db, found))
    } else {
        let la = match child(nodes, left, height - 1, first, a, alo, amid, amid < ahi) {
            Some(digest) => digest,
            None => return None,
        };
        let lb = match child(nodes, left, height - 1, first, b, blo, bmid, bmid < bhi) {
            Some(digest) => digest,
            None => return None,
        };
        let (ra, rb, found) = match walk_multi(
            nodes,
            right,
            height - 1,
            first + half,
            location,
            a,
            amid,
            ahi,
            b,
            bmid,
            bhi,
        ) {
            Some(result) => result,
            None => return None,
        };
        if !listed_equal(a, right, &ra, alo < amid) || !listed_equal(b, right, &rb, blo < bmid) {
            return None;
        }
        let da = nodes.node_digest(position, &la, &ra);
        let db = nodes.node_digest(position, &lb, &rb);
        let found = lowest(found, differs(&da, &db, &la, &ra, &lb, &rb), || {
            Collision::Node(position, la, ra, lb, rb)
        });
        Some((da, db, found))
    }
}

/// The index of the first peak from `k` on that holds `location`, or `peaks.len()` if there is
/// none.
fn holding_peak(peaks: &[Peak], location: u64, k: usize) -> usize {
    if k >= peaks.len() {
        return k;
    }
    let peak = &peaks[k];
    if peak.height < 64 && peak.start <= location && location - peak.start < 1u64 << peak.height {
        return k;
    }
    holding_peak(peaks, location, k + 1)
}

/// Searches two multi-proofs that both select `location`, `a` in a structure with `na` leaves
/// and `ia` inactive peaks and `b` with `nb` and `ib`, for where they first agree on different
/// inputs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_multi<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    location: u64,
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
    let la = match multi_list(nodes, na, a) {
        Some(list) => list,
        None => return None,
    };
    let lb = match multi_list(nodes, nb, b) {
        Some(list) => list,
        None => return None,
    };
    let fa = match fold_peaks(nodes, ia, &la) {
        Some(folded) => folded,
        None => return None,
    };
    let fb = match fold_peaks(nodes, ib, &lb) {
        Some(folded) => folded,
        None => return None,
    };
    // Different sizes or folds: the commitments collide.
    if !(na == nb && ia == ib && same(&fa, &fb)) {
        return Some(Collision::Commit(na, ia, fa, nb, ib, fb));
    }
    // The same size gives the same peaks, one entry each: compare the lists.
    match walk_peaks(nodes, ia, &la, &lb) {
        None => return None,
        Some((_, _, Some(collision))) => return Some(collision),
        Some((_, _, None)) => {}
    }
    // The peak lists agree, so the peak that holds `location` does: walk into it.
    let peaks = match nodes.peaks(na) {
        Some(peaks) => peaks,
        None => return None,
    };
    let k = holding_peak(&peaks, location, 0);
    if k >= peaks.len() {
        return None;
    }
    let peak = &peaks[k];
    let end = peak.start + (1u64 << peak.height);
    let alo = split(a.locations, 0, a.locations.len(), peak.start);
    let ahi = split(a.locations, 0, a.locations.len(), end);
    let blo = split(b.locations, 0, b.locations.len(), peak.start);
    let bhi = split(b.locations, 0, b.locations.len(), end);
    match walk_multi(
        nodes,
        peak.position,
        peak.height,
        peak.start,
        location,
        a,
        alo,
        ahi,
        b,
        blo,
        bhi,
    ) {
        None => None,
        Some((_, _, found)) => found,
    }
}
