//! The claims about single-element verification. Every function here returns `true` on every
//! input, for every [`Nodes`] whose operations return; Lean proves it for each function of this
//! module, and fails if one is missing.

use super::{
    super::proof::{
        element::{Nodes, root_digest},
        multi::{Multi, find, multi_root},
        range::range_root,
    },
    Ranged, bytes_eq,
    extract::{extract, extract_multi, extract_range, extract_root},
    fills, is_collision, peak_digest, same, siblings, subtree,
};
use alloc::vec::Vec;

/// **Completeness.** For a structure whose leaf at each location `i` holds `elements[i]`, and
/// its peak at `position` with `2^height` leaves from location `start`, the honest opening of
/// the peak's leaf at `index` is accepted and yields the peak's digest.
pub(crate) fn completeness<N: Nodes>(
    nodes: &N,
    position: u64,
    height: u32,
    start: u64,
    elements: &[Vec<u8>],
    index: u64,
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    if !fills(height, start, elements) || index >= 1u64 << height {
        return true;
    }
    let peak = subtree(nodes, position, height, elements, start);
    let mut path = Vec::new();
    siblings(nodes, position, height, elements, start, index, &mut path);
    match peak_digest(
        nodes,
        position,
        height,
        start,
        start + index,
        &elements[(start + index) as usize],
        &path,
    ) {
        Ok(digest) => same(&digest, &peak),
        Err(_) => false,
    }
}

/// **Binding.** Two openings of different elements `a` and `b` at the same `location` of the
/// peak at `position` with `2^height` leaves from location `start`, which `peak_digest` accepts
/// with the same digest, yield a collision in the hash. Both openings are chosen by the
/// adversary; the peak's shape is trusted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn binding<N: Nodes>(
    nodes: &N,
    position: u64,
    height: u32,
    start: u64,
    location: u64,
    a: &[u8],
    pa: &[N::Digest],
    b: &[u8],
    pb: &[N::Digest],
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    if bytes_eq(a, b) {
        return true;
    }
    match (
        peak_digest(nodes, position, height, start, location, a, pa),
        peak_digest(nodes, position, height, start, location, b, pb),
    ) {
        (Ok(da), Ok(db)) => {
            if !same(&da, &db) {
                return true;
            }
            match extract(nodes, position, height, start, location, a, pa, b, pb) {
                None => false,
                Some(collision) => is_collision(nodes, a, b, collision),
            }
        }
        _ => true,
    }
}

/// **Root binding.** Two single-element proofs of different elements `a` and `b` at the same
/// `location` that production's `root_digest` accepts with the same root yield a collision in
/// the hash. Both proofs are chosen by the adversary, including the leaf counts `na` and `nb`
/// and the inactive peaks `ia` and `ib` they claim; nothing about the structure is trusted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn root_binding<N: Nodes>(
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
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    // A slice of `usize::MAX` digests cannot exist; excluding it keeps the peak list's length
    // representable.
    if bytes_eq(a, b) || da.len() == usize::MAX || db.len() == usize::MAX {
        return true;
    }
    match (
        root_digest(nodes, na, ia, location, a, da),
        root_digest(nodes, nb, ib, location, b, db),
    ) {
        (Ok(ra), Ok(rb)) => {
            if !same(&ra, &rb) {
                return true;
            }
            match extract_root(nodes, location, a, na, ia, da, b, nb, ib, db) {
                None => false,
                Some(collision) => is_collision(nodes, a, b, collision),
            }
        }
        _ => true,
    }
}

/// **In range.** A single-element proof that production's `root_digest` accepts is for a
/// location below the leaf count it claims, so a location has a fixed meaning under a root.
pub(crate) fn in_range<N: Nodes>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
    element: &[u8],
    digests: &[N::Digest],
) -> bool {
    // A slice of `usize::MAX` digests cannot exist.
    if digests.len() == usize::MAX {
        return true;
    }
    match root_digest(nodes, leaves, inactive, location, element, digests) {
        Ok(_) => location < leaves,
        Err(_) => true,
    }
}

/// **Size binding.** Two single-element proofs at the same `location`, of any elements, that
/// production's `root_digest` accepts with the same root but that claim different leaf counts
/// or inactive peaks yield a collision in the hash: the root commits to the size.
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_binding<N: Nodes>(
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
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    if (na == nb && ia == ib) || da.len() == usize::MAX || db.len() == usize::MAX {
        return true;
    }
    match (
        root_digest(nodes, na, ia, location, a, da),
        root_digest(nodes, nb, ib, location, b, db),
    ) {
        (Ok(ra), Ok(rb)) => {
            if !same(&ra, &rb) {
                return true;
            }
            match extract_root(nodes, location, a, na, ia, da, b, nb, ib, db) {
                None => false,
                Some(collision) => is_collision(nodes, a, b, collision),
            }
        }
        _ => true,
    }
}

/// **Single range.** A range proof of the one element `elements[0]` that production's `range_root` accepts gives the
/// same root under production's `root_digest` over [`Ranged`]. So verifying one element by
/// `range_root`, as production does, accepts only what `root_digest` accepts, and every claim
/// about `root_digest` (root, size and keyless binding, in range) holds for it.
pub(crate) fn single_range<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    leaves: u64,
    inactive: usize,
    location: u64,
    elements: &[E],
    digests: &[N::Digest],
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    // A slice of `usize::MAX` digests cannot exist.
    if elements.len() != 1 || digests.len() == usize::MAX {
        return true;
    }
    let mut unused = Vec::new();
    match range_root(nodes, leaves, inactive, location, 1, elements, digests, false, &mut unused) {
        Ok(range) => {
            let element = elements[0].as_ref();
            match root_digest(&Ranged { nodes }, leaves, inactive, location, element, digests) {
                Ok(single) => same(&range, &single),
                Err(_) => false,
            }
        }
        Err(_) => true,
    }
}

/// **Range binding.** Two range proofs whose ranges both hold `location`, of the elements `ea`
/// from location `sa` and `eb` from `sb`, that give different elements there and that
/// production's `range_root` accepts with the same root yield a collision in the hash. Both
/// proofs are the adversary's, including the ranges, the leaf counts and the inactive peaks they
/// claim. A single-element proof is a range proof of one element, so this binds every location a
/// range or single-element proof opens against every other proof of it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn range_binding<N: Nodes, E: AsRef<[u8]>>(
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
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    // Slices of `usize::MAX` entries cannot exist.
    if da.len() == usize::MAX
        || db.len() == usize::MAX
        || ea.len() == usize::MAX
        || eb.len() == usize::MAX
    {
        return true;
    }
    if location < sa
        || location - sa >= ea.len() as u64
        || location < sb
        || location - sb >= eb.len() as u64
    {
        return true;
    }
    let a = ea[(location - sa) as usize].as_ref();
    let b = eb[(location - sb) as usize].as_ref();
    if bytes_eq(a, b) {
        return true;
    }
    let mut unused = Vec::new();
    match (
        range_root(nodes, na, ia, sa, ea.len() as u64, ea, da, false, &mut unused),
        range_root(nodes, nb, ib, sb, eb.len() as u64, eb, db, false, &mut unused),
    ) {
        (Ok(ra), Ok(rb)) => {
            if !same(&ra, &rb) {
                return true;
            }
            match extract_range(nodes, location, na, ia, sa, ea, da, nb, ib, sb, eb, db) {
                None => false,
                Some(collision) => is_collision(nodes, a, b, collision),
            }
        }
        _ => true,
    }
}

/// **Multi-proof binding.** Two multi-proofs that both select `location`, `a` of the elements
/// `ea` at the locations `la` with the digests `da` at the positions `pa`, and `b` likewise, that
/// give different elements there and that production's `multi_root` accepts with the same root
/// yield a collision in the hash. Both proofs are the adversary's, including the selected
/// locations, the positions, the leaf counts and the inactive peaks they claim.
#[allow(clippy::too_many_arguments)]
pub(crate) fn multi_binding<N: Nodes, E: AsRef<[u8]>>(
    nodes: &N,
    location: u64,
    na: u64,
    ia: usize,
    la: &[u64],
    ea: &[E],
    pa: &[u64],
    da: &[N::Digest],
    nb: u64,
    ib: usize,
    lb: &[u64],
    eb: &[E],
    pb: &[u64],
    db: &[N::Digest],
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    // Slices of `usize::MAX` entries cannot exist.
    if la.len() == usize::MAX
        || ea.len() == usize::MAX
        || pa.len() == usize::MAX
        || da.len() == usize::MAX
        || lb.len() == usize::MAX
        || eb.len() == usize::MAX
        || pb.len() == usize::MAX
        || db.len() == usize::MAX
    {
        return true;
    }
    let ka = match find(la, location, 0, la.len()) {
        Some(index) => index,
        None => return true,
    };
    let kb = match find(lb, location, 0, lb.len()) {
        Some(index) => index,
        None => return true,
    };
    if ka >= ea.len() || kb >= eb.len() {
        return true;
    }
    let a = ea[ka].as_ref();
    let b = eb[kb].as_ref();
    if bytes_eq(a, b) {
        return true;
    }
    let inputs_a = Multi {
        locations: la,
        elements: ea,
        positions: pa,
        digests: da,
    };
    let inputs_b = Multi {
        locations: lb,
        elements: eb,
        positions: pb,
        digests: db,
    };
    match (
        multi_root(nodes, na, ia, &inputs_a),
        multi_root(nodes, nb, ib, &inputs_b),
    ) {
        (Some(ra), Some(rb)) => {
            if !same(&ra, &rb) {
                return true;
            }
            match extract_multi(nodes, location, na, ia, &inputs_a, nb, ib, &inputs_b) {
                None => false,
                Some(collision) => is_collision(nodes, a, b, collision),
            }
        }
        _ => true,
    }
}
