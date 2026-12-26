//! The terms the claims of [`super`] are stated in: strict order, the hypotheses of
//! [`super::verify_range_binding`], what a collision is, which leaves a claim selects and whether
//! `==` accepts a digest as equal to itself. Byte
//! equality comes from the shared hash model, [`crate::formal_hash`]. Lean checks every function
//! of [`super`] as a claim, so these live in a module of their own.

use super::{
    super::super::{Family, Location},
    Nodes, inputs,
};
use crate::formal_hash::{bytes_eq, same};
use commonware_cryptography::Digest;

/// Whether some entry of `values[i..]` is not below the entry after it, so `values[i..]` is not
/// strictly ascending.
pub(crate) fn descends(values: &[u64], i: usize) -> bool {
    if i + 1 >= values.len() {
        return false;
    }
    if values[i] >= values[i + 1] {
        return true;
    }
    descends(values, i + 1)
}

/// The indices of `input.location` among the elements of `input.a` and of `input.b`, if both
/// ranges hold `input.location` and give elements there whose bytes differ, and neither proof
/// has `usize::MAX` digests or elements; `None` otherwise, and then
/// [`super::verify_range_binding`] says nothing.
pub(crate) fn merkle_preconditions<F: Family, D: Digest, E: AsRef<[u8]>>(
    input: &inputs::VerifyRangeBinding<F, D, E>,
) -> Option<(usize, usize)> {
    let location = input.location;
    let (sa, ea) = (input.a.start.as_u64(), &input.a.elements);
    let (sb, eb) = (input.b.start.as_u64(), &input.b.elements);
    // Slices of `usize::MAX` entries cannot exist.
    if input.a.proof.digests.len() == usize::MAX
        || input.b.proof.digests.len() == usize::MAX
        || ea.len() == usize::MAX
        || eb.len() == usize::MAX
    {
        return None;
    }
    if location < sa
        || location - sa >= ea.len() as u64
        || location < sb
        || location - sb >= eb.len() as u64
    {
        return None;
    }
    let i = (location - sa) as usize;
    let j = (location - sb) as usize;
    if bytes_eq(ea[i].as_ref(), eb[j].as_ref()) {
        return None;
    }
    Some((i, j))
}

/// Two different inputs that one hash operation maps to the same digest, for the two elements
/// `a` and `b` that the searches in `extract.rs` were given.
#[derive(Clone, Copy)]
pub(crate) enum Collision<D> {
    /// `leaf_digest(p, a)` and `leaf_digest(p, b)` have the same bytes, with `a != b`.
    Leaf(u64),
    /// `node_digest(p, w, x)` and `node_digest(p, y, z)` have the same bytes, with `(w, x)` and
    /// `(y, z)` differing in bytes.
    Node(u64, D, D, D, D),
    /// `fold(w, x)` and `fold(y, z)` have the same bytes, with `(w, x)` and `(y, z)`
    /// differing in bytes.
    Fold(D, D, D, D),
    /// `commit(n, i, f)` and `commit(m, j, g)` have the same bytes, with `(n, i, f)` and
    /// `(m, j, g)` differing.
    Commit(u64, usize, D, u64, usize, D),
}

/// Whether `collision` really is a collision of `nodes`' hash, for the elements `a` and `b`.
pub(crate) fn is_collision<N: Nodes>(
    nodes: &N,
    a: &[u8],
    b: &[u8],
    collision: Collision<N::Digest>,
) -> bool
where
    N::Digest: AsRef<[u8]>,
{
    match collision {
        Collision::Leaf(p) => {
            !bytes_eq(a, b) && same(&nodes.leaf_digest(p, a), &nodes.leaf_digest(p, b))
        }
        Collision::Node(p, w, x, y, z) => {
            !(same(&w, &y) && same(&x, &z))
                && same(&nodes.node_digest(p, &w, &x), &nodes.node_digest(p, &y, &z))
        }
        Collision::Fold(w, x, y, z) => {
            !(same(&w, &y) && same(&x, &z)) && same(&nodes.fold(&w, &x), &nodes.fold(&y, &z))
        }
        Collision::Commit(n, i, f, m, j, g) => {
            !(n == m && i == j && same(&f, &g))
                && same(&nodes.commit(n, i, &f), &nodes.commit(m, j, &g))
        }
    }
}

/// Whether, from index `k` on, each entry of `chosen` is at a location inside `elements`, above
/// the location of the entry before it, and holds the bytes of the element of `elements` there.
pub(crate) fn selects<F: Family, E: AsRef<[u8]>>(
    chosen: &[(Location<F>, E)],
    elements: &[E],
    k: usize,
) -> bool {
    if k >= chosen.len() {
        return true;
    }
    let location = chosen[k].0.as_u64();
    if location >= elements.len() as u64 {
        return false;
    }
    if k > 0 && chosen[k - 1].0.as_u64() >= location {
        return false;
    }
    if !bytes_eq(chosen[k].1.as_ref(), elements[location as usize].as_ref()) {
        return false;
    }
    selects(chosen, elements, k + 1)
}

/// Whether `D`'s `==` accepts `d` as equal to itself, which the claims do not assume.
#[allow(clippy::eq_op)]
pub(crate) fn reflexive<D: PartialEq>(d: &D) -> bool {
    d == d
}

/// Whether `D`'s `==` and `!=` are reflexive on every entry of `digests[k..]`.
#[allow(clippy::eq_op)]
pub(crate) fn all_reflexive<D: PartialEq>(digests: &[D], k: usize) -> bool {
    if k >= digests.len() {
        return true;
    }
    let d = &digests[k];
    if !(d == d) || (d != d) {
        return false;
    }
    all_reflexive(digests, k + 1)
}
