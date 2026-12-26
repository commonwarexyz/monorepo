//! The claims about the MMR. Every function here returns `true` on every input; Lean proves it for each
//! function of this module, and fails if one is missing.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::super::Family;
use crate::merkle::{
    Family as _, Location, Position,
    formal::environment::model::family::{
        children_halve, children_split, nodes_differ, peaks_split, peaks_tile,
    },
};
use terms::{node, splits};

/// **The peaks of production's MMR are nodes.** (Safety and liveness.) For every leaf count
/// `input.leaves` that `mmr::Family` allows, its `location_to_position` and `peaks` return, and the peak
/// at `input.index` is a leaf or has children that `children` finds. The claims about proofs assume it
/// of their family (`AssumedFamily::peaks_split`), so with it they hold for the MMR: a verifier that
/// computed the peaks of a leaf count of the adversary's choice could otherwise panic.
/// Link to production: calls `<Family as Family>::location_to_position`, `<Family as Family>::peaks`, `<mmr::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 28% on formal code (statement 16%, assumptions 12%, plumbing 0%) of 75 lines.
pub(crate) fn peaks_split(input: &inputs::PeaksSplit) -> bool {
    peaks_split!(
        Family,
        Family::peaks,
        splits,
        Location::new(input.leaves),
        input.index
    )
}

/// **The children of a node of production's MMR are nodes.** (Safety and liveness.)
/// `mmr::Family::children` returns for every position `input.position` and height `input.height` of a
/// node that `splits` accepts, and it accepts the children too unless they are leaves. The claims
/// about proofs assume it of their family (`AssumedFamily::children_split`). With `peaks_split`, a
/// verifier that walks down from a peak never leaves the domain of `children`.
/// Link to production: calls `<Family as Family>::children`.
/// Depends 55% on formal code (statement 55%, assumptions 0%, plumbing 0%) of 11 lines.
pub(crate) fn children_split(input: &inputs::ChildrenSplit) -> bool {
    children_split!(Family, splits, Position::new(input.position), input.height)
}

/// **The peaks of production's MMR tile its leaves.** (Safety.) For every leaf count `input.leaves` that
/// `mmr::Family` allows, `peaks` gives at most `MAX_PINNED_NODES` peaks, and they are the nodes
/// (`terms::node`) whose leaves follow one another from the first location to the last. The claims
/// about proofs assume it of their family (`AssumedFamily::peaks_tile`). A leaf that no peak
/// covered would be bound by no root.
/// Link to production: calls `<Family as Family>::location_to_position`, `<Family as Family>::peaks`, `<mmr::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 44% on formal code (statement 14%, assumptions 30%, plumbing 0%) of 98 lines.
pub(crate) fn peaks_tile(input: &inputs::PeaksTile) -> bool {
    peaks_tile!(Family, Family::peaks, node, Location::new(input.leaves))
}

/// **The children of a node of production's MMR halve its leaves.** (Safety.) `mmr::Family::children`
/// returns, for the node of height `input.height` whose first leaf is at `input.start`, the nodes of the
/// first and the second half of its leaves. The claims about proofs assume it of their family
/// (`AssumedFamily::children_halve`). Otherwise a verifier would hash a leaf at another's position.
/// Link to production: calls `<Family as Family>::children`, `<Family as Family>::location_to_position`, `<mmr::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 47% on formal code (statement 47%, assumptions 0%, plumbing 0%) of 30 lines.
pub(crate) fn children_halve(input: &inputs::ChildrenHalve) -> bool {
    children_halve!(Family, node, Location::new(input.start), input.height)
}

/// **Different nodes of production's MMR have different positions.** (Safety.) If the nodes of heights
/// `input.height_a` and `input.height_b` whose first leaves are at `input.a` and `input.b` have one
/// position, they are the same node. The claims about proofs assume it of their family
/// (`AssumedFamily::nodes_differ`). A proof reads its digests by position, so a position that two nodes
/// shared would make honest proofs fail.
/// Link to production: calls `<Family as Family>::location_to_position`, `<mmr::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 62% on formal code (statement 62%, assumptions 0%, plumbing 0%) of 34 lines.
pub(crate) fn nodes_differ(input: &inputs::NodesDiffer) -> bool {
    nodes_differ!(
        Family,
        node,
        Location::new(input.a),
        input.height_a,
        Location::new(input.b),
        input.height_b
    )
}
