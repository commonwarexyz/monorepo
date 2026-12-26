//! The claims about the MMB. Every function here returns `true` on every input; Lean proves it for each
//! function of this module, and fails if one is missing.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::{super::Family, environment::harness::peaks};
use crate::merkle::{
    Location, Position,
    formal::environment::model::family::{
        children_halve, children_split, nodes_differ, peaks_split, peaks_tile,
    },
};
use terms::{node, splits};

/// **The peaks of production's MMB are nodes.** (Safety and liveness.) What the claim `peaks_split` of
/// the MMR says holds for `mmb::Family`. The peaks are those of `harness::peaks`, which repeats the line
/// of `mmb::Family::peaks` that converts the size.
/// Link to production: calls `<Family as Family>::location_to_position`, `<Family as Family>::position_to_location`, `<mmb::Family as merkle::Family>::MAX_LEAVES`, `<mmb::Family as merkle::Family>::MAX_NODES`.
/// Depends 29% on formal code (statement 17%, assumptions 7%, plumbing 5%) of 132 lines.
pub(crate) fn peaks_split(input: &inputs::PeaksSplit) -> bool {
    peaks_split!(
        Family,
        peaks,
        splits,
        Location::new(input.leaves),
        input.index
    )
}

/// **The children of a node of production's MMB are nodes.** (Safety and liveness.) What the claim
/// `children_split` of the MMR says holds for `mmb::Family`.
/// Link to production: calls `<Family as Family>::children`, `<Family as Family>::position_to_location`.
/// Depends 16% on formal code (statement 16%, assumptions 0%, plumbing 0%) of 98 lines.
pub(crate) fn children_split(input: &inputs::ChildrenSplit) -> bool {
    children_split!(Family, splits, Position::new(input.position), input.height)
}

/// **The peaks of production's MMB tile its leaves.** (Safety.) What the claim `peaks_tile` of the MMR
/// says holds for `mmb::Family`, with the peaks of `harness::peaks`.
/// Link to production: calls `<Family as Family>::location_to_position`, `<Family as Family>::position_to_location`, `<mmb::Family as merkle::Family>::MAX_LEAVES`, `<mmb::Family as merkle::Family>::MAX_NODES`.
/// Depends 37% on formal code (statement 13%, assumptions 19%, plumbing 5%) of 151 lines.
pub(crate) fn peaks_tile(input: &inputs::PeaksTile) -> bool {
    peaks_tile!(Family, peaks, node, Location::new(input.leaves))
}

/// **The children of a node of production's MMB halve its leaves.** (Safety.) What the claim
/// `children_halve` of the MMR says holds for `mmb::Family`.
/// Link to production: calls `<Family as Family>::children`, `<Family as Family>::location_to_position`, `<mmb::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 19% on formal code (statement 19%, assumptions 0%, plumbing 0%) of 103 lines.
pub(crate) fn children_halve(input: &inputs::ChildrenHalve) -> bool {
    children_halve!(Family, node, Location::new(input.start), input.height)
}

/// **Different nodes of production's MMB have different positions.** (Safety.) What the claim
/// `nodes_differ` of the MMR says holds for `mmb::Family`.
/// Link to production: calls `<Family as Family>::location_to_position`, `<mmb::Family as merkle::Family>::MAX_LEAVES`.
/// Depends 75% on formal code (statement 75%, assumptions 0%, plumbing 0%) of 36 lines.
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
