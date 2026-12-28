//! The laws about the MMB. Every function here returns `true` on every input; Lean proves it for each
//! function of this module, and fails if one is missing.

#[path = "laws/inputs.rs"]
pub(crate) mod inputs;
#[path = "laws/terms.rs"]
pub(crate) mod terms;

use super::{super::Family, environment::harness::peaks};
use crate::merkle::{
    Location, Position,
    lawful::environment::model::family::{
        children_halve, children_split, nodes_differ, peaks_split, peaks_tile,
    },
};
use terms::{node, splits};

/// **The peaks of production's MMB are nodes.** (Safety and liveness.) What the law `peaks_split` of
/// the MMR says holds for `mmb::Family`. The peaks are those of `harness::peaks`, which repeats the line
/// of `mmb::Family::peaks` that converts the size.
pub(crate) fn peaks_split(input: &inputs::PeaksSplit) -> bool {
    peaks_split!(
        Family,
        peaks,
        splits,
        Location::new(input.leaves),
        input.index
    )
}

/// **The children of a node of production's MMB are nodes.** (Safety and liveness.) What the law
/// `children_split` of the MMR says holds for `mmb::Family`.
pub(crate) fn children_split(input: &inputs::ChildrenSplit) -> bool {
    children_split!(Family, splits, Position::new(input.position), input.height)
}

/// **The peaks of production's MMB tile its leaves.** (Safety.) What the law `peaks_tile` of the MMR
/// says holds for `mmb::Family`, with the peaks of `harness::peaks`.
pub(crate) fn peaks_tile(input: &inputs::PeaksTile) -> bool {
    peaks_tile!(Family, peaks, node, Location::new(input.leaves))
}

/// **The children of a node of production's MMB halve its leaves.** (Safety.) What the law
/// `children_halve` of the MMR says holds for `mmb::Family`.
pub(crate) fn children_halve(input: &inputs::ChildrenHalve) -> bool {
    children_halve!(Family, node, Location::new(input.start), input.height)
}

/// **Different nodes of production's MMB have different positions.** (Safety.) What the law
/// `nodes_differ` of the MMR says holds for `mmb::Family`.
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
