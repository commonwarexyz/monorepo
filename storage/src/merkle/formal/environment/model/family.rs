//! What the claims assume of a Merkle family: the assumptions of [`AssumedFamily`].
//!
//! The functions of a [`Family`] panic outside their domain, such as `children` on a leaf, so that they
//! return on every input would be a false assumption. The assumptions say on which inputs they return, that
//! the peaks tile the leaves and that no two nodes share a position.
//! The claims of `mmr::formal` and `mmb::formal` say that production's MMR and MMB meet them. Aeneas can not
//! translate the implementations of `Family`, whose `nodes_to_pin` returns a type that mentions itself, so
//! these claims call production's functions one by one: the macros state each assumption once for all.

use crate::merkle::{Family, Location, MAX_PINNED_NODES, Position};

/// For every valid leaf count, `location_to_position` gives a size at which `peaks` yields its peaks
/// without a panic, and the one at `index` is a leaf or splits.
macro_rules! peaks_split {
    ($family:ty, $peaks:expr, $splits:expr, $leaves:expr, $index:expr) => {{
        let leaves: $crate::merkle::Location<$family> = $leaves;
        if *leaves > *<$family as $crate::merkle::Family>::MAX_LEAVES {
            return true;
        }
        let size = <$family as $crate::merkle::Family>::location_to_position(leaves);
        match $crate::merkle::formal::environment::model::family::nth($peaks(size), $index) {
            Some((position, height)) => height == 0 || $splits(position, height),
            None => true,
        }
    }};
}

/// `children` returns on a node that splits, and gives it two leaves or two nodes that split.
macro_rules! children_split {
    ($family:ty, $splits:expr, $position:expr, $height:expr) => {{
        let position: $crate::merkle::Position<$family> = $position;
        let height: u32 = $height;
        if height == 0 || !$splits(position, height) {
            return true;
        }
        let (left, right) = <$family as $crate::merkle::Family>::children(position, height);
        height == 1 || ($splits(left, height - 1) && $splits(right, height - 1))
    }};
}

/// For every valid leaf count, the `peaks` are the nodes of perfect trees that follow one another
/// from the first leaf to the last, and there are at most `MAX_PINNED_NODES`.
macro_rules! peaks_tile {
    ($family:ty, $peaks:expr, $node:expr, $leaves:expr) => {{
        let leaves: $crate::merkle::Location<$family> = $leaves;
        if *leaves > *<$family as $crate::merkle::Family>::MAX_LEAVES {
            return true;
        }
        let size = <$family as $crate::merkle::Family>::location_to_position(leaves);
        let end = |start: u64, peak: ($crate::merkle::Position<$family>, u32)| {
            let (position, height) = peak;
            if height >= u64::BITS {
                return None;
            }
            match $node($crate::merkle::Location::new(start), height) {
                Some(node) if *node == *position => start.checked_add(1u64 << height),
                _ => None,
            }
        };
        $crate::merkle::formal::environment::model::family::tiles($peaks(size), end, *leaves)
    }};
}

/// `children` returns the nodes of the two halves of a node's leaves.
macro_rules! children_halve {
    ($family:ty, $node:expr, $start:expr, $height:expr) => {{
        let start: $crate::merkle::Location<$family> = $start;
        let height: u32 = $height;
        if height == 0 {
            return true;
        }
        let Some(position) = $node(start, height) else {
            return true;
        };
        let (left, right) = <$family as $crate::merkle::Family>::children(position, height);
        let middle = $crate::merkle::Location::new(*start + (1u64 << (height - 1)));
        match ($node(start, height - 1), $node(middle, height - 1)) {
            (Some(l), Some(r)) => *l == *left && *r == *right,
            _ => false,
        }
    }};
}

/// Two nodes with one position have the same leaves.
macro_rules! nodes_differ {
    ($family:ty, $node:expr, $a:expr, $height_a:expr, $b:expr, $height_b:expr) => {{
        let (a, b): (
            $crate::merkle::Location<$family>,
            $crate::merkle::Location<$family>,
        ) = ($a, $b);
        let (height_a, height_b): (u32, u32) = ($height_a, $height_b);
        match ($node(a, height_a), $node(b, height_b)) {
            (Some(p), Some(q)) => *p != *q || (*a == *b && height_a == height_b),
            _ => true,
        }
    }};
}
pub(crate) use children_halve;
pub(crate) use children_split;
pub(crate) use nodes_differ;
pub(crate) use peaks_split;
pub(crate) use peaks_tile;

/// A [`Family`] with the domain of its functions. The claims assume of an implementation only that
/// its provided methods return `true` on every input, and that its constants have a value.
pub trait AssumedFamily: Family {
    /// Whether the node at `position` with `height` has children that [`Family::children`] finds.
    fn splits(position: Position<Self>, height: u32) -> bool;

    /// The position of the node with `2^height` leaves, the first at location `start`, or `None` if no
    /// valid structure has it.
    fn node(start: Location<Self>, height: u32) -> Option<Position<Self>>;

    /// The assumption that the functions return at every leaf count and peak.
    fn peaks_split(leaves: Location<Self>, index: usize) -> bool {
        peaks_split!(Self, Self::peaks, Self::splits, leaves, index)
    }

    /// The assumption that they return on every node.
    fn children_split(position: Position<Self>, height: u32) -> bool {
        children_split!(Self, Self::splits, position, height)
    }

    /// The assumption that the peaks tile the leaves.
    fn peaks_tile(leaves: Location<Self>) -> bool {
        peaks_tile!(Self, Self::peaks, Self::node, leaves)
    }

    /// The assumption that children halve the leaves of their parent.
    fn children_halve(start: Location<Self>, height: u32) -> bool {
        children_halve!(Self, Self::node, start, height)
    }

    /// The assumption that different nodes have different positions.
    fn nodes_differ(a: Location<Self>, height_a: u32, b: Location<Self>, height_b: u32) -> bool {
        nodes_differ!(Self, Self::node, a, height_a, b, height_b)
    }
}

/// The item of `items` at `index`.
pub(crate) fn nth<I: Iterator>(mut items: I, mut index: usize) -> Option<I::Item> {
    while index > 0 {
        if items.next().is_none() {
            return None;
        }
        index -= 1;
    }
    items.next()
}

/// Whether `items` holds at most `MAX_PINNED_NODES` items that lead from 0 to `leaves`, where `end`
/// gives where an item that starts at a location ends, or `None` if the item does not start there.
pub(crate) fn tiles<I: Iterator>(
    items: I,
    end: impl Fn(u64, I::Item) -> Option<u64>,
    leaves: u64,
) -> bool {
    let mut start = 0;
    let mut room = MAX_PINNED_NODES;
    for item in items {
        if room == 0 {
            return false;
        }
        room -= 1;
        match end(start, item) {
            Some(next) => start = next,
            None => return false,
        }
    }
    start == leaves
}
