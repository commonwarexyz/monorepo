//! Which positions and heights the claims are about.

use super::super::super::Family;
use crate::merkle::{Family as _, Location, Position};

/// Whether `position` can be the last of the `2^(height + 1) - 1` nodes of a perfect tree.
pub(crate) fn splits(position: Position<Family>, height: u32) -> bool {
    height != 0 && height < 63 && *position >= (2u64 << height) - 2
}

/// The position of the node with `2^height` leaves, the first at `start`: the node is appended `height`
/// nodes after its last leaf. `None` if `start` is not a multiple of `2^height` or the leaves are not
/// those of a valid MMR.
pub(crate) fn node(start: Location<Family>, height: u32) -> Option<Position<Family>> {
    if height > 62 {
        return None;
    }
    let width = 1u64 << height;
    if *start % width != 0 || *start > *Family::MAX_LEAVES - width {
        return None;
    }
    let last = Family::location_to_position(Location::new(*start + (width - 1)));
    Some(Position::new(*last + height as u64))
}
