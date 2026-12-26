//! Which positions and heights the claims are about.

use super::super::super::Family;
use crate::merkle::{Family as _, Location, Position};

/// Whether `position` follows the leaf that is appended `2^(height - 1) - 1` leaves after the last one
/// of `2^height` leaves that start at a multiple of `2^height`.
pub(crate) fn splits(position: Position<Family>, height: u32) -> bool {
    if height == 0 || height > 62 || *position == 0 || *position > 1 << 63 {
        return false;
    }
    match Family::position_to_location(Position::new(*position - 1)) {
        Some(birth) => {
            let birth = *birth + 2;
            let delay = 3u64 << (height - 1);
            birth >= delay && (birth - delay) % (1u64 << height) == 0
        }
        None => false,
    }
}

/// The position of the node with `2^height` leaves, the first at `start`: a parent follows the leaf that
/// is appended `2^(height - 1) - 1` leaves after its last one. `None` if `start` is not a multiple of
/// `2^height` or no valid MMB has that leaf.
pub(crate) fn node(start: Location<Family>, height: u32) -> Option<Position<Family>> {
    if height == 0 {
        if *start >= *Family::MAX_LEAVES {
            return None;
        }
        return Some(Family::location_to_position(start));
    }
    if height > 62 || *start >= *Family::MAX_LEAVES || *start % (1u64 << height) != 0 {
        return None;
    }
    let birth = *start + ((3u64 << (height - 1)) - 2);
    if birth >= *Family::MAX_LEAVES {
        return None;
    }
    let leaf = Family::location_to_position(Location::new(birth));
    Some(Position::new(*leaf + 1))
}
