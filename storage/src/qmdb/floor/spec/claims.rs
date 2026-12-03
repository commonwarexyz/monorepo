//! The claims about the floor walk. Every function here returns `true` on every input; Lean
//! proves it for each function of this module, and fails if one is missing.

use super::{Walk, ascending_within, at_or_above, drive};

/// **Floor invariant.** A batch walks the floor from `floor` toward `tip` with the limits its
/// policy sets. When `active` holds the ascending locations of the active updates in
/// `floor..tip`, and the policy stops at `active[i]` exactly if `stops[i]`, the walk does not
/// overflow and the floor it reaches lies in `floor..=tip` and at or below every active update
/// the walk did not decide. The walk rewrites each update it decides at the tip or deletes its
/// key, so no active update lies below the new floor.
pub(crate) fn floor_walk(
    floor: u64,
    tip: u64,
    entries: usize,
    skips: u64,
    active: &[u64],
    stops: &[bool],
) -> bool {
    if floor > tip || !ascending_within(active, floor, tip) || stops.len() != active.len() {
        return true;
    }
    let mut walk = Walk::new(floor, tip, entries, skips);
    let decided = drive(&mut walk, active, stops);
    walk.floor >= floor && walk.floor <= tip && at_or_above(active, decided, walk.floor)
}
