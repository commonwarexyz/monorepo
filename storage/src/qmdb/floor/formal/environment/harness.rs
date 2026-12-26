//! Drives production's [`Walk`] as a batch does, for the claim in [`super::super::claims`]. The
//! claim holds for every list of active updates and every stop point, so this needs little review.

use super::super::super::Walk;
use crate::merkle::{Family, Location};

/// The walk and the number of active updates it decided after a driver ran it over `active`, the
/// locations of the active updates in ascending order, as `any`'s batch does: reach each in
/// turn while entries remain, stop when a policy stops at the update with index `stop` or when
/// `reach` returns `false`, decide the rest, and exhaust the walk when no active update remains
/// below its end.
pub(crate) fn drive<F: Family>(
    floor: u64,
    tip: u64,
    entries: usize,
    skips: u64,
    active: &[u64],
    stop: usize,
) -> (Walk<F>, usize) {
    let mut walk = Walk::new(Location::new(floor), Location::new(tip), entries, skips);
    let mut decided = 0;
    while walk.entries > 0 {
        if decided >= active.len() || active[decided] >= *walk.end {
            walk.exhaust();
            return (walk, decided);
        }
        if !walk.reach(Location::new(active[decided])) || decided == stop {
            return (walk, decided);
        }
        walk.decide();
        decided += 1;
    }
    (walk, decided)
}
