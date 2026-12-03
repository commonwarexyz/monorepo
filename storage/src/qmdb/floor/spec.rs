//! What production's floor walk guarantees, stated in Rust and proved in Lean.
//!
//! [`claims::floor_walk`] states the floor invariant about [`Walk`] (`walk.rs`), driven as
//! `any`'s batch drives it. `verification/qmdb` compiles this module and `walk.rs` unchanged,
//! extracts them to Lean with Aeneas and proves that every function of [`claims`] returns `true`
//! on every input. An auditor reads only Rust: this file, [`claims`] and `walk.rs`. The code
//! uses index loops and explicit matches, which Aeneas translates without hand-written models.

#[path = "spec/claims.rs"]
pub(crate) mod claims;

use super::Walk;

/// Whether `locations` ascend strictly and lie in `floor..tip`.
pub(crate) fn ascending_within(locations: &[u64], floor: u64, tip: u64) -> bool {
    let mut i = 0;
    while i < locations.len() {
        if locations[i] < floor || locations[i] >= tip {
            return false;
        }
        if i > 0 && locations[i - 1] >= locations[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether every location of `locations` from index `from` on lies at or above `floor`.
pub(crate) fn at_or_above(locations: &[u64], from: usize, floor: u64) -> bool {
    let mut i = from;
    while i < locations.len() {
        if locations[i] < floor {
            return false;
        }
        i += 1;
    }
    true
}

/// Runs production's floor walk as `any`'s batch drives it, over `active`, the ascending
/// locations of the active updates at or above the inherited floor and below the tip, when the
/// policy stops at `active[i]` exactly if `stops[i]`. Returns how many leading updates the walk
/// decided: each was rewritten at the tip or deleted.
pub(crate) fn drive(walk: &mut Walk, active: &[u64], stops: &[bool]) -> usize {
    let mut i = 0;
    let mut walking = !active.is_empty();
    while walking && walk.entries > 0 {
        if i == active.len() || active[i] >= walk.end {
            // No active update is left below the end of the walk's window.
            walk.exhaust();
            walking = false;
        } else if !walk.reach(active[i]) || stops[i] {
            walking = false;
        } else {
            walk.decide();
            i += 1;
        }
    }
    i
}
