//! Runs the claim on production's [`Walk`](super::super::Walk).

use super::claims::{self, inputs::WalkKeepsFloor};
use alloc::vec::Vec;

/// The floor-walk claim that Lean proves holds on every small walk: every floor, tip, limit, stop
/// point and set of active updates within a window of six locations, and the saturating limits.
#[test]
fn floor_walk_claim_holds_on_small_walks() {
    for floor in [0, 1, 2, u64::MAX - 5] {
        for tip in floor..floor.saturating_add(6) {
            for mask in 0u32..64 {
                let active: Vec<u64> = (0..6)
                    .filter(|bit| mask & (1 << bit) != 0)
                    .map(|bit| floor + bit)
                    .collect();
                for entries in [0, 1, 2, 3, usize::MAX] {
                    for skips in [0, 1, 2, u64::MAX] {
                        for stop in [0, 1, 2, usize::MAX] {
                            assert!(claims::walk_keeps_floor::<crate::mmr::Family>(
                                &WalkKeepsFloor {
                                    floor,
                                    tip,
                                    entries,
                                    skips,
                                    active: active.clone(),
                                    stop,
                                }
                            ));
                        }
                    }
                }
            }
        }
    }
}
