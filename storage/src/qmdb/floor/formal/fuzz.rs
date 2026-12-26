//! Runs the claim under a fuzzer, on production's `Walk`.

use super::claims::{self, inputs};
use alloc::vec::Vec;

/// A claim about the floor walk and the input it runs on.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug)]
pub enum Claim {
    /// The input of `walk_keeps_floor`.
    WalkKeepsFloor(inputs::WalkKeepsFloor),
}

/// Whether `claim` holds on its input and on the honest walk built from it by `honest`.
pub fn check(claim: &Claim) -> bool {
    match claim {
        Claim::WalkKeepsFloor(input) => {
            claims::walk_keeps_floor::<crate::mmr::Family>(input)
                && claims::walk_keeps_floor::<crate::mmr::Family>(&honest(input))
        }
    }
}

/// The walk of `input` with its hypotheses made to hold, as every batch's walk satisfies them:
/// the floor at or below the tip, and the active updates ascending, at or above the floor and
/// close enough to it that the walk reaches some of them.
pub fn honest(input: &inputs::WalkKeepsFloor) -> inputs::WalkKeepsFloor {
    let floor = input.floor.min(input.tip);
    let tip = input.floor.max(input.tip);
    let mut active: Vec<u64> = input
        .active
        .iter()
        .map(|offset| floor.saturating_add(offset % 256))
        .collect();
    active.sort_unstable();
    active.dedup();
    inputs::WalkKeepsFloor {
        floor,
        tip,
        entries: input.entries,
        skips: input.skips,
        active,
        stop: input.stop,
    }
}
