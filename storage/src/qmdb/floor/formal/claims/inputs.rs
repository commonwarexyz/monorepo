//! What the claim quantifies over.

use alloc::vec::Vec;

/// A walk from `floor` toward `tip` with the limits `entries` and `skips`, driven over the
/// active updates `active` until a policy stops at the update with index `stop`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Debug))]
pub struct WalkKeepsFloor {
    /// The floor the walk starts from.
    pub floor: u64,
    /// The tip, past which the walk never moves the floor.
    pub tip: u64,
    /// How many active updates the walk may decide.
    pub entries: usize,
    /// How many inactive locations the walk may pass.
    pub skips: u64,
    /// The locations of the active updates.
    pub active: Vec<u64>,
    /// The index of the update at which a policy stops.
    pub stop: usize,
}
