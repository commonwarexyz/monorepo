//! The arithmetic of a floor walk, in plain Rust over `u64` locations.
//!
//! [`super`] documents the walk. This file has no dependencies, so `verification/qmdb` compiles
//! it unchanged and proves in Lean that the floor it reaches never passes an active update the
//! walk did not decide.

/// A floor walk's position and remaining limits. The floor it reaches depends only on which
/// locations hold active updates, not on how they were read.
pub(crate) struct Walk {
    /// Every location below it is inactive or decided.
    pub(crate) floor: u64,
    /// The walk reads and decides nothing at or past it.
    pub(crate) end: u64,
    /// Active updates left to decide.
    pub(crate) entries: usize,
    /// Inactive locations left to pass.
    skips: u64,
}

impl Walk {
    /// Start a walk at `floor` that ends at `tip` or where `skips` and `entries` run out,
    /// whichever comes first.
    pub(crate) const fn new(floor: u64, tip: u64, entries: usize, skips: u64) -> Self {
        let reach = floor.saturating_add(skips).saturating_add(entries as u64);
        Self {
            floor,
            end: if reach < tip { reach } else { tip },
            entries,
            skips,
        }
    }

    /// Move the floor to the active update at `loc`, spending the inactive gap in skips. When the
    /// gap exceeds the remaining skips, the floor advances by them instead and the walk ends.
    pub(crate) const fn reach(&mut self, loc: u64) -> bool {
        let gap = loc - self.floor;
        if gap > self.skips {
            self.floor += self.skips;
            self.skips = 0;
            return false;
        }
        self.skips -= gap;
        self.floor = loc;
        true
    }

    /// Spend an entry on the update at the floor and move the floor past it.
    pub(crate) const fn decide(&mut self) {
        self.entries -= 1;
        self.floor += 1;
    }

    /// The number of leading `candidates`, the ascending locations of active updates, that the
    /// walk's remaining entries and skips let it reach. A policy may stop the walk before it
    /// decides them all.
    pub(crate) fn reachable(&self, candidates: &[u64]) -> usize {
        let (mut floor, mut skips) = (self.floor, self.skips);
        let mut count = 0;
        while count < candidates.len() && count < self.entries {
            let loc = candidates[count];
            let gap = loc - floor;
            if gap > skips {
                return count;
            }
            skips -= gap;
            floor = loc + 1;
            count += 1;
        }
        count
    }

    /// No active update remains below `end`: the floor moves there if the remaining skips reach
    /// it, and by them otherwise.
    pub(crate) const fn exhaust(&mut self) {
        let window = self.end - self.floor;
        let gap = if window < self.skips {
            window
        } else {
            self.skips
        };
        self.floor += gap;
        self.skips -= gap;
    }
}
