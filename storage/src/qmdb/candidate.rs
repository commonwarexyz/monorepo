//! Batch reads keep one candidate per log position. A position belongs to one full key,
//! even when several requests select its translated bucket.

use super::operation::Key;
use core::{borrow::Borrow, slice};

/// Group size for scans and batches consisting entirely of shared positions.
pub(super) const READ_WIDTH: usize = 32;

/// A valid input slot is strictly below the length of its slice. A shared
/// position can match any slot with the decoded key.
const SHARED: usize = usize::MAX;

#[derive(Clone, Copy)]
pub(super) struct Candidate {
    pub(super) position: u64,
    slot: usize,
}

impl Borrow<u64> for Candidate {
    fn borrow(&self) -> &u64 {
        &self.position
    }
}

impl Candidate {
    pub(super) const fn new(slot: usize, position: u64) -> Self {
        Self { position, slot }
    }

    pub(super) const fn shared(position: u64) -> Self {
        Self::new(SHARED, position)
    }

    /// Compact before growing. After compaction at least half the buffer is free.
    pub(super) fn push(candidates: &mut Vec<Self>, slot: usize, position: u64) {
        if candidates.len() == candidates.capacity() {
            Self::compact(candidates);
            candidates.reserve(candidates.len());
        }
        candidates.push(Self::new(slot, position));
    }

    /// Keep the direct slot for an unshared position. A shared position needs the
    /// decoded key to find all matching requests.
    pub(super) fn compact(candidates: &mut Vec<Self>) {
        candidates.sort_unstable_by_key(|c| c.position);
        candidates.dedup_by(|current, kept| {
            if current.position != kept.position {
                return false;
            }
            kept.slot = SHARED;
            true
        });
    }

    pub(super) const fn offset(self, base: usize) -> Self {
        if self.slot == SHARED {
            self
        } else {
            Self::new(base + self.slot, self.position)
        }
    }

    /// Keep ordinary requests together. If every position is shared, even a
    /// long list of requests can name just one crowded bucket.
    pub(super) fn chunks(candidates: &[Self], requests: usize) -> slice::Chunks<'_, Self> {
        let width = if candidates.iter().all(|c| c.slot == SHARED) {
            READ_WIDTH
        } else {
            requests.max(READ_WIDTH)
        };
        candidates.chunks(width)
    }

    /// Index requests by full key only when a position has multiple candidates.
    ///
    /// ```text
    /// slots     0 1 2 3        sorted slots   1 3 0 2
    /// keys      b a b a        key b             [0 2]
    /// ```
    pub(super) fn slots<'a, K: Key>(
        &'a self,
        keys: &[impl Borrow<K>],
        order: &'a mut Option<Vec<usize>>,
        key: &K,
    ) -> &'a [usize] {
        if self.slot != SHARED {
            return if keys[self.slot].borrow() == key {
                slice::from_ref(&self.slot)
            } else {
                &[]
            };
        }

        let order = order.get_or_insert_with(|| {
            let mut order: Vec<_> = (0..keys.len()).collect();
            order.sort_unstable_by(|&a, &b| keys[a].borrow().cmp(keys[b].borrow()));
            order
        });
        let start = order.partition_point(|&i| keys[i].borrow() < key);
        let rest = &order[start..];
        &rest[..rest.partition_point(|&i| keys[i].borrow() == key)]
    }
}

/// A shard can already have filled some slots. Move the data into the last unresolved one.
pub(super) fn fill<D: Clone, T>(
    slots: &[usize],
    results: &mut [Option<T>],
    data: D,
    map: impl Fn(D) -> T,
) {
    let mut pending = None;
    for &slot in slots {
        if results[slot].is_some() {
            continue;
        }
        if let Some(prev) = pending.replace(slot) {
            results[prev] = Some(map(data.clone()));
        }
    }
    if let Some(last) = pending {
        results[last] = Some(map(data));
    }
}
