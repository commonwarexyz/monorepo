//! Ordinary batches keep the request slots for each position. On overflow,
//! retain each position once and look up the slots by the decoded key.

use super::operation::Key;
use crate::journal::{self, contiguous::Contiguous};
use ahash::{AHashMap, AHashSet};
use core::borrow::Borrow;

/// Read group size for deferred batches and batches where every position is shared.
pub(super) const READ_WIDTH: usize = 32;

/// A position and the request that selected it, stored as `(slot, position)`.
pub(super) type Candidate = (usize, u64);

/// Leave room for collisions and at least one group of journal reads.
pub(super) fn limit(keys: usize) -> usize {
    keys.saturating_mul(2).max(READ_WIDTH)
}

/// Whether two `(key index, position)` candidates share a position.
pub(super) const fn same_position(a: &Candidate, b: &Candidate) -> bool {
    a.1 == b.1
}

/// Keep the slots for each position together in the order of the journal reads.
///
/// ```text
/// positions       3        7    | 12
/// slots           0  2     1    |  3
///                              read boundary
/// ```
pub(super) struct Reads {
    candidates: Vec<Candidate>,
    positions: Vec<u64>,
    width: usize,
}

impl Reads {
    pub(super) fn new(mut candidates: Vec<Candidate>, requests: usize) -> Self {
        // The journal needs each position once, even for repeated keys.
        candidates.sort_unstable_by_key(|c| c.1);
        let mut positions = Vec::with_capacity(candidates.len());
        positions.extend(candidates.chunk_by(same_position).map(|group| group[0].1));

        // When every position is shared, even a large batch may ask for
        // only one key in a crowded bucket.
        let shared = positions.len() <= candidates.len() / 2
            && candidates
                .chunk_by(same_position)
                .all(|group| group.len() > 1);
        let width = if shared {
            READ_WIDTH
        } else {
            requests.max(READ_WIDTH)
        };
        Self {
            candidates,
            positions,
            width,
        }
    }

    /// A read ends after the last slot for its final position.
    pub(super) fn chunks(&self) -> impl Iterator<Item = (&[u64], &[Candidate])> {
        let mut remaining = self.candidates.as_slice();
        self.positions.chunks(self.width).map(move |chunk| {
            let last = *chunk.last().expect("slice chunks are nonempty");
            let end = remaining.partition_point(|&(_, pos)| pos <= last);
            let (slots, tail) = remaining.split_at(end);
            remaining = tail;
            (chunk, slots)
        })
    }
}

/// Remember the first position of each probe so a repeated bucket can stop early.
/// A live position belongs to exactly one bucket.
#[derive(Default)]
pub(super) struct Buckets {
    first: AHashSet<u64>,
    pub(super) positions: Vec<u64>,
}

impl Buckets {
    pub(super) fn gather(&mut self, mut bucket: impl Iterator<Item = u64>) {
        // Skip an already collected bucket.
        let Some(first) = bucket.next() else { return };
        if !self.first.insert(first) {
            return;
        }

        // A different iteration order can put a known position later in the
        // bucket. In that case discard the prefix collected on this visit.
        let start = self.positions.len();
        self.positions.push(first);
        if start == 0 {
            self.positions.extend(bucket);
            return;
        }
        for pos in bucket {
            if self.first.contains(&pos) {
                self.positions.truncate(start);
                return;
            }
            self.positions.push(pos);
        }
    }
}

/// Link requests by full key. Each decoded operation moves into its last
/// unfilled slot after the other matches take a clone.
///
/// ```text
/// slot     0 1 2 3
/// key      b a b a
/// heads    a -> 3 -> 1
///          b -> 2 -> 0
/// ```
pub(super) async fn read_crowded<R: Contiguous, K: Key, T: Send>(
    reader: &R,
    keys: &[impl Borrow<K>],
    mut positions: Vec<u64>,
    results: &mut [Option<T>],
    key: impl Fn(&R::Item) -> &K,
    map: impl Fn(R::Item, u64) -> T,
) -> Result<(), journal::Error>
where
    R::Item: Clone,
{
    // Share the full-key index across journal reads.
    let mut heads = AHashMap::with_capacity(keys.len());
    let previous: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(slot, k)| heads.insert(k.borrow(), slot))
        .collect();
    positions.sort_unstable();
    positions.dedup();

    // A cache hit on another shard may already have filled a slot.
    let mut accept = |op: R::Item, pos: u64| {
        let mut slot = match keys {
            [only] => (key(&op) == only.borrow()).then_some(0),
            _ => heads.get(key(&op)).copied(),
        };
        let mut last = None;
        while let Some(i) = slot {
            if results[i].is_none()
                && let Some(prev) = last.replace(i)
            {
                results[prev] = Some(map(op.clone(), pos));
            }
            slot = previous[i];
        }
        if let Some(i) = last {
            results[i] = Some(map(op, pos));
        }
    };

    // Resolve cache hits in place. Only the remaining positions need I/O.
    let mut misses = Vec::new();
    for chunk in positions.chunks(READ_WIDTH) {
        let served = reader.try_read_many_sync(chunk);
        assert_eq!(served.len(), chunk.len(), "one cache result per position");
        for (op, &pos) in served.into_iter().zip(chunk) {
            match op {
                Some(op) => accept(op, pos),
                None => misses.push(pos),
            }
        }
    }

    // Even a position whose key has been filled still needs validation.
    for chunk in misses.chunks(READ_WIDTH) {
        let ops = reader.read_many(chunk).await?;
        assert_eq!(ops.len(), chunk.len(), "one operation per position");
        for (op, &pos) in ops.into_iter().zip(chunk) {
            accept(op, pos);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_buckets_can_change_iteration_order() {
        // The second visit reaches a known position only at the end.
        let mut buckets = Buckets::default();
        for bucket in [[1, 2, 3], [4, 5, 6], [2, 3, 1], [5, 6, 4]] {
            buckets.gather(bucket.into_iter());
        }
        assert_eq!(buckets.positions, [1, 2, 3, 4, 5, 6]);
    }
}
