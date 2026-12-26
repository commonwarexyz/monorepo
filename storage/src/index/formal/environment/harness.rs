//! Runs production's `Cursor` and `Values` on one chain for the claims in
//! [`super::super::claims`]: a map entry that holds one translated key's inline value, and the
//! loops that drive the cursor and iterator on production's overflow map. The loops call them
//! through the public traits that callers of `Unordered::get` and `Unordered::get_mut` use:
//! `index::Cursor` for the cursor and `Iterator` for the values. Dropping the cursor writes its
//! changes back, as in production. The claims hold for every chain and every number of steps, so
//! this needs little review.

use super::super::{
    super::{
        Cursor as IndexCursor,
        storage::{Cursor, IndexEntry, Overflow, Values},
    },
    claims::inputs::Chain,
};
use alloc::vec::Vec;
use commonware_runtime::telemetry::metrics::{Counter, Gauge};
use core::hash::BuildHasher;

/// The metrics a cursor updates.
pub struct Metrics {
    /// The number of translated keys.
    pub keys: Gauge,
    /// The number of values.
    pub items: Gauge,
    /// The number of values removed.
    pub pruned: Counter,
}

/// An index entry that owns its inline value, for one translated key.
pub(crate) struct Slot {
    key: u64,
    value: u64,
}

impl IndexEntry<u64> for Slot {
    type Key = u64;

    fn key(&self) -> &u64 {
        &self.key
    }

    fn get_mut(&mut self) -> &mut u64 {
        &mut self.value
    }

    fn remove(self) {}
}

/// The overflow map of an index in which only the key of `chain` has overflow values, if any:
/// production stores only chains that are not empty.
pub(crate) fn overflow<S: BuildHasher + Default>(chain: &Chain) -> Overflow<u64, u64, S> {
    let mut overflow = Overflow::with_hasher(S::default());
    if chain.chain.len() != 0 {
        overflow.insert(chain.key, chain.chain.clone());
    }
    overflow
}

/// The entry of `chain` in the index's map.
const fn slot(chain: &Chain) -> Slot {
    Slot {
        key: chain.key,
        value: chain.head,
    }
}

/// The inline value that a cursor on `entry` leaves in the index, or `None` if it removes the
/// entry.
const fn left(removes_entry: bool, entry: &Option<Slot>) -> Option<u64> {
    match entry {
        Some(entry) if !removes_entry => Some(entry.value),
        _ => None,
    }
}

/// The values a [`Cursor`] visits on `chain`, from its first `next()` until it returns `None`,
/// followed by the inline value the cursor leaves.
pub(crate) fn visit<S: BuildHasher + Default + Send + Sync>(
    metrics: &Metrics,
    chain: &Chain,
) -> Vec<u64> {
    let mut overflow = overflow::<S>(chain);
    let mut seen = Vec::new();
    let mut cursor = Cursor::new(
        slot(chain),
        &mut overflow,
        &metrics.keys,
        &metrics.items,
        &metrics.pruned,
    );
    while let Some(value) = IndexCursor::next(&mut cursor) {
        seen.push(*value);
    }
    if let Some(value) = left(cursor.removes_entry(), cursor.entry()) {
        seen.push(value);
    }
    seen
}

/// The values [`Values`] yields for `key` whose inline value is `head`, until it returns `None`.
pub(crate) fn values<S: BuildHasher>(
    head: Option<&u64>,
    overflow: &Overflow<u64, u64, S>,
    key: u64,
) -> Vec<u64> {
    let mut seen = Vec::new();
    let mut values = Values::new(head, overflow, key);
    while let Some(value) = Iterator::next(&mut values) {
        seen.push(*value);
    }
    seen
}

/// The chain a [`Cursor`] on `chain` leaves after `next()` returns a value `steps` times,
/// `update(new)` replaces the last of them and the cursor is dropped: its inline value, if the
/// entry remains, and the index's overflow values. `steps` must be at least one and at most the
/// number of values, or `update` panics.
pub(crate) fn updated<S: BuildHasher + Default + Send + Sync>(
    metrics: &Metrics,
    chain: &Chain,
    steps: usize,
    new: u64,
) -> (Option<u64>, Overflow<u64, u64, S>) {
    let mut overflow = overflow::<S>(chain);
    let written = {
        let mut cursor = Cursor::new(
            slot(chain),
            &mut overflow,
            &metrics.keys,
            &metrics.items,
            &metrics.pruned,
        );
        let mut stepped = 0;
        while stepped < steps {
            match IndexCursor::next(&mut cursor) {
                Some(_) => stepped += 1,
                None => stepped = steps,
            }
        }
        IndexCursor::update(&mut cursor, new);
        left(cursor.removes_entry(), cursor.entry())
    };
    (written, overflow)
}

/// The chain a [`Cursor`] on `chain` leaves after `steps` calls of `next()`, `insert(new)` and the drop of
/// the cursor: its inline value, if the entry remains, and the index's overflow values. `steps` must
/// be at least one, or `insert` panics.
pub(crate) fn inserted<S: BuildHasher + Default + Send + Sync>(
    metrics: &Metrics,
    chain: &Chain,
    steps: usize,
    new: u64,
) -> (Option<u64>, Overflow<u64, u64, S>) {
    let mut overflow = overflow::<S>(chain);
    let written = {
        let mut cursor = Cursor::new(
            slot(chain),
            &mut overflow,
            &metrics.keys,
            &metrics.items,
            &metrics.pruned,
        );
        let mut stepped = 0;
        while stepped < steps {
            match IndexCursor::next(&mut cursor) {
                Some(_) => stepped += 1,
                None => stepped = steps,
            }
        }
        IndexCursor::insert(&mut cursor, new);
        left(cursor.removes_entry(), cursor.entry())
    };
    (written, overflow)
}

/// The chain a [`Cursor`] on `chain` leaves after `next()` returns a value `steps` times, `delete()`
/// removes the last of them and the cursor is dropped: its inline value, if the entry remains, and
/// the index's overflow values. `steps` must be at least one and at most the number of values, or
/// `delete` panics.
pub(crate) fn deleted<S: BuildHasher + Default + Send + Sync>(
    metrics: &Metrics,
    chain: &Chain,
    steps: usize,
) -> (Option<u64>, Overflow<u64, u64, S>) {
    let mut overflow = overflow::<S>(chain);
    let written = {
        let mut cursor = Cursor::new(
            slot(chain),
            &mut overflow,
            &metrics.keys,
            &metrics.items,
            &metrics.pruned,
        );
        let mut stepped = 0;
        while stepped < steps {
            match IndexCursor::next(&mut cursor) {
                Some(_) => stepped += 1,
                None => stepped = steps,
            }
        }
        IndexCursor::delete(&mut cursor);
        left(cursor.removes_entry(), cursor.entry())
    };
    (written, overflow)
}
