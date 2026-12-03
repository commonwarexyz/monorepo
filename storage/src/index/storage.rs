//! Shared structures and functionality for [crate::index] types.

pub(super) use super::chain::IndexEntry;
use super::chain::{self, OverflowMap, Tally};
use crate::index::Cursor as CursorTrait;
use commonware_runtime::telemetry::metrics::{Counter, Gauge};
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash},
};

/// Maps a translated key to the values that conflict with the value stored inline in the index's
/// map, stored oldest first.
///
/// In the common case (no collisions), a translated key maps to exactly one value, which is stored
/// directly in the index's map. Storing conflicting values out-of-line keeps map entries as small
/// as possible: a per-entry chain pointer or [Vec] would add 8+ bytes to every entry to support
/// collisions that are rare for well-distributed translated keys.
///
/// The logical chain of values for a key is the inline map value followed by the overflow values
/// in reverse order (newest first).
pub type Overflow<K, V, S> = HashMap<K, Vec<V>, S>;

/// Adds a value displaced from a key's inline slot to that key's overflow chain.
///
/// Collisions are rare for well-distributed translated keys, so this is kept out of line to
/// keep the hot (vacant or collision-free) insert path small.
#[cold]
#[inline(never)]
pub(super) fn push_displaced<K: Hash + Eq, V, S: BuildHasher>(
    overflow: &mut Overflow<K, V, S>,
    key: K,
    old: V,
) {
    overflow.entry(key).or_default().push(old);
}


impl<K: Hash + Eq, V, S: BuildHasher> OverflowMap<K, V> for Overflow<K, V, S> {
    #[inline]
    fn is_empty(&self) -> bool {
        Self::is_empty(self)
    }

    #[inline]
    fn take(&mut self, key: &K) -> Vec<V> {
        self.remove(key).unwrap_or_default()
    }

    #[inline]
    fn put(&mut self, key: K, chain: Vec<V>) {
        self.insert(key, chain);
    }

    #[inline]
    fn chain(&self, key: &K) -> &[V] {
        self.get(key).map_or(&[][..], Vec::as_slice)
    }
}

/// The index metrics a [Cursor] updates.
#[derive(Clone, Copy)]
pub struct Metrics<'a> {
    keys: &'a Gauge,
    items: &'a Gauge,
    pruned: &'a Counter,
}

impl Tally for Metrics<'_> {
    #[inline]
    fn item_added(&self) {
        self.items.inc();
    }

    #[inline]
    fn item_removed(&self) {
        self.pruned.inc();
        self.items.dec();
    }

    #[inline]
    fn key_removed(&self) {
        self.keys.dec();
    }
}

/// A cursor that traverses and mutates the chain of values associated with a translated key; see
/// [`chain::Cursor`]. Dropping it writes its changes back to the index.
pub type Cursor<'a, K, V, E, S> = chain::Cursor<'a, V, E, Overflow<K, V, S>, Metrics<'a>>;

/// Creates a [Cursor] from an occupied index entry.
#[inline]
pub(super) const fn cursor<'a, K: Hash + Eq + Copy, V: Send + Sync, E, S: BuildHasher>(
    entry: E,
    overflow: &'a mut Overflow<K, V, S>,
    keys: &'a Gauge,
    items: &'a Gauge,
    pruned: &'a Counter,
) -> Cursor<'a, K, V, E, S>
where
    E: IndexEntry<V, Key = K>,
{
    chain::Cursor::new(
        entry,
        overflow,
        Metrics {
            keys,
            items,
            pruned,
        },
    )
}

impl<V: Send + Sync, E: IndexEntry<V>, O: OverflowMap<E::Key, V> + Send + Sync, M: Tally + Send + Sync>
    CursorTrait for chain::Cursor<'_, V, E, O, M>
{
    type Value = V;

    #[inline]
    fn next(&mut self) -> Option<&V> {
        Self::next(self)
    }

    #[inline]
    fn update(&mut self, v: V) {
        Self::update(self, v);
    }

    #[inline]
    fn insert(&mut self, v: V) {
        Self::insert(self, v);
    }

    #[inline]
    fn delete(&mut self) {
        Self::delete(self);
    }
}

impl<V: Send + Sync, E: IndexEntry<V>, O: OverflowMap<E::Key, V>, M: Tally> Drop
    for chain::Cursor<'_, V, E, O, M>
{
    #[inline]
    fn drop(&mut self) {
        self.finish();
    }
}

/// Iterates over all values associated with a translated key, newest first; see
/// [`chain::Values`].
pub type Values<'a, K, V, S> = chain::Values<'a, K, V, Overflow<K, V, S>>;

impl<'a, K, V, O: OverflowMap<K, V>> Iterator for chain::Values<'a, K, V, O> {
    type Item = &'a V;

    #[inline]
    fn next(&mut self) -> Option<&'a V> {
        self.next_value()
    }
}
