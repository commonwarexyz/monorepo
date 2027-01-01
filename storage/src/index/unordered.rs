//! A memory-efficient index that uses an unordered map internally to map translated keys to
//! arbitrary values. If you require ordering over the map's keys, consider
//! [crate::index::ordered::Index] instead.

use crate::{
    index::{
        Cursor as CursorTrait, Unordered,
        partitioned::{PartitionRange, Partitioned},
        storage::{Cursor as CursorImpl, IndexEntry, Overflow, Values, push_displaced},
    },
    translator::Translator,
};
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};
use std::collections::{
    HashMap,
    hash_map::{Entry, OccupiedEntry, VacantEntry},
};

/// Implementation of [IndexEntry] for [OccupiedEntry].
impl<K: Send + Sync, V: Send + Sync> IndexEntry<V> for OccupiedEntry<'_, K, V> {
    type Key = K;

    fn key(&self) -> &K {
        OccupiedEntry::key(self)
    }

    fn get_mut(&mut self) -> &mut V {
        self.get_mut()
    }

    fn remove(self) {
        OccupiedEntry::remove(self);
    }
}

/// A [crate::index::Cursor] over the values associated with a translated key.
pub type Cursor<'a, K, V, S> = CursorImpl<'a, K, V, OccupiedEntry<'a, K, V>, S>;

/// A memory-efficient index that uses an unordered map internally to map translated keys to
/// arbitrary values.
///
/// Each translated key maps directly to its most recently inserted value. Conflicting values (from
/// key collisions or repeated insertions) live in a separate overflow map, keeping the common
/// (collision-free) case compact.
pub struct Index<T: Translator, V: Send + Sync> {
    table: Table<T, V>,
    keys: Gauge,
    items: Gauge,
    pruned: Counter,
}

/// A translator can choose its seed on first use. Install it with both maps
/// so lookups use the same translation as the bulk load.
struct Table<T: Translator, V> {
    translator: T,
    map: HashMap<T::Key, V, T>,
    overflow: Overflow<T::Key, V, T>,
}

impl<T: Translator, V> Table<T, V> {
    fn new(translator: T) -> Self {
        Self {
            translator: translator.clone(),
            overflow: HashMap::with_hasher(translator.clone()),
            map: HashMap::with_hasher(translator),
        }
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty() && self.overflow.is_empty()
    }
}

impl<T: Translator, V: Send + Sync> Index<T, V> {
    /// Create a new entry in the index.
    fn create(keys: &Gauge, items: &Gauge, vacant: VacantEntry<'_, T::Key, V>, v: V) {
        keys.inc();
        items.inc();
        vacant.insert(v);
    }

    /// Create a new index with the given translator and metrics registry. The maps start without
    /// capacity and grow as needed, so unused indices (e.g. empty partitions) cost no memory.
    pub fn new(ctx: impl Metrics, translator: T) -> Self {
        Self {
            table: Table::new(translator),
            keys: ctx.gauge("keys", "Number of translated keys in the index"),
            items: ctx.gauge("items", "Number of items in the index"),
            pruned: ctx.counter("pruned", "Number of items pruned"),
        }
    }

    /// Create an empty index with a cloned translator and shared metrics. It updates the
    /// metrics through detached handles and holds no registrations, so the metrics leave the
    /// registry when this index is dropped. Index-build tasks fill such an index before it
    /// is absorbed.
    pub(crate) fn empty(&self) -> Self {
        Self {
            table: Table::new(self.table.translator.clone()),
            keys: Gauge::detached(self.keys.metric().clone()),
            items: Gauge::detached(self.items.metric().clone()),
            pruned: Counter::detached(self.pruned.metric().clone()),
        }
    }

    /// Move `other`'s contents into self, which must be empty. `other` must have been made by
    /// [`Self::empty`] on self, so that self's metrics already count its contents.
    ///
    /// # Panics
    ///
    /// Panics if self is not empty.
    pub(crate) fn absorb(&mut self, other: Self) {
        assert!(self.table.is_empty(), "absorb target must be empty");
        self.table = other.table;
    }

    /// Insert every entry of `entries` into self, which must be empty, as [Unordered::insert]
    /// would, updating the metrics once. The map grows once for all of them, and keeps no more
    /// room than their translated keys need.
    ///
    /// # Panics
    ///
    /// Panics if self is not empty.
    pub(crate) fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], V)>) {
        assert!(self.table.is_empty(), "load target must be empty");
        self.table.map.reserve(entries.len());
        let mut keys = 0;
        let mut items = 0;
        for (key, v) in entries {
            let k = self.table.translator.transform(key);
            match self.table.map.entry(k) {
                Entry::Occupied(mut entry) => {
                    let old = std::mem::replace(entry.get_mut(), v);
                    push_displaced(&mut self.table.overflow, k, old);
                }
                Entry::Vacant(entry) => {
                    entry.insert(v);
                    keys += 1;
                }
            }
            items += 1;
        }

        // Entries that share a translated key take one slot of the map between them, so the map
        // gives back the room they left unused.
        self.table.map.shrink_to_fit();
        self.keys.inc_by(keys);
        self.items.inc_by(items);
    }
}

impl<T: Translator, V: Send + Sync + 'static> Partitioned for Index<T, V> {
    type Range = Self;

    fn partition_count(&self) -> usize {
        1
    }

    fn partition_of(_key: &[u8]) -> usize {
        0
    }

    fn new_range(&self, _offset: usize, _count: usize) -> Self {
        self.empty()
    }

    fn install_range(&mut self, range: Self) {
        self.absorb(range);
    }
}

impl<T: Translator, V: Send + Sync> PartitionRange for Index<T, V> {
    type Value = V;

    fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], V)>) {
        Self::load(self, entries);
    }
}

impl<T: Translator, V: Send + Sync> super::Factory for Index<T, V> {
    type Translator = T;

    fn new(ctx: impl commonware_runtime::Metrics, translator: T) -> Self {
        Self::new(ctx, translator)
    }
}

impl<T: Translator, V: Send + Sync> Unordered for Index<T, V> {
    type Value = V;
    type Cursor<'a>
        = Cursor<'a, T::Key, V, T>
    where
        Self: 'a;

    #[inline]
    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a V> + 'a {
        let k = self.table.translator.transform(key);
        Values::new(self.table.map.get(&k), &self.table.overflow, k)
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.table.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            Entry::Vacant(_) => None,
        }
    }

    fn get_mut_or_insert<'a>(&'a mut self, key: &[u8], value: V) -> Option<Self::Cursor<'a>> {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.table.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            Entry::Vacant(entry) => {
                Self::create(&self.keys, &self.items, entry, value);
                None
            }
        }
    }

    fn insert(&mut self, key: &[u8], v: V) {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            Entry::Occupied(mut entry) => {
                // The newest value is stored inline; the displaced value joins the end of the
                // overflow chain.
                let old = std::mem::replace(entry.get_mut(), v);
                push_displaced(&mut self.table.overflow, k, old);
                self.items.inc();
            }
            Entry::Vacant(entry) => {
                Self::create(&self.keys, &self.items, entry, v);
            }
        }
    }

    fn insert_and_retain(
        &mut self,
        key: &[u8],
        value: V,
        mut should_retain: impl FnMut(&V) -> bool,
    ) {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            Entry::Occupied(mut entry) => {
                // Optimized fast path for the common case of no overflow chain.
                #[allow(clippy::map_entry)]
                if !self.table.overflow.contains_key(&k) {
                    match (should_retain(entry.get()), should_retain(&value)) {
                        // Keep both, with the new value placed at the end of the overflow chain.
                        (true, true) => {
                            self.table.overflow.insert(k, vec![value]);
                            self.items.inc();
                        }
                        // Drop the existing value, keep the new one: replace in place.
                        (false, true) => {
                            *entry.get_mut() = value;
                            self.pruned.inc();
                        }
                        // Drop both: remove the key entirely.
                        (false, false) => {
                            entry.remove();
                            self.keys.dec();
                            self.items.dec();
                            self.pruned.inc();
                        }
                        // Keep the existing value, drop the new one: nothing to do.
                        (true, false) => {}
                    }
                    return;
                }

                // Slow path: the key has conflicting values; walk them with a cursor.
                let mut cursor = Cursor::<'_, T::Key, V, T>::new(
                    entry,
                    &mut self.table.overflow,
                    &self.keys,
                    &self.items,
                    &self.pruned,
                );

                // Drop anything that should not be retained.
                cursor.retain(&mut should_retain);

                // Add the new value only if it should be retained.
                if should_retain(&value) {
                    cursor.insert(value);
                }
            }
            Entry::Vacant(entry) => {
                // Create the entry only if the value should be retained.
                if should_retain(&value) {
                    Self::create(&self.keys, &self.items, entry, value);
                }
            }
        }
    }

    fn remove(&mut self, key: &[u8]) {
        let k = self.table.translator.transform(key);
        if self.table.map.remove(&k).is_some() {
            // To ensure metrics are accurate, account for all conflicting values in the chain.
            self.keys.dec();
            self.items.dec();
            self.pruned.inc();
            if !self.table.overflow.is_empty()
                && let Some(chain) = self.table.overflow.remove(&k)
            {
                self.items.dec_by(chain.len() as i64);
                self.pruned.inc_by(chain.len() as u64);
            }
        }
    }

    #[cfg(test)]
    fn keys(&self) -> usize {
        self.keys.get() as usize
    }

    #[cfg(test)]
    fn items(&self) -> usize {
        self.items.get() as usize
    }

    #[cfg(test)]
    fn pruned(&self) -> usize {
        self.pruned.get() as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::translator::OneCap;
    use commonware_macros::test_traced;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

    /// Loading keys in order must leave the map no larger than inserting them one at a time
    /// does, however many of them share a translated key.
    #[test_traced]
    fn test_load_sizes_map_for_translated_keys() {
        deterministic::Runner::default().start(|context| async move {
            // Ascending keys that all share one translated key, and that share one in runs.
            for (case, stride) in [("shared", 1u64), ("runs", 1 << 50)] {
                let context = context.child("case").with_attribute("keys", case);
                let keys: Vec<_> = (0..8192).map(|i| (i * stride).to_be_bytes()).collect();
                let mut loaded = Index::new(context.child("loaded"), OneCap);
                let mut inserted = Index::new(context.child("inserted"), OneCap);
                loaded.load(keys.iter().enumerate().map(|(i, key)| (key.as_slice(), i)));
                for (i, key) in keys.iter().enumerate() {
                    inserted.insert(key, i);
                }
                assert_eq!(loaded.items(), 8192);
                assert_eq!(loaded.table.map.len(), inserted.table.map.len());
                assert!(loaded.table.map.capacity() <= inserted.table.map.capacity());
            }
        });
    }

    /// Loading entries into an empty index leaves it as inserting them one at a time would.
    #[test_traced]
    fn test_load_matches_inserts() {
        deterministic::Runner::default().start(|context| async move {
            crate::index::tests::check_load_matches_inserts::<Index<OneCap, u64>>(context);
        });
    }

    #[test]
    #[should_panic(expected = "load target must be empty")]
    fn test_load_into_nonempty_index_panics() {
        deterministic::Runner::default().start(|context| async move {
            crate::index::tests::load_twice::<Index<OneCap, u64>>(context);
        });
    }
}
