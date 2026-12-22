//! Implementation of [Ordered] that uses an ordered map internally to map translated keys to
//! arbitrary values. Beyond the standard [Unordered] implementation, this variant adds the
//! capability to retrieve values associated with both next and previous translated keys of a given
//! key. There is no ordering guarantee provided over the values associated with each key. Ordering
//! applies only to the _translated_ key space.

use crate::{
    index::{
        Cursor as CursorTrait, Ordered, Unordered,
        partitioned::{PartitionRange, Partitioned},
        storage::{Cursor as CursorImpl, IndexEntry, Overflow, Values, push_displaced},
    },
    translator::{OrderedTranslator, Translator},
};
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, Gauge, GaugeValue, MetricsExt as _},
};
use std::{
    collections::{
        BTreeMap, HashMap,
        btree_map::{
            Entry as BTreeEntry, OccupiedEntry as BTreeOccupiedEntry,
            VacantEntry as BTreeVacantEntry,
        },
    },
    ops::Bound::{Excluded, Unbounded},
};

/// Implementation of [IndexEntry] for [BTreeOccupiedEntry].
impl<K: Ord + Send + Sync, V: Send + Sync> IndexEntry<V> for BTreeOccupiedEntry<'_, K, V> {
    type Key = K;

    fn key(&self) -> &K {
        BTreeOccupiedEntry::key(self)
    }

    fn get_mut(&mut self) -> &mut V {
        self.get_mut()
    }

    fn remove(self) {
        self.remove_entry();
    }
}

/// A [crate::index::Cursor] over the values associated with a translated key.
pub type Cursor<'a, K, V, S> = CursorImpl<'a, K, V, BTreeOccupiedEntry<'a, K, V>, S>;

/// A memory-efficient index that uses an ordered map internally to map translated keys to arbitrary
/// values.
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
    map: BTreeMap<T::Key, V>,
    overflow: Overflow<T::Key, V, T>,
}

impl<T: Translator, V> Table<T, V> {
    fn new(translator: T) -> Self {
        Self {
            overflow: HashMap::with_hasher(translator.clone()),
            translator,
            map: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty() && self.overflow.is_empty()
    }
}

impl<T: Translator, V: Send + Sync> Index<T, V> {
    /// Create a new entry in the index.
    fn create(keys: &Gauge, items: &Gauge, vacant: BTreeVacantEntry<'_, T::Key, V>, v: V) {
        keys.inc();
        items.inc();
        vacant.insert(v);
    }

    /// Create a new [Index] with the given translator and metrics registry.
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
    /// would, updating the metrics once. The entries whose translated keys ascend fill the map in
    /// one pass that packs it densely.
    ///
    /// # Panics
    ///
    /// Panics if self is not empty.
    pub(crate) fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], V)>) {
        assert!(self.table.is_empty(), "load target must be empty");
        let items = entries.len();
        let mut ascending: Vec<(T::Key, V)> = Vec::with_capacity(items);
        let mut rest = Vec::new();
        for (key, v) in entries {
            let k = self.table.translator.transform(key);
            if ascending.last().is_none_or(|(last, _)| *last < k) {
                ascending.push((k, v));
            } else {
                rest.push((k, v));
            }
        }
        let mut keys = ascending.len();
        self.table.map = ascending.into_iter().collect();
        for (k, v) in rest {
            match self.table.map.entry(k) {
                BTreeEntry::Occupied(mut entry) => {
                    let old = std::mem::replace(entry.get_mut(), v);
                    push_displaced(&mut self.table.overflow, k, old);
                }
                BTreeEntry::Vacant(entry) => {
                    entry.insert(v);
                    keys += 1;
                }
            }
        }
        self.keys.inc_by(keys as GaugeValue);
        self.items.inc_by(items as GaugeValue);
    }

    /// Returns an iterator over the values associated with the translated key `k`, given that
    /// key's inline (head) value.
    fn values<'a>(&'a self, k: &T::Key, head: &'a V) -> Values<'a, T::Key, V, T> {
        Values::new(Some(head), &self.table.overflow, *k)
    }

    /// Returns an iterator over all values associated with an already-translated key.
    pub(super) fn get_translated(&self, key: T::Key) -> Values<'_, T::Key, V, T> {
        Values::new(self.table.map.get(&key), &self.table.overflow, key)
    }

    /// Returns an iterator over the values of the translated key that lexicographically follows
    /// `key`, or None if no such key exists (no cycling).
    pub(super) fn next_translated_values_no_cycle(
        &self,
        key: &[u8],
    ) -> Option<Values<'_, T::Key, V, T>> {
        let k = self.table.translator.transform(key);
        self.table
            .map
            .range((Excluded(k), Unbounded))
            .next()
            .map(|(k, head)| self.values(k, head))
    }

    /// Returns an iterator over the values of the translated key that lexicographically precedes
    /// `key`, or None if no such key exists (no cycling).
    pub(super) fn prev_translated_values_no_cycle(
        &self,
        key: &[u8],
    ) -> Option<Values<'_, T::Key, V, T>> {
        let k = self.table.translator.transform(key);
        self.table
            .map
            .range(..k)
            .next_back()
            .map(|(k, head)| self.values(k, head))
    }

    /// Returns an iterator over the values of the lexicographically first translated key, or
    /// None if the index is empty.
    pub(super) fn first_translated_values(&self) -> Option<Values<'_, T::Key, V, T>> {
        self.table
            .map
            .first_key_value()
            .map(|(k, head)| self.values(k, head))
    }

    /// Returns an iterator over the values of the lexicographically last translated key, or
    /// None if the index is empty.
    pub(super) fn last_translated_values(&self) -> Option<Values<'_, T::Key, V, T>> {
        self.table
            .map
            .last_key_value()
            .map(|(k, head)| self.values(k, head))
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

impl<T: OrderedTranslator, V: Send + Sync> Ordered for Index<T, V> {
    fn prev_translated_key<'a>(
        &'a self,
        key: &[u8],
    ) -> Option<(impl Iterator<Item = &'a V> + Send + 'a, bool)> {
        if let Some(values) = self.prev_translated_values_no_cycle(key) {
            return Some((values, false));
        }
        self.last_translated_values().map(|values| (values, true))
    }

    fn next_translated_key<'a>(
        &'a self,
        key: &[u8],
    ) -> Option<(impl Iterator<Item = &'a V> + Send + 'a, bool)> {
        if let Some(values) = self.next_translated_values_no_cycle(key) {
            return Some((values, false));
        }
        self.first_translated_values().map(|values| (values, true))
    }

    fn first_translated_key<'a>(&'a self) -> Option<impl Iterator<Item = &'a V> + Send + 'a> {
        self.first_translated_values()
    }

    fn last_translated_key<'a>(&'a self) -> Option<impl Iterator<Item = &'a V> + Send + 'a> {
        self.last_translated_values()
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

    // A lookup warms the tree but repeats the full descent that the mutation of its key makes.
    // Dependent node loads overlap few misses, so the extra descent costs more than warming saves.
    const LOOKUP_WARMS_UPDATE: bool = false;

    fn get_many<'a, K: AsRef<[u8]>>(
        &'a self,
        keys: impl IntoIterator<Item = K>,
        mut visit: impl FnMut(usize, &'a V),
    ) {
        // Stream the sorted prefix so ordered batches need no scratch space.
        //
        //     translated    a a c | b d a
        //     probe order   a a c | a b d
        let mut probes = keys
            .into_iter()
            .enumerate()
            .map(|(idx, key)| (self.table.translator.transform(key.as_ref()), idx));
        let mut probe = |(key, idx)| {
            for value in self.get_translated(key) {
                visit(idx, value);
            }
        };
        let mut previous = None;
        while let Some((key, idx)) = probes.next() {
            // At the first inversion, sort the rest so successive tree
            // descents can share upper nodes.
            if previous.is_some_and(|last| key < last) {
                let mut rest: Vec<_> = std::iter::once((key, idx)).chain(probes).collect();
                rest.sort_unstable();
                rest.into_iter().for_each(probe);
                break;
            }
            probe((key, idx));
            previous = Some(key);
        }
    }
    type Cursor<'a>
        = Cursor<'a, T::Key, V, T>
    where
        Self: 'a;

    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a V> + 'a {
        self.get_translated(self.table.translator.transform(key))
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            BTreeEntry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.table.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            BTreeEntry::Vacant(_) => None,
        }
    }

    fn get_mut_or_insert<'a>(&'a mut self, key: &[u8], value: V) -> Option<Self::Cursor<'a>> {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            BTreeEntry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.table.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            BTreeEntry::Vacant(entry) => {
                Self::create(&self.keys, &self.items, entry, value);
                None
            }
        }
    }

    fn insert(&mut self, key: &[u8], value: V) {
        let k = self.table.translator.transform(key);
        match self.table.map.entry(k) {
            BTreeEntry::Occupied(mut entry) => {
                // The newest value is stored inline; the displaced value joins the end of the
                // overflow chain.
                let old = std::mem::replace(entry.get_mut(), value);
                push_displaced(&mut self.table.overflow, k, old);
                self.items.inc();
            }
            BTreeEntry::Vacant(entry) => {
                Self::create(&self.keys, &self.items, entry, value);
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
            BTreeEntry::Occupied(mut entry) => {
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
            BTreeEntry::Vacant(entry) => {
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
    use commonware_formatting::hex;
    use commonware_macros::test_traced;
    use commonware_runtime::{Runner, deterministic};
    use std::cell::Cell;

    #[test_traced]
    fn test_get_many_streams_sorted_probes() {
        deterministic::Runner::default().start(|context| async move {
            // Distinct input keys can share a translated key and all its values.
            let mut index = Index::new(context, OneCap);
            index.insert(b"aa", 1);
            index.insert(b"ab", 2);
            index.insert(b"cc", 3);

            // Each hit arrives before the iterator yields another key.
            let read = Cell::new(0);
            let keys = [b"ab", b"aa", b"bb", b"cc", b"cc"];
            let mut visits = vec![Vec::new(); keys.len()];
            index.get_many(
                keys.into_iter().inspect(|_| read.set(read.get() + 1)),
                |i, &v| {
                    assert_eq!(read.get(), i + 1);
                    visits[i].push(v);
                },
            );
            assert_eq!(visits, [vec![2, 1], vec![2, 1], vec![], vec![3], vec![3]]);

            // A late inversion keeps the first out-of-order key and its original slot.
            let keys = [b"aa", b"bb", b"cc", b"ab", b"cc", b"aa"];
            let mut visits = vec![Vec::new(); keys.len()];
            index.get_many(keys, |i, &v| visits[i].push(v));
            for (key, values) in keys.iter().zip(visits) {
                assert_eq!(values, index.get(*key).copied().collect::<Vec<_>>());
            }
        });
    }

    #[test_traced]
    fn test_ordered_empty_index() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let index = Index::<_, u64>::new(context, OneCap);

            assert!(index.first_translated_key().is_none());
            assert!(index.last_translated_key().is_none());
            assert!(index.prev_translated_key(b"key").is_none());
            assert!(index.next_translated_key(b"key").is_none());
        });
    }

    #[test_traced]
    fn test_ordered_index_ordering() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut index = Index::<_, u64>::new(context, OneCap);
            assert_eq!(index.keys(), 0);

            let k1 = &hex!("0x0b02AA"); // translated key 0b
            let k2 = &hex!("0x1c04CC"); // translated key 1c
            let k2_collides = &hex!("0x1c0311");
            let k3 = &hex!("0x2d06EE"); // translated key 2d
            index.insert(k1, 1);
            index.insert(k2, 21);
            index.insert(k2_collides, 22);
            index.insert(k3, 3);
            assert_eq!(index.keys(), 3);

            // First translated key is 0b.
            let mut next = index.first_translated_key().unwrap();
            assert_eq!(next.next().unwrap(), &1);
            assert_eq!(next.next(), None);

            // Next translated key to 0x00 is 0b.
            let (mut next, wrapped) = index.next_translated_key(&[0x00]).unwrap();
            assert!(!wrapped);
            assert_eq!(next.next().unwrap(), &1);
            assert_eq!(next.next(), None);

            // Next translated key to 0x0b is 1c.
            let (mut next, wrapped) = index.next_translated_key(&hex!("0x0b0102")).unwrap();
            assert!(!wrapped);
            assert_eq!(next.next().unwrap(), &22);
            assert_eq!(next.next().unwrap(), &21);
            assert_eq!(next.next(), None);

            // Next translated key to 0x1b is 1c.
            let (mut next, wrapped) = index.next_translated_key(&hex!("0x1b010203")).unwrap();
            assert!(!wrapped);
            assert_eq!(next.next().unwrap(), &22);
            assert_eq!(next.next().unwrap(), &21);
            assert_eq!(next.next(), None);

            // Next translated key to 0x2a is 2d.
            let (mut next, wrapped) = index.next_translated_key(&hex!("0x2a01020304")).unwrap();
            assert!(!wrapped);
            assert_eq!(next.next().unwrap(), &3);
            assert_eq!(next.next(), None);

            // Next translated key to 0x2d cycles around to 0x0b.
            let (mut next, wrapped) = index.next_translated_key(k3).unwrap();
            assert!(wrapped);
            assert_eq!(next.next().unwrap(), &1);
            assert_eq!(next.next(), None);

            // Another cycle-around case.
            let (mut next, wrapped) = index.next_translated_key(&hex!("0x2eFF")).unwrap();
            assert!(wrapped);
            assert_eq!(next.next().unwrap(), &1);
            assert_eq!(next.next(), None);

            // Previous translated key of first key is the last key.
            let (mut prev, wrapped) = index.prev_translated_key(k1).unwrap();
            assert!(wrapped);
            assert_eq!(prev.next().unwrap(), &3);
            assert_eq!(prev.next(), None);

            // Previous translated key is 0b.
            let (mut prev, wrapped) = index.prev_translated_key(&hex!("0x0c0102")).unwrap();
            assert!(!wrapped);
            assert_eq!(prev.next().unwrap(), &1);
            assert_eq!(prev.next(), None);

            // Previous translated key is 1c.
            let (mut prev, wrapped) = index.prev_translated_key(&hex!("0x1d0102")).unwrap();
            assert!(!wrapped);
            assert_eq!(prev.next().unwrap(), &22);
            assert_eq!(prev.next().unwrap(), &21);
            assert_eq!(prev.next(), None);

            // Previous translated key is 2d.
            let (mut prev, wrapped) = index.prev_translated_key(&hex!("0xCC0102")).unwrap();
            assert!(!wrapped);
            assert_eq!(prev.next().unwrap(), &3);
            assert_eq!(prev.next(), None);

            // Last translated key is 2d.
            let mut last = index.last_translated_key().unwrap();
            assert_eq!(last.next().unwrap(), &3);
            assert_eq!(last.next(), None);
        });
    }

    /// Loading entries into an empty index leaves it as inserting them one at a time would.
    #[test_traced]
    fn test_load_matches_inserts() {
        deterministic::Runner::default().start(|context| async move {
            crate::index::tests::check_load_matches_inserts::<Index<OneCap, u64>>(context);
        });
    }

    #[commonware_macros::should_abort(expected = "load target must be empty")]
    fn test_load_into_nonempty_index_panics() {
        deterministic::Runner::default().start(|context| async move {
            crate::index::tests::load_twice::<Index<OneCap, u64>>(context);
        });
    }
}
