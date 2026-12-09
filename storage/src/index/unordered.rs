//! A memory-efficient index that uses an unordered map internally to map translated keys to
//! arbitrary values. If you require ordering over the map's keys, consider
//! [crate::index::ordered::Index] instead.

use crate::{
    index::{
        Cursor as CursorTrait, Unordered,
        storage::{Cursor as CursorImpl, IndexEntry, Overflow, Values, push_displaced},
    },
    translator::Translator,
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};
use commonware_utils::NZUsize;
use std::{
    collections::{
        HashMap,
        hash_map::{Entry, OccupiedEntry, VacantEntry},
    },
    hash::{BuildHasher as _, Hasher as _, RandomState},
};

/// Number of internal hash-partitioned shards inside [Index].
const NUM_SHARDS: usize = 64;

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

/// Single-map unordered index used internally as each partition slot of
/// [crate::index::partitioned::unordered::Index].
pub(crate) struct SingleIndex<T: Translator, V: Send + Sync> {
    translator: T,
    map: HashMap<T::Key, V, T>,
    overflow: Overflow<T::Key, V, T>,

    keys: Gauge,
    items: Gauge,
    pruned: Counter,
}

impl<T: Translator, V: Send + Sync> SingleIndex<T, V> {
    fn create(keys: &Gauge, items: &Gauge, vacant: VacantEntry<'_, T::Key, V>, v: V) {
        keys.inc();
        items.inc();
        vacant.insert(v);
    }

    pub(crate) fn new(ctx: impl Metrics, translator: T) -> Self {
        Self {
            translator: translator.clone(),
            overflow: HashMap::with_hasher(translator.clone()),
            map: HashMap::with_hasher(translator),
            keys: ctx.gauge("keys", "Number of translated keys in the index"),
            items: ctx.gauge("items", "Number of items in the index"),
            pruned: ctx.counter("pruned", "Number of items pruned"),
        }
    }

    pub(crate) fn empty(&self) -> Self {
        Self {
            translator: self.translator.clone(),
            overflow: HashMap::with_hasher(self.translator.clone()),
            map: HashMap::with_hasher(self.translator.clone()),
            keys: Gauge::detached(self.keys.metric().clone()),
            items: Gauge::detached(self.items.metric().clone()),
            pruned: Counter::detached(self.pruned.metric().clone()),
        }
    }

    pub(crate) fn absorb(&mut self, other: Self) {
        assert!(
            self.map.is_empty() && self.overflow.is_empty(),
            "absorb target must be empty"
        );
        self.map = other.map;
        self.overflow = other.overflow;
    }

    pub(crate) fn for_each_value(&self, mut f: impl FnMut(&V)) {
        for v in self.map.values() {
            f(v);
        }
        for chain in self.overflow.values() {
            for v in chain {
                f(v);
            }
        }
    }
}

impl<T: Translator, V: Send + Sync> Unordered for SingleIndex<T, V> {
    type Value = V;
    type Cursor<'a>
        = Cursor<'a, T::Key, V, T>
    where
        Self: 'a;

    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a V> + 'a {
        let k = self.translator.transform(key);
        Values::new(self.map.get(&k), &self.overflow, k)
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        let k = self.translator.transform(key);
        match self.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            Entry::Vacant(_) => None,
        }
    }

    fn get_mut_or_insert<'a>(&'a mut self, key: &[u8], value: V) -> Option<Self::Cursor<'a>> {
        let k = self.translator.transform(key);
        match self.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut self.overflow,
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
        let k = self.translator.transform(key);
        match self.map.entry(k) {
            Entry::Occupied(mut entry) => {
                let old = std::mem::replace(entry.get_mut(), v);
                push_displaced(&mut self.overflow, k, old);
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
        let k = self.translator.transform(key);
        match self.map.entry(k) {
            Entry::Occupied(mut entry) => {
                #[allow(clippy::map_entry)]
                if !self.overflow.contains_key(&k) {
                    match (should_retain(entry.get()), should_retain(&value)) {
                        (true, true) => {
                            self.overflow.insert(k, vec![value]);
                            self.items.inc();
                        }
                        (false, true) => {
                            *entry.get_mut() = value;
                            self.pruned.inc();
                        }
                        (false, false) => {
                            entry.remove();
                            self.keys.dec();
                            self.items.dec();
                            self.pruned.inc();
                        }
                        (true, false) => {}
                    }
                    return;
                }

                let mut cursor = Cursor::<'_, T::Key, V, T>::new(
                    entry,
                    &mut self.overflow,
                    &self.keys,
                    &self.items,
                    &self.pruned,
                );
                cursor.retain(&mut should_retain);
                if should_retain(&value) {
                    cursor.insert(value);
                }
            }
            Entry::Vacant(entry) => {
                if should_retain(&value) {
                    Self::create(&self.keys, &self.items, entry, value);
                }
            }
        }
    }

    fn remove(&mut self, key: &[u8]) {
        let k = self.translator.transform(key);
        if self.map.remove(&k).is_some() {
            self.keys.dec();
            self.items.dec();
            self.pruned.inc();
            if !self.overflow.is_empty()
                && let Some(chain) = self.overflow.remove(&k)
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

struct Shard<T: Translator, V: Send + Sync> {
    map: HashMap<T::Key, V, T>,
    overflow: Overflow<T::Key, V, T>,
}

impl<T: Translator, V: Send + Sync> Shard<T, V> {
    fn new(translator: T) -> Self {
        Self {
            overflow: HashMap::with_hasher(translator.clone()),
            map: HashMap::with_hasher(translator),
        }
    }

    #[inline]
    fn apply_update(
        &mut self,
        k: T::Key,
        old_val: Option<V>,
        new_val: Option<V>,
        d_keys: &mut i64,
        d_items: &mut i64,
        d_pruned: &mut u64,
    ) where
        V: Copy + PartialEq,
    {
        match (old_val, new_val) {
            (Some(old), Some(new)) => {
                let inline = self.map.get_mut(&k).expect("key should be known to exist");
                if *inline == old {
                    *inline = new;
                } else {
                    let chain = self
                        .overflow
                        .get_mut(&k)
                        .expect("known key with given old_loc should have been found");
                    let slot = chain
                        .iter_mut()
                        .rev()
                        .find(|val| **val == old)
                        .expect("known key with given old_loc should have been found");
                    *slot = new;
                }
            }
            (None, Some(new)) => match self.map.entry(k) {
                Entry::Occupied(mut entry) => {
                    let displaced = std::mem::replace(entry.get_mut(), new);
                    push_displaced(&mut self.overflow, k, displaced);
                    *d_items += 1;
                }
                Entry::Vacant(entry) => {
                    entry.insert(new);
                    *d_keys += 1;
                    *d_items += 1;
                }
            },
            (Some(old), None) => match self.map.entry(k) {
                Entry::Occupied(mut entry) => {
                    if *entry.get() == old {
                        if let Some(chain) = self.overflow.get_mut(&k) {
                            let promoted = chain
                                .pop()
                                .expect("overflow chain must be non-empty when present");
                            if chain.is_empty() {
                                self.overflow.remove(&k);
                            }
                            *entry.get_mut() = promoted;
                        } else {
                            entry.remove();
                            *d_keys -= 1;
                        }
                    } else {
                        let chain = self
                            .overflow
                            .get_mut(&k)
                            .expect("known key with given old_loc should have been found");
                        let pos = chain
                            .iter()
                            .rposition(|val| *val == old)
                            .expect("known key with given old_loc should have been found");
                        chain.remove(pos);
                        if chain.is_empty() {
                            self.overflow.remove(&k);
                        }
                    }
                    *d_items -= 1;
                    *d_pruned += 1;
                }
                Entry::Vacant(_) => panic!("key should be known to exist"),
            },
            (None, None) => {}
        }
    }
}

/// A memory-efficient index that uses an unordered map internally to map translated keys to
/// arbitrary values.
///
/// Internally sharded across [`NUM_SHARDS`] hash-partitioned maps keyed by a per-instance
/// randomized seed so concurrent batch updates run in parallel across disjoint shards without
/// exposing any predictable shard-grinding vector.
///
/// Each translated key maps directly to its most recently inserted value. Conflicting values (from
/// key collisions or repeated insertions) live in a separate overflow map, keeping the common
/// (collision-free) case compact.
pub struct Index<T: Translator, V: Send + Sync> {
    translator: T,
    seed: u64,
    shards: Box<[Shard<T, V>; NUM_SHARDS]>,

    keys: Gauge,
    items: Gauge,
    pruned: Counter,
}

impl<T: Translator, V: Send + Sync> Index<T, V> {
    /// Create a new entry in the index.
    fn create(keys: &Gauge, items: &Gauge, vacant: VacantEntry<'_, T::Key, V>, v: V) {
        keys.inc();
        items.inc();
        vacant.insert(v);
    }

    #[inline]
    fn shard_index(&self, k: &T::Key) -> usize {
        let mut x = self.translator.hash_one(k) ^ self.seed;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((x ^ (x >> 31)) >> 58) as usize
    }

    /// Create a new index with the given translator and metrics registry. The maps start without
    /// capacity and grow as needed, so unused indices (e.g. empty partitions) cost no memory.
    pub fn new(ctx: impl Metrics, translator: T) -> Self {
        let seed = RandomState::new().build_hasher().finish() | 1;
        let shards = Box::new(std::array::from_fn(|_| Shard::new(translator.clone())));
        Self {
            translator,
            seed,
            shards,
            keys: ctx.gauge("keys", "Number of translated keys in the index"),
            items: ctx.gauge("items", "Number of items in the index"),
            pruned: ctx.counter("pruned", "Number of items pruned"),
        }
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

    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a V> + 'a {
        let k = self.translator.transform(key);
        let shard = &self.shards[self.shard_index(&k)];
        Values::new(shard.map.get(&k), &shard.overflow, k)
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        let k = self.translator.transform(key);
        let idx = self.shard_index(&k);
        let shard = &mut self.shards[idx];
        match shard.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut shard.overflow,
                &self.keys,
                &self.items,
                &self.pruned,
            )),
            Entry::Vacant(_) => None,
        }
    }

    fn get_mut_or_insert<'a>(&'a mut self, key: &[u8], value: V) -> Option<Self::Cursor<'a>> {
        let k = self.translator.transform(key);
        let idx = self.shard_index(&k);
        let shard = &mut self.shards[idx];
        match shard.map.entry(k) {
            Entry::Occupied(entry) => Some(Cursor::<'_, T::Key, V, T>::new(
                entry,
                &mut shard.overflow,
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
        let k = self.translator.transform(key);
        let idx = self.shard_index(&k);
        let shard = &mut self.shards[idx];
        match shard.map.entry(k) {
            Entry::Occupied(mut entry) => {
                let old = std::mem::replace(entry.get_mut(), v);
                push_displaced(&mut shard.overflow, k, old);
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
        let k = self.translator.transform(key);
        let idx = self.shard_index(&k);
        let shard = &mut self.shards[idx];
        match shard.map.entry(k) {
            Entry::Occupied(mut entry) => {
                #[allow(clippy::map_entry)]
                if !shard.overflow.contains_key(&k) {
                    match (should_retain(entry.get()), should_retain(&value)) {
                        (true, true) => {
                            shard.overflow.insert(k, vec![value]);
                            self.items.inc();
                        }
                        (false, true) => {
                            *entry.get_mut() = value;
                            self.pruned.inc();
                        }
                        (false, false) => {
                            entry.remove();
                            self.keys.dec();
                            self.items.dec();
                            self.pruned.inc();
                        }
                        (true, false) => {}
                    }
                    return;
                }

                let mut cursor = Cursor::<'_, T::Key, V, T>::new(
                    entry,
                    &mut shard.overflow,
                    &self.keys,
                    &self.items,
                    &self.pruned,
                );
                cursor.retain(&mut should_retain);
                if should_retain(&value) {
                    cursor.insert(value);
                }
            }
            Entry::Vacant(entry) => {
                if should_retain(&value) {
                    Self::create(&self.keys, &self.items, entry, value);
                }
            }
        }
    }

    fn remove(&mut self, key: &[u8]) {
        let k = self.translator.transform(key);
        let idx = self.shard_index(&k);
        let shard = &mut self.shards[idx];
        if shard.map.remove(&k).is_some() {
            self.keys.dec();
            self.items.dec();
            self.pruned.inc();
            if !shard.overflow.is_empty()
                && let Some(chain) = shard.overflow.remove(&k)
            {
                self.items.dec_by(chain.len() as i64);
                self.pruned.inc_by(chain.len() as u64);
            }
        }
    }

    fn apply_batch_updates<S: Strategy>(
        &mut self,
        updates: &[(&[u8], Option<V>, Option<V>)],
        strategy: &S,
    ) where
        V: Copy + PartialEq,
    {
        const PARALLEL_THRESHOLD: usize = 512;
        if updates.is_empty() {
            return;
        }
        if updates.len() < PARALLEL_THRESHOLD {
            let mut d_keys = 0i64;
            let mut d_items = 0i64;
            let mut d_pruned = 0u64;
            for &(key, old_val, new_val) in updates {
                let k = self.translator.transform(key);
                let idx = self.shard_index(&k);
                self.shards[idx].apply_update(
                    k,
                    old_val,
                    new_val,
                    &mut d_keys,
                    &mut d_items,
                    &mut d_pruned,
                );
            }
            if d_keys > 0 {
                self.keys.inc_by(d_keys);
            } else if d_keys < 0 {
                self.keys.dec_by(-d_keys);
            }
            if d_items > 0 {
                self.items.inc_by(d_items);
            } else if d_items < 0 {
                self.items.dec_by(-d_items);
            }
            if d_pruned > 0 {
                self.pruned.inc_by(d_pruned);
            }
            return;
        }

        // Phase 1: transform and partition updates into NUM_SHARDS buckets in parallel.
        let translator = &self.translator;
        let seed = self.seed;
        #[allow(clippy::type_complexity)]
        let shard_buckets: Vec<Box<[Vec<(T::Key, Option<V>, Option<V>)>; NUM_SHARDS]>> = strategy
            .run_batches(updates.len(), NZUsize!(256), 64, |batches| {
                batches.map_collect_vec(
                    |ranges| ranges,
                    |range| {
                        let per_shard = (range.len() / NUM_SHARDS).saturating_add(4);
                        let mut local: Box<[Vec<(T::Key, Option<V>, Option<V>)>; NUM_SHARDS]> =
                            Box::new(std::array::from_fn(|_| Vec::with_capacity(per_shard)));
                        for &(key, old_val, new_val) in &updates[range] {
                            let k = translator.transform(key);
                            let mut x = translator.hash_one(k) ^ seed;
                            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                            let idx = ((x ^ (x >> 31)) >> 58) as usize;
                            local[idx].push((k, old_val, new_val));
                        }
                        local
                    },
                )
            });

        // Phase 2: apply each disjoint slice of shards in parallel.
        let shards_slice: &mut [Shard<T, V>] = &mut self.shards[..];
        let per_worker_deltas: Vec<(i64, i64, u64)> =
            strategy.run_batches(NUM_SHARDS, NZUsize!(1), 4096, |batches| {
                batches.map_collect_vec(
                    |ranges| {
                        let mut rest = shards_slice;
                        let mut work = Vec::with_capacity(ranges.len());
                        for range in ranges {
                            let (slice, tail) = rest.split_at_mut(range.len());
                            rest = tail;
                            work.push((range.start, slice));
                        }
                        work
                    },
                    |(start, slice)| {
                        let mut d_keys = 0i64;
                        let mut d_items = 0i64;
                        let mut d_pruned = 0u64;
                        for (local_i, shard) in slice.iter_mut().enumerate() {
                            let s_idx = start + local_i;
                            for chunk in &shard_buckets {
                                for &(k, old_val, new_val) in &chunk[s_idx] {
                                    shard.apply_update(
                                        k,
                                        old_val,
                                        new_val,
                                        &mut d_keys,
                                        &mut d_items,
                                        &mut d_pruned,
                                    );
                                }
                            }
                        }
                        (d_keys, d_items, d_pruned)
                    },
                )
            });

        let (mut d_keys, mut d_items, mut d_pruned) = (0i64, 0i64, 0u64);
        for (dk, di, dp) in per_worker_deltas {
            d_keys += dk;
            d_items += di;
            d_pruned += dp;
        }
        if d_keys > 0 {
            self.keys.inc_by(d_keys);
        } else if d_keys < 0 {
            self.keys.dec_by(-d_keys);
        }
        if d_items > 0 {
            self.items.inc_by(d_items);
        } else if d_items < 0 {
            self.items.dec_by(-d_items);
        }
        if d_pruned > 0 {
            self.pruned.inc_by(d_pruned);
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
