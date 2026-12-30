//! A bounded cache of decoded values, shared by the value journals given it.
//!
//! A [Glob](super::glob::Glob) keeps the values it appends and the values it reads in its cache,
//! so a later read of one needs no I/O, checksum or decode. On a miss, the journal reads the value
//! through its write buffer, checks and decodes it, and caches it. Journals of one value type can
//! share a cache, and with it one capacity. A cache holds a bounded number of values, and can also
//! bound their total size in bytes.
//!
//! The cache replaces values with [Clock2Q+](commonware_utils::cache), which favors recently
//! appended values and limits how much a sequential scan of older values can displace. Pruning or
//! removing a section drops its values, and dropping a journal and the readers it captured drops
//! all of its values.

use commonware_utils::{
    cache::{Cache, Evicted, ExpectedEntry, SlotEntry},
    sync::Mutex,
};
use std::{
    collections::BTreeSet,
    num::NonZeroUsize,
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Identifies a cached value by its journal, section, and the offset and size of its frame.
type Key = (u64, u64, u64, u32);

/// The most values a removal takes out of the cache each time it holds the lock.
const REMOVE_BATCH: usize = 1024;

/// A cached value.
struct Entry<V> {
    value: V,

    /// The value's encoded size, before any compression.
    bytes: usize,
}

/// Bounds on what a [ValueCache] holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// The most values held. The cache allocates bookkeeping for this many when created, and judges
    /// which values are recent by it, so it should be near the number expected to fit in `bytes`.
    pub values: NonZeroUsize,

    /// The most bytes of values held, counting each at its encoded size before compression. A
    /// value larger than this is not cached.
    pub bytes: NonZeroUsize,
}

/// Counts of a [ValueCache]'s activity since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Reads served from the cache.
    pub hits: u64,

    /// Reads the cache could not serve.
    pub misses: u64,

    /// Values that entered when appended.
    pub appended: u64,

    /// Values that entered after a read missed them.
    pub filled: u64,

    /// Values evicted to stay within the capacity.
    pub evictions: u64,

    /// Values in the cache now.
    pub entries: usize,

    /// Encoded bytes, before compression, of the values in the cache now.
    pub bytes: usize,
}

struct State<V> {
    /// Cached values. A removed entry's slot holds `None` until reused, so the cache keeps no
    /// removed value alive.
    values: Cache<Key, Option<Entry<V>>>,

    /// The keys of `values` in order, which finds a journal's values in a range of sections
    /// without visiting the rest.
    keys: BTreeSet<Key>,

    /// The identity of the next journal to lease from this cache.
    next_id: u64,

    /// Counts other than `entries`, which [ValueCache::stats] reads from `values`.
    stats: Stats,
}

impl<V> State<V> {
    /// Remove up to [REMOVE_BATCH] of the values whose keys are in `range`. Returns one item
    /// for each key removed, for the caller to drop after it releases the lock.
    fn remove(&mut self, range: RangeInclusive<Key>) -> Vec<Option<Entry<V>>> {
        let mut removed = Vec::new();
        for key in self.keys.extract_if(range, |_| true).take(REMOVE_BATCH) {
            // The cache leaves a removed value in its slot, so take the value first.
            let entry = self.values.get_mut(&key).and_then(Option::take);
            self.stats.bytes -= entry.as_ref().map_or(0, |entry| entry.bytes);
            removed.push(entry);
            self.values.remove(&key);
        }
        removed
    }

    /// Evict values until `bytes` more fit in `max_bytes`. Returns those evicted, for the caller to
    /// drop after it releases the lock.
    fn make_room(&mut self, max_bytes: usize, bytes: usize) -> Vec<Entry<V>> {
        let mut evicted = Vec::new();
        while max_bytes - self.stats.bytes < bytes {
            let (Evicted { key, .. }, value) = self
                .values
                .evict()
                .expect("a cache that holds bytes must hold values");
            let entry = value.take().expect("a cached key must have a value");
            self.keys.remove(&key);
            self.stats.bytes -= entry.bytes;
            self.stats.evictions += 1;
            evicted.push(entry);
        }
        evicted
    }

    /// Record a new value of `bytes` for `key`. If its slot was taken from another value, `prior`
    /// is that value's key and `replaced` the value.
    fn record(&mut self, key: Key, bytes: usize, replaced: Option<&Entry<V>>, prior: Option<Key>) {
        self.keys.insert(key);
        self.stats.bytes += bytes;
        if let Some(evicted) = prior {
            self.keys.remove(&evicted);
            self.stats.bytes -= replaced.map_or(0, |entry| entry.bytes);
            self.stats.evictions += 1;
        }
    }
}

/// A bounded cache of decoded values that value journals of one value type share.
///
/// A journal serves a cached value in place of decoding its stored bytes. Cached values must
/// therefore be immutable, and a value appended to a journal must decode from its own encoding,
/// under that journal's codec configuration, to an equal value.
///
/// Cloning returns another handle to the same cache.
pub struct ValueCache<V> {
    state: Arc<Mutex<State<V>>>,

    /// The most encoded bytes of values to hold.
    max_bytes: usize,

    /// Clones a cached value for a reader.
    clone: fn(&V) -> V,
}

impl<V> Clone for ValueCache<V> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            max_bytes: self.max_bytes,
            clone: self.clone,
        }
    }
}

impl<V: Clone> ValueCache<V> {
    /// Create a cache that holds up to `capacity` values.
    ///
    /// Appended values use only the cache's main queue, which takes all but about a tenth of
    /// `capacity`. The rest holds values read after a miss, on probation.
    ///
    /// Each value costs the memory it keeps alive, which can exceed its encoded size when, for
    /// example, it holds a slice of a larger buffer.
    ///
    /// A hit returns a clone of the cached value, made while other users of the cache wait.
    /// Cloning should therefore be cheap and must not use the cache.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self::bounded(Capacity {
            values: capacity,
            bytes: NonZeroUsize::MAX,
        })
    }

    /// Create a cache like [Self::new] that also bounds the bytes of the values it holds.
    ///
    /// When values must leave to fit the bytes, those on probation leave first while they are at
    /// least a tenth of the values held.
    pub fn bounded(capacity: Capacity) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                values: Cache::new(capacity.values),
                keys: BTreeSet::new(),
                next_id: 0,
                stats: Stats::default(),
            })),
            max_bytes: capacity.bytes.get(),
            clone: V::clone,
        }
    }
}

impl<V> ValueCache<V> {
    /// Returns the cache's activity counts.
    pub fn stats(&self) -> Stats {
        let state = self.state.lock();
        Stats {
            entries: state.values.len(),
            ..state.stats
        }
    }

    /// Lease an identity for a journal. Dropping the lease removes the journal's values.
    pub(crate) fn lease(&self) -> Lease<V> {
        let id = {
            let mut state = self.state.lock();
            let id = state.next_id;
            state.next_id += 1;
            id
        };
        Lease {
            cache: self.clone(),
            id,
            min_section: AtomicU64::new(0),
        }
    }
}

/// A journal's identity in a [ValueCache].
pub(crate) struct Lease<V> {
    cache: ValueCache<V>,
    id: u64,

    /// Values of sections below this are not cached. Accessed only while holding the cache's lock,
    /// so a fill either sees a prune's floor or finishes before that prune removes values.
    min_section: AtomicU64,
}

impl<V> Lease<V> {
    /// Returns the cache this lease is from.
    pub(crate) const fn cache(&self) -> &ValueCache<V> {
        &self.cache
    }

    /// Returns a clone of the value in the frame of `size` bytes at `offset` in `section`, if
    /// cached.
    pub(crate) fn get(&self, section: u64, offset: u64, size: u32) -> Option<V> {
        let mut state = self.cache.state.lock();
        let State { values, stats, .. } = &mut *state;
        let Some(Some(entry)) = values.get(&(self.id, section, offset, size)) else {
            stats.misses += 1;
            return None;
        };
        stats.hits += 1;
        Some((self.cache.clone)(&entry.value))
    }

    /// Cache a clone of `value`, which encodes to `bytes` bytes and was just appended in a frame of
    /// `size` bytes at `offset` in `section`.
    pub(crate) fn append(&self, section: u64, offset: u64, size: u32, bytes: usize, value: &V) {
        let key = (self.id, section, offset, size);
        let entry = (bytes <= self.cache.max_bytes).then(|| Entry {
            value: (self.cache.clone)(value),
            bytes,
        });

        // Take the values this one displaces, if any, and drop them after releasing the lock.
        let displaced = {
            let mut state = self.cache.state.lock();

            // A location appended again takes the new value.
            let stale = if state.keys.contains(&key) {
                state.remove(key..=key)
            } else {
                Vec::new()
            };
            if let Some(entry) = entry {
                let evicted = state.make_room(self.cache.max_bytes, bytes);
                let ExpectedEntry {
                    value: slot, prior, ..
                } = state
                    .values
                    .get_or_insert_mut_expected_with_prior_key(key, || None);

                // A reused slot holds the value of the entry it last held.
                let replaced = slot.replace(entry);
                state.record(key, bytes, replaced.as_ref(), prior);
                state.stats.appended += 1;
                (stale, evicted, replaced)
            } else {
                (stale, Vec::new(), None)
            }
        };
        drop(displaced);
    }

    /// Cache a clone of `value`, which encodes to `bytes` bytes and was just read from the frame of
    /// `size` bytes at `offset` in `section` after a miss.
    pub(crate) fn fill(&self, section: u64, offset: u64, size: u32, bytes: usize, value: &V) {
        if bytes > self.cache.max_bytes {
            return;
        }
        let key = (self.id, section, offset, size);
        let entry = Entry {
            value: (self.cache.clone)(value),
            bytes,
        };

        // Take the values this one displaces, if any, and drop them after releasing the lock.
        let displaced = {
            let mut state = self.cache.state.lock();

            // The section may have been pruned during the read, or another read of this location
            // may have filled it first.
            if section < self.min_section.load(Ordering::Relaxed) || state.values.contains(&key) {
                return;
            }
            let evicted = state.make_room(self.cache.max_bytes, bytes);
            let SlotEntry {
                value: slot, prior, ..
            } = state.values.get_or_insert_mut_with_prior_key(key, || None);

            // A reused slot holds the value of the entry it last held.
            let replaced = slot.replace(entry);
            state.record(key, bytes, replaced.as_ref(), prior);
            state.stats.filled += 1;
            (evicted, replaced)
        };
        drop(displaced);
    }

    /// Remove this journal's values in the sections of `sections`.
    fn remove(&self, sections: RangeInclusive<u64>) {
        let range =
            (self.id, *sections.start(), 0, 0)..=(self.id, *sections.end(), u64::MAX, u32::MAX);

        // Remove a batch at a time, dropping each after releasing the lock, so a large removal
        // never holds up the cache's other users for long. A short batch is the last.
        loop {
            let removed = self.cache.state.lock().remove(range.clone());
            if removed.len() < REMOVE_BATCH {
                return;
            }
        }
    }

    /// Remove the values of sections below `min`, and cache no more of them.
    pub(crate) fn prune(&self, min: u64) {
        if let Some(last) = min.checked_sub(1) {
            {
                let _state = self.cache.state.lock();
                self.min_section.fetch_max(min, Ordering::Relaxed);
            }
            self.remove(0..=last);
        }
    }

    /// Remove the values of `section`.
    pub(crate) fn remove_section(&self, section: u64) {
        self.remove(section..=section);
    }
}

impl<V> Drop for Lease<V> {
    fn drop(&mut self) {
        self.remove(0..=u64::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::{NZUsize, test_rng};
    use rand::RngExt as _;
    use std::collections::{HashMap, HashSet};

    /// The frame size of every value these tests cache.
    const SIZE: u32 = 12;

    /// The encoded size of every value these tests cache.
    const BYTES: usize = 8;

    /// Random operations keep the counts, keys and bytes consistent with the values held, and a
    /// hit serves the last value stored at its location.
    #[test]
    fn test_random_operations_keep_accounting() {
        const MAX_VALUES: usize = 24;
        const MAX_BYTES: usize = 200;

        let mut rng = test_rng();
        let cache = ValueCache::<u64>::bounded(Capacity {
            values: NZUsize!(MAX_VALUES),
            bytes: NZUsize!(MAX_BYTES),
        });
        let mut leases = [cache.lease(), cache.lease()];
        let mut stored = HashMap::new();

        // The locations whose last value entered after a miss, and the hits they served.
        let mut filled = HashSet::new();
        let mut filled_hits = 0;
        for value in 0..20_000u64 {
            let journal = rng.random_range(0..leases.len());
            let section = rng.random_range(0..4);
            let offset = rng.random_range(0..16);
            let lease = &leases[journal];
            let location = (lease.id, section, offset);
            match rng.random_range(0..100) {
                0..40 => {
                    // Some values exceed the whole byte limit.
                    let bytes = rng.random_range(1..MAX_BYTES + 20);
                    lease.append(section, offset, SIZE, bytes, &value);
                    stored.insert(location, value);
                    filled.remove(&location);
                }
                40..90 => match lease.get(section, offset, SIZE) {
                    Some(hit) => {
                        assert_eq!(Some(&hit), stored.get(&location));
                        filled_hits += usize::from(filled.contains(&location));
                    }
                    None => {
                        let bytes = rng.random_range(1..40);
                        let value = *stored.entry(location).or_insert(value);
                        lease.fill(section, offset, SIZE, bytes, &value);
                        filled.insert(location);
                    }
                },
                90..95 => lease.remove_section(section),
                95..98 => {
                    // Reads of a pruned section no longer enter the cache.
                    lease.prune(section);
                    if let Some(pruned) = section.checked_sub(1) {
                        lease.fill(pruned, offset, SIZE, 1, &value);
                        assert_eq!(lease.get(pruned, offset, SIZE), None);
                    }
                }
                _ => leases[journal] = cache.lease(),
            }

            let state = cache.state.lock();
            let held = state.keys.iter().map(|key| {
                let entry = state.values.peek(key).and_then(Option::as_ref);
                entry.expect("a tracked key must have a value").bytes
            });
            assert_eq!(held.sum::<usize>(), state.stats.bytes);
            assert_eq!(state.keys.len(), state.values.len());
            assert!(state.stats.bytes <= MAX_BYTES);
        }
        let stats = cache.stats();
        assert!(stats.evictions > 0 && filled_hits > 0);
    }

    #[test]
    fn test_appended_and_filled_values() {
        let cache = ValueCache::<u64>::new(NZUsize!(4));
        let lease = cache.lease();
        lease.append(0, 0, SIZE, BYTES, &10);
        lease.append(0, 1, SIZE, BYTES, &11);
        assert_eq!(lease.get(0, 0, SIZE), Some(10));

        // A read of a cached location at another size misses.
        assert_eq!(lease.get(0, 0, SIZE + 1), None);

        // A miss serves nothing until the value read from the journal fills it.
        assert_eq!(lease.get(0, 2, SIZE), None);
        lease.fill(0, 2, SIZE, BYTES, &12);
        assert_eq!(lease.get(0, 2, SIZE), Some(12));

        // Appending a location again replaces its value.
        lease.append(0, 1, SIZE, BYTES, &21);
        assert_eq!(lease.get(0, 1, SIZE), Some(21));
        assert_eq!(
            cache.stats(),
            Stats {
                hits: 3,
                misses: 2,
                appended: 3,
                filled: 1,
                evictions: 0,
                entries: 3,
                bytes: 3 * BYTES,
            }
        );
    }

    #[test]
    fn test_appends_beyond_capacity_reuse_slots() {
        let cache = ValueCache::<u64>::new(NZUsize!(4));
        let lease = cache.lease();
        for offset in 0..10 {
            lease.append(0, offset, SIZE, BYTES, &offset);
        }

        // Appended values never use the probation queue, which takes one of the four slots. Every
        // resident holds the value appended at its own location, not one evicted from its slot.
        let resident: Vec<_> = (0..10)
            .filter_map(|offset| lease.get(0, offset, SIZE).map(|value| (offset, value)))
            .collect();
        assert_eq!(resident.len(), 3);
        assert!(resident.iter().all(|(offset, value)| offset == value));
        let stats = cache.stats();
        assert_eq!((stats.appended, stats.evictions, stats.entries), (10, 7, 3));

        // An evicted value leaves no key behind.
        assert_eq!(cache.state.lock().keys.len(), stats.entries);
    }

    #[test]
    fn test_scan_keeps_appended_values() {
        let cache = ValueCache::<u64>::new(NZUsize!(20));
        let lease = cache.lease();
        for offset in 0..10 {
            lease.append(0, offset, SIZE, BYTES, &offset);
        }

        // A pass over many old values fills the cache, then replaces only values on probation.
        for offset in 100..200 {
            assert_eq!(lease.get(1, offset, SIZE), None);
            lease.fill(1, offset, SIZE, BYTES, &offset);
        }
        for offset in 0..10 {
            assert_eq!(lease.get(0, offset, SIZE), Some(offset));
        }
        let stats = cache.stats();
        assert_eq!(stats.entries, 20);
        assert_eq!(stats.evictions, 90);

        // Removal finds every value still cached, and none of those evicted.
        assert_eq!(cache.state.lock().keys.len(), 20);
        lease.remove_section(1);
        assert_eq!(cache.stats().entries, 10);
        drop(lease);
        let state = cache.state.lock();
        assert_eq!((state.values.len(), state.keys.len()), (0, 0));
    }

    #[test]
    fn test_bytes_bound_values_of_different_sizes() {
        let cache = ValueCache::<Arc<u64>>::bounded(Capacity {
            values: NZUsize!(40),
            bytes: NZUsize!(100),
        });
        let lease = cache.lease();
        let first = Arc::new(0);
        lease.append(0, 0, SIZE, 60, &first);
        lease.append(0, 1, SIZE, 40, &Arc::new(1));
        assert_eq!((cache.stats().entries, cache.stats().bytes), (2, 100));

        // One large value takes the place of both, which are dropped now.
        lease.append(0, 2, SIZE, 90, &Arc::new(2));
        assert_eq!(Arc::strong_count(&first), 1);
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.bytes, stats.evictions), (1, 90, 2));

        // A value larger than the bound displaces nothing.
        lease.append(0, 3, SIZE, 101, &Arc::new(3));
        lease.fill(0, 4, SIZE, 101, &Arc::new(4));
        assert_eq!(lease.get(0, 3, SIZE), None);
        assert_eq!(lease.get(0, 4, SIZE), None);
        assert_eq!(lease.get(0, 2, SIZE).as_deref(), Some(&2));

        // Appended again at another encoded size, a location is counted once.
        lease.append(0, 2, SIZE, 30, &Arc::new(5));
        assert_eq!((cache.stats().entries, cache.stats().bytes), (1, 30));

        // Removal returns the bytes.
        lease.remove_section(0);
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.bytes), (0, 0));
        assert_eq!(cache.state.lock().keys.len(), 0);
    }

    #[test]
    fn test_scan_keeps_appended_values_within_bytes() {
        let cache = ValueCache::<u64>::bounded(Capacity {
            values: NZUsize!(40),
            bytes: NZUsize!(20 * BYTES),
        });
        let lease = cache.lease();
        for offset in 0..18 {
            lease.append(0, offset, SIZE, BYTES, &offset);
        }
        for offset in 100..200 {
            lease.fill(1, offset, SIZE, BYTES, &offset);
        }
        for offset in 0..18 {
            assert_eq!(lease.get(0, offset, SIZE), Some(offset));
        }
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.bytes), (20, 20 * BYTES));
        assert_eq!(cache.state.lock().keys.len(), 20);
    }

    #[test]
    fn test_removed_values_are_dropped() {
        let cache = ValueCache::<Arc<u64>>::new(NZUsize!(4));
        let lease = cache.lease();
        let value = Arc::new(7);
        lease.append(0, 0, SIZE, BYTES, &value);
        assert_eq!(Arc::strong_count(&value), 2);

        // Pruning frees the value now, not when its slot is next reused.
        lease.prune(1);
        assert_eq!(Arc::strong_count(&value), 1);
        assert_eq!(cache.stats().entries, 0);
    }

    #[test]
    fn test_removal_spans_batches() {
        let cache = ValueCache::<u64>::new(NZUsize!(4 * REMOVE_BATCH));
        let lease = cache.lease();
        let other = cache.lease();
        other.append(0, 0, SIZE, BYTES, &1);
        for offset in 0..3 * REMOVE_BATCH as u64 {
            lease.append(0, offset, SIZE, BYTES, &offset);
        }
        assert_eq!(cache.stats().entries, 3 * REMOVE_BATCH + 1);

        // One removal takes out more values than it removes each time it holds the lock.
        lease.prune(1);
        assert_eq!(cache.stats().entries, 1);
        assert_eq!(other.get(0, 0, SIZE), Some(1));
    }

    #[test]
    fn test_prune_remove_and_drop_scope_to_lease() {
        let cache = ValueCache::<u64>::new(NZUsize!(100));
        let first = cache.lease();
        let second = cache.lease();
        for section in 0..4 {
            first.append(section, 0, SIZE, BYTES, &section);
            second.append(section, 0, SIZE, BYTES, &(section + 10));
        }

        first.prune(2);
        assert_eq!(first.get(1, 0, SIZE), None);
        assert_eq!(first.get(2, 0, SIZE), Some(2));
        assert_eq!(second.get(1, 0, SIZE), Some(11));

        first.remove_section(3);
        assert_eq!(first.get(3, 0, SIZE), None);
        assert_eq!(second.get(3, 0, SIZE), Some(13));

        drop(first);
        let stats = cache.stats();
        assert_eq!(stats.entries, 4);
        assert_eq!(stats.evictions, 0);
        assert_eq!(second.get(0, 0, SIZE), Some(10));
    }
}
