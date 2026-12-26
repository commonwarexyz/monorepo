//! A bounded cache of decoded values, shared by the value journals given it.
//!
//! A [Glob](super::glob::Glob) keeps the values it appends and the values it reads in its cache,
//! so a later read of one needs no I/O, checksum or decode. On a miss, the journal reads the value
//! through its write buffer, checks and decodes it, and caches it. Journals of one value type can
//! share a cache, and with it one capacity.
//!
//! The cache replaces values with [Clock2Q+](commonware_utils::cache), which favors recently
//! appended values and limits how much a sequential scan of older values can displace. Pruning or
//! removing a section drops its values, and dropping a journal and the readers it captured drops
//! all of its values.

use commonware_utils::{
    cache::{Cache, ExpectedEntry, SlotEntry},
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

    /// Whether the value entered after a read missed it, rather than when appended.
    filled: bool,
}

/// Counts of a [ValueCache]'s activity since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Reads served from the cache.
    pub hits: u64,

    /// Reads served by values that entered after a read missed them.
    pub filled_hits: u64,

    /// Reads the cache could not serve.
    pub misses: u64,

    /// Values that entered when appended.
    pub appended: u64,

    /// Values that entered after a read missed them.
    pub filled: u64,

    /// Values replaced to stay within the capacity.
    pub evictions: u64,

    /// Values in the cache now.
    pub entries: usize,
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
            removed.push(self.values.get_mut(&key).and_then(Option::take));
            self.values.remove(&key);
        }
        removed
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

    /// Clones a cached value for a reader.
    clone: fn(&V) -> V,
}

impl<V> Clone for ValueCache<V> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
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
        Self {
            state: Arc::new(Mutex::new(State {
                values: Cache::new(capacity),
                keys: BTreeSet::new(),
                next_id: 0,
                stats: Stats::default(),
            })),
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
        if entry.filled {
            stats.filled_hits += 1;
        }
        Some((self.cache.clone)(&entry.value))
    }

    /// Cache a clone of `value`, just appended in a frame of `size` bytes at `offset` in
    /// `section`.
    pub(crate) fn append(&self, section: u64, offset: u64, size: u32, value: &V) {
        let key = (self.id, section, offset, size);
        let entry = Entry {
            value: (self.cache.clone)(value),
            filled: false,
        };

        // Take the value this one replaces, if any, and drop it after releasing the lock.
        let replaced = {
            let mut state = self.cache.state.lock();
            let State {
                values,
                keys,
                stats,
                ..
            } = &mut *state;

            // A location appended again keeps its place and takes the new value. Moving it to
            // the main queue could evict another value without dropping it.
            if let Some(slot) = values.get_mut(&key) {
                slot.replace(entry)
            } else {
                let ExpectedEntry {
                    value: slot, prior, ..
                } = values.get_or_insert_mut_expected_with_prior_key(key, || None);

                // A reused slot holds the value of the entry it last held.
                let replaced = slot.replace(entry);
                keys.insert(key);
                stats.appended += 1;

                // The slot's last entry, if still cached, was evicted to make room.
                if let Some(evicted) = prior {
                    keys.remove(&evicted);
                    stats.evictions += 1;
                }
                replaced
            }
        };
        drop(replaced);
    }

    /// Cache a clone of `value`, just read from the frame of `size` bytes at `offset` in
    /// `section` after a miss.
    pub(crate) fn fill(&self, section: u64, offset: u64, size: u32, value: &V) {
        let key = (self.id, section, offset, size);
        let entry = Entry {
            value: (self.cache.clone)(value),
            filled: true,
        };

        // Take the value this one replaces, if any, and drop it after releasing the lock.
        let replaced = {
            let mut state = self.cache.state.lock();
            let State {
                values,
                keys,
                stats,
                ..
            } = &mut *state;

            // The section was pruned during the read, or another read of this location filled it
            // first.
            if section < self.min_section.load(Ordering::Relaxed) || values.contains(&key) {
                return;
            }
            let SlotEntry {
                value: slot, prior, ..
            } = values.get_or_insert_mut_with_prior_key(key, || None);

            // A reused slot holds the value of the entry it last held.
            let replaced = slot.replace(entry);
            keys.insert(key);
            stats.filled += 1;

            // The slot's last entry, if still cached, was evicted to make room.
            if let Some(evicted) = prior {
                keys.remove(&evicted);
                stats.evictions += 1;
            }
            replaced
        };
        drop(replaced);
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
    use commonware_utils::NZUsize;

    /// The frame size of every value these tests cache.
    const SIZE: u32 = 12;

    #[test]
    fn test_appended_and_filled_values() {
        let cache = ValueCache::<u64>::new(NZUsize!(4));
        let lease = cache.lease();
        lease.append(0, 0, SIZE, &10);
        lease.append(0, 1, SIZE, &11);
        assert_eq!(lease.get(0, 0, SIZE), Some(10));

        // A read of a cached location at another size misses.
        assert_eq!(lease.get(0, 0, SIZE + 1), None);

        // A miss serves nothing until the value read from the journal fills it.
        assert_eq!(lease.get(0, 2, SIZE), None);
        lease.fill(0, 2, SIZE, &12);
        assert_eq!(lease.get(0, 2, SIZE), Some(12));

        // Appending a location again replaces its value.
        lease.append(0, 1, SIZE, &21);
        assert_eq!(lease.get(0, 1, SIZE), Some(21));
        assert_eq!(
            cache.stats(),
            Stats {
                hits: 3,
                filled_hits: 1,
                misses: 2,
                appended: 2,
                filled: 1,
                evictions: 0,
                entries: 3,
            }
        );
    }

    #[test]
    fn test_appends_beyond_capacity_reuse_slots() {
        let cache = ValueCache::<u64>::new(NZUsize!(4));
        let lease = cache.lease();
        for offset in 0..10 {
            lease.append(0, offset, SIZE, &offset);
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
            lease.append(0, offset, SIZE, &offset);
        }

        // A pass over many old values fills the cache, then replaces only values on probation.
        for offset in 100..200 {
            assert_eq!(lease.get(1, offset, SIZE), None);
            lease.fill(1, offset, SIZE, &offset);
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
    fn test_removed_values_are_dropped() {
        let cache = ValueCache::<Arc<u64>>::new(NZUsize!(4));
        let lease = cache.lease();
        let value = Arc::new(7);
        lease.append(0, 0, SIZE, &value);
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
        other.append(0, 0, SIZE, &1);
        for offset in 0..3 * REMOVE_BATCH as u64 {
            lease.append(0, offset, SIZE, &offset);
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
            first.append(section, 0, SIZE, &section);
            second.append(section, 0, SIZE, &(section + 10));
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
