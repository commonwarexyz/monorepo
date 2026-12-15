//! Spilled storage for an over-full partition of a partitioned ordered index.
//!
//! When an inline sorted-array [`super::partition::Partition`] reaches `SPILL_THRESHOLD`, its
//! entries convert into a [`SpilledPartition`]: the first value of each distinct translated key
//! lives directly in a `BTreeMap<K, V>`, while any additional colliding values for that key (run
//! offsets `1..`, in run order) live in an auxiliary `BTreeMap<K, Vec<V>>`.
//!
//! Storing singleton values inline in `BTreeMap<K, V>` (matching [`crate::index::ordered::Index`])
//! eliminates the per-key heap allocation and wide `Vec` header of `BTreeMap<K, Vec<V>>`. In the
//! collision-free common case `overflow` stays empty with zero heap allocations.

use std::{
    collections::{BTreeMap, btree_map},
    ops::Bound,
};

/// Contiguous or two-segment view of a translated key's value run.
///
/// Inline partitions and collision-free spilled keys hold all values in `head` (with `tail`
/// empty); a colliding spilled key splits its first value into `head` and its remaining values
/// into `tail`. Whenever the run is non-empty, `head` is non-empty.
pub(super) struct ValueRun<'a, V> {
    head: &'a [V],
    tail: &'a [V],
}

impl<V> Clone for ValueRun<'_, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V> Copy for ValueRun<'_, V> {}

impl<'a, V> ValueRun<'a, V> {
    /// An empty value run.
    pub(super) const fn empty() -> Self {
        Self {
            head: &[],
            tail: &[],
        }
    }

    /// A value run backed by a single contiguous slice (inline partition).
    pub(super) const fn slice(values: &'a [V]) -> Self {
        Self {
            head: values,
            tail: &[],
        }
    }

    /// The first value in the run, if non-empty.
    #[inline]
    pub(super) const fn first(self) -> Option<&'a V> {
        self.head.first()
    }

    /// Iterate every value in the run in run order.
    #[inline]
    pub(super) fn iter(self) -> std::iter::Chain<std::slice::Iter<'a, V>, std::slice::Iter<'a, V>> {
        self.head.iter().chain(self.tail.iter())
    }
}

/// A spilled partition's entries: the first value of each translated key lives inline in `map`,
/// while colliding values (run index `1..`, in run order) live in `overflow`.
///
/// Invariants:
/// - Every present key has its first value (`off == 0`) in `map`.
/// - `overflow` holds an entry for `k` iff `k` has more than one value; every `Vec` in `overflow`
///   is non-empty and stores `run[1..]` in run order.
/// - `overflow` is empty whenever `map` is empty.
pub(super) struct SpilledPartition<K, V> {
    map: BTreeMap<K, V>,
    overflow: BTreeMap<K, Vec<V>>,
}

impl<K, V> Default for SpilledPartition<K, V> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
            overflow: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Copy, V> SpilledPartition<K, V> {
    /// Build a spilled partition from `(key, value)` entries in sorted key / run order.
    ///
    /// The first value of each distinct key goes directly into `map` (bulk-built by
    /// `BTreeMap::from_iter` with zero per-key heap allocations); subsequent colliding values for
    /// the same key go into `overflow` in run order.
    pub(super) fn from_sorted(entries: impl IntoIterator<Item = (K, V)>) -> Self {
        let mut overflow: BTreeMap<K, Vec<V>> = BTreeMap::new();
        let mut prev: Option<K> = None;
        let map: BTreeMap<K, V> = entries
            .into_iter()
            .filter_map(|(k, v)| {
                if prev == Some(k) {
                    overflow.entry(k).or_default().push(v);
                    None
                } else {
                    prev = Some(k);
                    Some((k, v))
                }
            })
            .collect();
        Self { map, overflow }
    }

    /// Whether the spilled partition holds no keys.
    pub(super) fn is_empty(&self) -> bool {
        debug_assert!(!self.map.is_empty() || self.overflow.is_empty());
        self.map.is_empty()
    }

    /// Whether `k` is present in this spilled partition.
    pub(super) fn contains_key(&self, k: &K) -> bool {
        self.map.contains_key(k)
    }

    /// Combine a key's inline head value with any overflow tail.
    fn pair<'a>(&'a self, k: &K, head: &'a V) -> ValueRun<'a, V> {
        let tail: &[V] = if self.overflow.is_empty() {
            &[]
        } else {
            self.overflow.get(k).map_or(&[], Vec::as_slice)
        };
        ValueRun {
            head: std::slice::from_ref(head),
            tail,
        }
    }

    /// The values associated with `k` in run order (empty if absent).
    pub(super) fn values(&self, k: &K) -> ValueRun<'_, V> {
        self.map
            .get(k)
            .map_or(ValueRun::empty(), |head| self.pair(k, head))
    }

    /// Values of the lexicographically smallest key (None if empty).
    pub(super) fn first(&self) -> Option<ValueRun<'_, V>> {
        self.map
            .first_key_value()
            .map(|(k, head)| self.pair(k, head))
    }

    /// Values of the lexicographically largest key (None if empty).
    pub(super) fn last(&self) -> Option<ValueRun<'_, V>> {
        self.map
            .last_key_value()
            .map(|(k, head)| self.pair(k, head))
    }

    /// Values of the smallest key strictly greater than `k`.
    pub(super) fn next_after(&self, k: &K) -> Option<ValueRun<'_, V>> {
        self.map
            .range((Bound::Excluded(*k), Bound::Unbounded))
            .next()
            .map(|(next_k, head)| self.pair(next_k, head))
    }

    /// Values of the largest key strictly less than `k`.
    pub(super) fn prev_before(&self, k: &K) -> Option<ValueRun<'_, V>> {
        self.map
            .range((Bound::Unbounded, Bound::Excluded(*k)))
            .next_back()
            .map(|(prev_k, head)| self.pair(prev_k, head))
    }

    /// Visit every value held by the spilled partition, in unspecified order.
    pub(super) fn for_each_value(&self, mut f: impl FnMut(&V)) {
        for v in self.map.values() {
            f(v);
        }
        for vals in self.overflow.values() {
            for v in vals {
                f(v);
            }
        }
    }

    /// Append `value` to `k`'s run, returning `true` if this created `k` (its first value).
    pub(super) fn push(&mut self, k: K, value: V) -> bool {
        match self.map.entry(k) {
            btree_map::Entry::Vacant(v) => {
                v.insert(value);
                true
            }
            btree_map::Entry::Occupied(_) => {
                self.overflow.entry(k).or_default().push(value);
                false
            }
        }
    }

    /// Remove every value associated with `k`, returning the number of values removed.
    pub(super) fn remove_key(&mut self, k: &K) -> usize {
        if self.map.remove(k).is_none() {
            return 0;
        }
        let extra = if self.overflow.is_empty() {
            0
        } else {
            self.overflow.remove(k).map_or(0, |v| v.len())
        };
        1 + extra
    }

    /// The number of values in `k`'s run (zero if `k` is absent).
    pub(super) fn run_len(&self, k: &K) -> usize {
        if !self.map.contains_key(k) {
            return 0;
        }
        1 + if self.overflow.is_empty() {
            0
        } else {
            self.overflow.get(k).map_or(0, Vec::len)
        }
    }

    /// The value at run offset `off` for `k`. The caller ensures `off < run_len(k)`.
    pub(super) fn get_at(&self, k: &K, off: usize) -> &V {
        if off == 0 {
            self.map
                .get(k)
                .expect("active cursor must reference a present key")
        } else {
            &self
                .overflow
                .get(k)
                .expect("active cursor offset must be within the key's run")[off - 1]
        }
    }

    /// Overwrite the value at run offset `off` for `k`. The caller ensures `off < run_len(k)`.
    pub(super) fn set_at(&mut self, k: &K, off: usize, value: V) {
        if off == 0 {
            *self
                .map
                .get_mut(k)
                .expect("active cursor must reference a present key") = value;
        } else {
            self.overflow
                .get_mut(k)
                .expect("active cursor offset must be within the key's run")[off - 1] = value;
        }
    }

    /// Insert `value` at run offset `off` for `k`, returning `true` if this created `k`.
    pub(super) fn insert_at(&mut self, k: K, off: usize, value: V) -> bool {
        match self.map.entry(k) {
            btree_map::Entry::Vacant(v) => {
                debug_assert_eq!(off, 0);
                v.insert(value);
                true
            }
            btree_map::Entry::Occupied(mut e) => {
                if off == 0 {
                    let old = std::mem::replace(e.get_mut(), value);
                    self.overflow.entry(k).or_default().insert(0, old);
                } else {
                    self.overflow.entry(k).or_default().insert(off - 1, value);
                }
                false
            }
        }
    }

    /// Remove the value at run offset `off` for `k`, returning `true` if that emptied (and so
    /// removed) `k`.
    pub(super) fn remove_at(&mut self, k: &K, off: usize) -> bool {
        if off == 0 {
            if !self.overflow.is_empty()
                && let btree_map::Entry::Occupied(mut tail) = self.overflow.entry(*k)
            {
                let promoted = tail.get_mut().remove(0);
                if tail.get().is_empty() {
                    tail.remove();
                }
                *self
                    .map
                    .get_mut(k)
                    .expect("active cursor must reference a present key") = promoted;
                return false;
            }
            let removed = self.map.remove(k);
            debug_assert!(
                removed.is_some(),
                "active cursor must reference a present key"
            );
            return true;
        }

        let btree_map::Entry::Occupied(mut tail) = self.overflow.entry(*k) else {
            unreachable!("active cursor offset must be within the key's run")
        };
        tail.get_mut().remove(off - 1);
        if tail.get().is_empty() {
            tail.remove();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spilled_from_sorted_singletons_and_collisions() {
        // Singleton-only spill keeps overflow empty.
        let singletons = SpilledPartition::from_sorted([(10u16, 1u64), (20, 2), (30, 3)]);
        assert!(singletons.overflow.is_empty());
        assert_eq!(
            singletons.values(&10).iter().copied().collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(
            singletons.values(&20).iter().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            singletons.values(&30).iter().copied().collect::<Vec<_>>(),
            vec![3]
        );
        assert_eq!(
            singletons.values(&25).iter().copied().collect::<Vec<_>>(),
            Vec::<u64>::new()
        );

        // Colliding runs land in overflow in run order while singletons stay inline.
        let mixed = SpilledPartition::from_sorted([
            (10u16, 1u64),
            (10, 11),
            (10, 111),
            (20, 2),
            (30, 3),
            (30, 33),
        ]);
        assert_eq!(mixed.overflow.len(), 2);
        assert!(!mixed.overflow.contains_key(&20));
        assert_eq!(
            mixed.values(&10).iter().copied().collect::<Vec<_>>(),
            vec![1, 11, 111]
        );
        assert_eq!(
            mixed.values(&20).iter().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            mixed.values(&30).iter().copied().collect::<Vec<_>>(),
            vec![3, 33]
        );
        assert_eq!(
            mixed.first().unwrap().iter().copied().collect::<Vec<_>>(),
            vec![1, 11, 111]
        );
        assert_eq!(
            mixed.last().unwrap().iter().copied().collect::<Vec<_>>(),
            vec![3, 33]
        );
        assert_eq!(
            mixed
                .next_after(&10)
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            mixed
                .next_after(&20)
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![3, 33]
        );
        assert_eq!(
            mixed
                .prev_before(&20)
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![1, 11, 111]
        );
    }

    #[test]
    fn test_spilled_remove_at_promotes_head_and_cleans_overflow() {
        let mut sp = SpilledPartition::<u16, u64>::default();
        assert!(sp.push(10, 1));
        assert!(!sp.push(10, 2));
        assert!(!sp.push(10, 3));
        assert_eq!(sp.run_len(&10), 3);

        // Removing head (offset 0) promotes overflow[0] into map, preserving run order.
        assert!(!sp.remove_at(&10, 0));
        assert_eq!(
            sp.values(&10).iter().copied().collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(sp.run_len(&10), 2);
        assert_eq!(sp.overflow.len(), 1);

        // Removing offset 1 drains overflow and removes its empty entry.
        assert!(!sp.remove_at(&10, 1));
        assert_eq!(sp.values(&10).iter().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(sp.run_len(&10), 1);
        assert!(sp.overflow.is_empty());

        // Removing the sole remaining value deletes the key and empties the partition.
        assert!(sp.remove_at(&10, 0));
        assert!(sp.is_empty());
        assert!(sp.overflow.is_empty());
        assert_eq!(sp.run_len(&10), 0);
    }

    #[test]
    fn test_spilled_insert_at_and_set_at() {
        let mut sp = SpilledPartition::<u16, u64>::default();
        assert!(sp.insert_at(10, 0, 100));
        assert!(!sp.insert_at(10, 1, 300));
        assert!(!sp.insert_at(10, 1, 200));
        assert!(!sp.insert_at(10, 0, 50));
        assert_eq!(
            sp.values(&10).iter().copied().collect::<Vec<_>>(),
            vec![50, 100, 200, 300]
        );

        sp.set_at(&10, 0, 55);
        sp.set_at(&10, 2, 222);
        assert_eq!(*sp.get_at(&10, 0), 55);
        assert_eq!(*sp.get_at(&10, 2), 222);
        assert_eq!(
            sp.values(&10).iter().copied().collect::<Vec<_>>(),
            vec![55, 100, 222, 300]
        );

        assert_eq!(sp.remove_key(&10), 4);
        assert!(sp.is_empty());
        assert!(sp.overflow.is_empty());
    }
}
