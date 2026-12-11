//! The unordered variant of a partitioned index.

use crate::{
    index::{
        Cursor as _, Unordered as UnorderedTrait,
        partitioned::{PartitionRange, Partitioned, partition_index_and_sub_key},
        unordered::Index as UnorderedIndex,
    },
    translator::Translator,
};
use alloc::vec::Vec;
use commonware_parallel::Strategy;
use commonware_runtime::Metrics;
use commonware_utils::NZUsize;

/// A partitioned index that maps translated keys to values. The first `P` bytes of the
/// (untranslated) key are used to determine the partition, and the translator is used by the
/// partition-specific indices on the key after stripping this prefix. The value of `P` should be
/// small, typically 1 or 2. Anything larger than 3 will fail to compile.
pub struct Index<T: Translator, V: Send + Sync, const P: usize> {
    partitions: Vec<UnorderedIndex<T, V>>,
}

impl<T: Translator, V: Send + Sync, const P: usize> Index<T, V, P> {
    /// Create a new [Index] with the given translator and metrics registry.
    pub fn new(ctx: impl Metrics, translator: T) -> Self {
        let partition_count = 1 << (P * 8);
        let mut partitions = Vec::with_capacity(partition_count);
        for i in 0..partition_count {
            partitions.push(UnorderedIndex::new(
                ctx.child("partition").with_attribute("index", i),
                translator.clone(),
            ));
        }

        Self { partitions }
    }

    /// Get the partition for the given key, along with the prefix-stripped key for probing it.
    fn get_partition<'a>(&self, key: &'a [u8]) -> (&UnorderedIndex<T, V>, &'a [u8]) {
        let (i, sub_key) = partition_index_and_sub_key::<P>(key);

        (&self.partitions[i], sub_key)
    }

    /// Get the mutable partition for the given key, along with the prefix-stripped key for probing
    /// it.
    fn get_partition_mut<'a>(&mut self, key: &'a [u8]) -> (&mut UnorderedIndex<T, V>, &'a [u8]) {
        let (i, sub_key) = partition_index_and_sub_key::<P>(key);

        (&mut self.partitions[i], sub_key)
    }
}

impl<T: Translator, V: Send + Sync + 'static, const P: usize> Partitioned for Index<T, V, P> {
    type Range = RangeIndex<T, V, P>;

    fn partition_count(&self) -> usize {
        self.partitions.len()
    }

    fn partition_of(key: &[u8]) -> usize {
        partition_index_and_sub_key::<P>(key).0
    }

    /// The range allocates only `count` slots, so per-worker memory is the range rather than
    /// the full `2^(8*P)`.
    fn new_range(&self, offset: usize, count: usize) -> RangeIndex<T, V, P> {
        let partitions = (0..count)
            .map(|i| self.partitions[offset + i].empty())
            .collect();
        RangeIndex { partitions, offset }
    }

    /// Absorbs each slot's maps wholesale into the matching partition.
    fn install_range(&mut self, worker: RangeIndex<T, V, P>) {
        let lo = worker.offset;
        for (local, slot) in worker.partitions.into_iter().enumerate() {
            self.partitions[lo + local].absorb(slot);
        }
    }
}

/// A restricted view of an [Index] covering only a contiguous range of partitions, held by one
/// parallel index-build worker (created by [Index::new_range], folded back into a full index by
/// [Index::install_range]). It exposes only the cursor operations, which map a key's global
/// partition index to the worker's local slot. The other [UnorderedTrait] operations index
/// partitions globally and are deliberately unavailable, so they cannot be miscalled on a worker.
pub(crate) struct RangeIndex<T: Translator, V: Send + Sync, const P: usize> {
    /// The worker's partition slots, addressed by local slot (`global partition - offset`).
    partitions: Vec<UnorderedIndex<T, V>>,

    /// The first global partition index the worker covers.
    offset: usize,
}

impl<T: Translator, V: Send + Sync, const P: usize> PartitionRange for RangeIndex<T, V, P> {
    type Value = V;
    type Cursor<'a>
        = <UnorderedIndex<T, V> as UnorderedTrait>::Cursor<'a>
    where
        Self: 'a;

    fn get_mut(&mut self, key: &[u8]) -> Option<Self::Cursor<'_>> {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        self.partitions[i - self.offset].get_mut(sub)
    }

    fn get_mut_or_insert(&mut self, key: &[u8], value: V) -> Option<Self::Cursor<'_>> {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        self.partitions[i - self.offset].get_mut_or_insert(sub, value)
    }

    fn for_each_value(&self, mut f: impl FnMut(&V)) {
        for partition in &self.partitions {
            partition.for_each_value(&mut f);
        }
    }
}

impl<T: Translator, V: Send + Sync, const P: usize> super::super::Factory for Index<T, V, P> {
    type Translator = T;

    fn new(ctx: impl commonware_runtime::Metrics, translator: T) -> Self {
        Self::new(ctx, translator)
    }
}

impl<T: Translator, V: Send + Sync, const P: usize> UnorderedTrait for Index<T, V, P> {
    type Value = V;
    type Cursor<'a>
        = <UnorderedIndex<T, V> as UnorderedTrait>::Cursor<'a>
    where
        Self: 'a;

    const PARALLEL_BATCH_UPDATES: bool = true;

    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a Self::Value> + 'a {
        let (partition, sub_key) = self.get_partition(key);

        partition.get(sub_key)
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        let (partition, sub_key) = self.get_partition_mut(key);

        partition.get_mut(sub_key)
    }

    fn get_mut_or_insert<'a>(
        &'a mut self,
        key: &[u8],
        value: Self::Value,
    ) -> Option<Self::Cursor<'a>> {
        let (partition, sub_key) = self.get_partition_mut(key);

        partition.get_mut_or_insert(sub_key, value)
    }

    fn insert(&mut self, key: &[u8], value: Self::Value) {
        let (partition, sub_key) = self.get_partition_mut(key);

        partition.insert(sub_key, value);
    }

    fn insert_and_retain(
        &mut self,
        key: &[u8],
        value: Self::Value,
        should_retain: impl FnMut(&Self::Value) -> bool,
    ) {
        let (partition, sub_key) = self.get_partition_mut(key);

        partition.insert_and_retain(sub_key, value, should_retain);
    }

    fn remove(&mut self, key: &[u8]) {
        let (partition, sub_key) = self.get_partition_mut(key);

        partition.remove(sub_key);
    }

    #[allow(clippy::type_complexity)]
    fn apply_batch_updates<S: Strategy>(
        &mut self,
        updates: &[(&[u8], Option<Self::Value>, Option<Self::Value>)],
        strategy: &S,
    ) where
        Self::Value: Copy + PartialEq,
    {
        const PARALLEL_THRESHOLD: usize = 512;
        const MAX_GROUPS: usize = 256;

        if updates.is_empty() {
            return;
        }
        let apply_one = |partition: &mut UnorderedIndex<T, V>,
                         sub_key: &[u8],
                         old_val: Option<V>,
                         new_val: Option<V>| {
            match (old_val, new_val) {
                (Some(old), Some(new)) => {
                    let mut cursor = partition
                        .get_mut(sub_key)
                        .expect("key should be known to exist");
                    assert!(
                        cursor.find(|&val| val == old),
                        "known key with given old_loc should have been found"
                    );
                    cursor.update(new);
                }
                (None, Some(new)) => partition.insert(sub_key, new),
                (Some(old), None) => {
                    let mut cursor = partition
                        .get_mut(sub_key)
                        .expect("key should be known to exist");
                    assert!(
                        cursor.find(|&val| val == old),
                        "known key with given old_loc should have been found"
                    );
                    cursor.delete();
                }
                (None, None) => {}
            }
        };

        let num_partitions = self.partitions.len();
        if updates.len() < PARALLEL_THRESHOLD || num_partitions <= 1 {
            for &(key, old_val, new_val) in updates {
                let (partition, sub_key) = self.get_partition_mut(key);
                apply_one(partition, sub_key, old_val, new_val);
            }
            return;
        }

        // Partition updates into at most 256 disjoint partition groups (1:1 for P=1,
        // 256-partition slabs for P>=2) and apply each group's slice in parallel.
        let group_count = num_partitions.min(MAX_GROUPS);
        let group_size = num_partitions / group_count;
        let group_shift = group_size.trailing_zeros();

        let grouped: Vec<Vec<Vec<(usize, &[u8], Option<V>, Option<V>)>>> =
            strategy.run_batches(updates.len(), NZUsize!(256), 64, |batches| {
                batches.map_collect_vec(
                    |ranges| ranges,
                    |range| {
                        let per_group = (range.len() / group_count).saturating_add(4);
                        let mut local: Vec<Vec<(usize, &[u8], Option<V>, Option<V>)>> = (0
                            ..group_count)
                            .map(|_| Vec::with_capacity(per_group))
                            .collect();
                        for &(key, old_val, new_val) in &updates[range] {
                            let (part_idx, sub_key) = partition_index_and_sub_key::<P>(key);
                            local[part_idx >> group_shift]
                                .push((part_idx, sub_key, old_val, new_val));
                        }
                        local
                    },
                )
            });

        let partitions_slice: &mut [UnorderedIndex<T, V>] = &mut self.partitions[..];
        strategy.run_batches(group_count, NZUsize!(1), 4096, |batches| {
            batches.map_collect_vec(
                |ranges| {
                    let mut rest = partitions_slice;
                    let mut work = Vec::with_capacity(ranges.len());
                    for range in ranges {
                        let (slice, tail) = rest.split_at_mut(range.len() * group_size);
                        rest = tail;
                        work.push((range, slice));
                    }
                    work
                },
                |(group_range, slice)| {
                    let base_part = group_range.start * group_size;
                    for g_idx in group_range {
                        for chunk in &grouped {
                            for &(part_idx, sub_key, old_val, new_val) in &chunk[g_idx] {
                                apply_one(
                                    &mut slice[part_idx - base_part],
                                    sub_key,
                                    old_val,
                                    new_val,
                                );
                            }
                        }
                    }
                },
            );
        });
    }

    #[cfg(test)]
    fn keys(&self) -> usize {
        // Note: this is really inefficient, but it's only used for testing.
        let mut keys = 0;
        for partition in &self.partitions {
            keys += partition.keys();
        }

        keys
    }

    #[cfg(test)]
    fn items(&self) -> usize {
        // Note: this is really inefficient, but it's only used for testing.
        let mut items = 0;
        for partition in &self.partitions {
            items += partition.items();
        }

        items
    }

    #[cfg(test)]
    fn pruned(&self) -> usize {
        // Note: this is really inefficient, but it's only used for testing.
        let mut pruned = 0;
        for partition in &self.partitions {
            pruned += partition.pruned();
        }

        pruned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::translator::OneCap;
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Runner as _, Supervisor as _, deterministic, telemetry::metrics::metric_samples,
    };

    /// A `P=1` index over `u64` values with a one-byte translator, so distinct keys sharing a
    /// partition and translated sub-key collide into an overflow chain.
    fn new_index(ctx: impl Metrics) -> Index<OneCap, u64, 1> {
        Index::new(ctx, OneCap)
    }

    /// A worker's value walk must visit every value it holds exactly once (inline values and
    /// overflow chains alike), since the index build derives the activity bitmap and
    /// active-key counts from it.
    #[test_traced]
    fn test_range_for_each_value_visits_all_values_once() {
        deterministic::Runner::default().start(|context| async move {
            let full = new_index(context.child("full"));

            // Two keys in partition 0x80 that collide on the one-byte translated sub-key (an
            // overflow chain), one distinct key beside them, and one key in partition 0x81.
            let mut worker = full.new_range(0x80, 2);
            assert!(worker.get_mut_or_insert(&[0x80, 0x01, 0xAA], 1).is_none());
            assert!(worker.get_mut_or_insert(&[0x80, 0x01, 0xBB], 2).is_some());
            {
                let mut cursor = worker.get_mut(&[0x80, 0x01, 0xBB]).unwrap();
                cursor.next();
                cursor.insert(2);
            }
            assert!(worker.get_mut_or_insert(&[0x80, 0x02], 3).is_none());
            assert!(worker.get_mut_or_insert(&[0x81, 0x07], 4).is_none());

            let mut seen = Vec::new();
            worker.for_each_value(|v| seen.push(*v));
            seen.sort_unstable();
            assert_eq!(seen, vec![1, 2, 3, 4]);
        });
    }

    /// Installing a worker with a nonzero offset must land its slots, with their inline values and
    /// overflow chains, at the global partitions `offset + local`. The key and item counts are
    /// live through the shared metrics, so the `get` asserts are what pin the moved contents.
    #[test_traced]
    fn test_install_range_nonzero_offset() {
        deterministic::Runner::default().start(|context| async move {
            let mut full = new_index(context.child("full"));

            // A worker covering global partitions [0x80, 0x82): two keys in partition 0x80, one
            // in 0x81.
            let mut worker = full.new_range(0x80, 2);
            assert!(worker.get_mut_or_insert(&[0x80, 0x01], 1).is_none());
            assert!(worker.get_mut_or_insert(&[0x80, 0x02], 2).is_none());
            assert!(worker.get_mut_or_insert(&[0x81, 0x07], 3).is_none());

            // A colliding key (same partition and translated sub-key as the first) joins the
            // first key's chain through the cursor, the same path the build worker's collision
            // resolution takes.
            {
                let mut cursor = worker.get_mut_or_insert(&[0x80, 0x01, 0xFF], 4).unwrap();
                while cursor.next().is_some() {}
                cursor.insert(4);
            }

            // Installing must remap the slots to the worker's global range and preserve every
            // value, including the chained one.
            full.install_range(worker);
            assert_eq!(full.keys(), 3);
            assert_eq!(full.items(), 4);
            assert_eq!(
                full.get(&[0x80, 0x01]).copied().collect::<Vec<_>>(),
                vec![1, 4]
            );
            assert_eq!(
                full.get(&[0x80, 0x02]).copied().collect::<Vec<_>>(),
                vec![2]
            );
            assert_eq!(
                full.get(&[0x81, 0x07]).copied().collect::<Vec<_>>(),
                vec![3]
            );
        });
    }

    /// A worker's cursor deletes (the parallel build's delete path) count on the covered
    /// partition's `pruned` metric as they happen, matching what the serial build records.
    #[test_traced]
    fn test_worker_prunes_count_live() {
        deterministic::Runner::default().start(|context| async move {
            let mut full = new_index(context.child("full"));
            assert_eq!(full.pruned(), 0);

            // Give one translated key two values, then delete both through a cursor. The worker
            // slots update their partitions' metrics directly, so the prunes count on the full
            // index immediately.
            let mut worker = full.new_range(0, full.partition_count());
            assert!(worker.get_mut_or_insert(&[0x10, 0x01], 1).is_none());
            {
                let mut cursor = worker.get_mut_or_insert(&[0x10, 0x01, 0xFF], 2).unwrap();
                while cursor.next().is_some() {}
                cursor.insert(2);
            }
            {
                let mut cursor = worker.get_mut(&[0x10, 0x01]).unwrap();
                while cursor.next().is_some() {
                    cursor.delete();
                }
            }
            assert_eq!(full.pruned(), 2);

            // Installing moves the structures without touching the already-live counts.
            full.install_range(worker);
            assert_eq!(full.pruned(), 2);
            assert_eq!(full.keys(), 0);
            assert_eq!(full.items(), 0);
        });
    }

    /// A worker's slots update their partitions' metrics without holding their registrations,
    /// so dropping the full index unregisters those metrics while the worker's range lives on.
    #[test_traced]
    fn test_range_does_not_hold_registrations() {
        deterministic::Runner::default().start(|context| async move {
            // The worker's insert counts on the full index's metrics as it happens.
            let full = new_index(context.child("full"));
            let mut worker = full.new_range(0, full.partition_count());
            assert!(worker.get_mut_or_insert(&[0x10, 0x01], 1).is_none());
            assert_eq!(full.keys(), 1);

            // Dropping the full index unregisters its metrics while the worker still holds its
            // slots. An index created again under the same names starts from zero and misses the
            // worker's later inserts.
            drop(full);
            let encoded = context.encode();
            for name in ["keys", "items", "pruned_total"] {
                assert!(
                    metric_samples(&encoded, name).next().is_none(),
                    "{name} must leave the registry"
                );
            }
            let fresh = new_index(context.child("full"));
            assert!(worker.get_mut_or_insert(&[0x20, 0x01], 2).is_none());
            assert_eq!(fresh.keys(), 0);
        });
    }

    #[test_traced]
    fn test_apply_batch_updates_matches_sequential() {
        deterministic::Runner::default().start(|context| async move {
            let mut seq_idx = new_index(context.child("seq"));
            let mut par_idx = new_index(context.child("par"));

            // Generate 1,024 keys spanning all 256 partitions with colliding sub-keys under OneCap.
            let keys: Vec<[u8; 4]> = (0..1024u32)
                .map(|i| {
                    [
                        (i & 0xFF) as u8,
                        ((i >> 8) & 0x03) as u8,
                        (i & 0xFF) as u8,
                        0,
                    ]
                })
                .collect();

            // Batch 1: insert all 1,024 keys.
            let inserts: Vec<(&[u8], Option<u64>, Option<u64>)> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| (k.as_slice(), None, Some(i as u64)))
                .collect();
            for &(k, _, new_val) in &inserts {
                seq_idx.insert(k, new_val.unwrap());
            }
            let rayon = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
            )
            .unwrap();
            par_idx.apply_batch_updates(&inserts, &rayon);

            // Batch 2: mix of updates, deletes, and new inserts above PARALLEL_THRESHOLD.
            let extra_keys: Vec<[u8; 4]> = (1024..1400u32)
                .map(|i| [(i & 0xFF) as u8, 0xFF, (i >> 8) as u8, 1])
                .collect();
            let mut mixed: Vec<(&[u8], Option<u64>, Option<u64>)> = Vec::new();
            for (i, k) in keys.iter().enumerate() {
                if i % 3 == 0 {
                    mixed.push((k.as_slice(), Some(i as u64), None));
                } else {
                    mixed.push((k.as_slice(), Some(i as u64), Some(10_000 + i as u64)));
                }
            }
            for (i, k) in extra_keys.iter().enumerate() {
                mixed.push((k.as_slice(), None, Some(20_000 + i as u64)));
            }
            seq_idx.apply_batch_updates(&mixed, &commonware_parallel::Sequential);
            par_idx.apply_batch_updates(&mixed, &rayon);

            assert_eq!(seq_idx.keys(), par_idx.keys());
            assert_eq!(seq_idx.items(), par_idx.items());
            assert_eq!(seq_idx.pruned(), par_idx.pruned());
            for k in keys.iter().chain(extra_keys.iter()) {
                let mut a: Vec<u64> = seq_idx.get(k).copied().collect();
                let mut b: Vec<u64> = par_idx.get(k).copied().collect();
                a.sort_unstable();
                b.sort_unstable();
                assert_eq!(a, b);
            }
        });
    }
}
