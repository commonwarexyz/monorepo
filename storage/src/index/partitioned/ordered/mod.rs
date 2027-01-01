//! An ordered index partitioned by the first `P` bytes of each key. The translator
//! maps the remaining bytes to a partition-local key. Both levels preserve order.
//!
//! A partition starts with parallel arrays of sorted keys and values. When a leaf
//! fills, the [B+ tree](commonware_utils::bplus_tree::BPlusTree) splits it at
//! the median. An insert shifts at most one bounded leaf's entries.
//! Inserting `M` distinct translated keys into one partition costs O(M log M)
//! even when an adversary chooses the shared prefix and insertion order.
//!
//! Only the first value of each translated key occupies a leaf slot. Additional
//! values live in a separate queue for that key. A lookup can still visit every
//! colliding value, so choose enough prefix bytes for the input distribution.
//! With `P=3`, [`FourCap`](crate::translator::FourCap) indexes a 7-byte prefix and
//! saves 4 bytes per entry over [`EightCap`](crate::translator::EightCap).

mod cursor;
mod handle;
mod partition;

pub use self::cursor::Cursor;
use self::{
    handle::{CounterHandle, GaugeHandle},
    partition::{Partition, values},
};
use crate::{
    index::{
        Cursor as CursorTrait, Factory, Ordered, SortedUpdate, Unordered,
        partitioned::{
            PartitionRange, Partitioned, apply_sorted_by_partition, partition_index_and_sub_key,
            sub_keys_of_partition,
        },
    },
    translator::{OrderedTranslator, Translator},
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Batched, Counter, Gauge, GaugeValue, MetricsExt as _, raw},
};
use commonware_utils::{NZU32, prefetch};
use std::{num::NonZeroU32, sync::Arc};

/// The number of updates to each of a parallel-build worker's metrics that it batches into one
/// update of the full index's metric. Until the worker's range is installed, the full index lacks
/// fewer than this many of the worker's updates to each metric. That lag is small enough to report
/// build progress. Tests use batches of two so that ordinary test builds publish before install.
const WORKER_METRICS_BATCH: NonZeroU32 = if cfg!(test) { NZU32!(2) } else { NZU32!(4096) };

/// Space the header, branch, key and value loads eight probes apart.
const SEARCH_AHEAD: usize = 8;
const KEYS_AHEAD: usize = 2 * SEARCH_AHEAD;
const ROOT_AHEAD: usize = 3 * SEARCH_AHEAD;
const HEADER_AHEAD: usize = 4 * SEARCH_AHEAD;

/// A few cache lines cover the root of a small tree and the top of a larger one.
const PREFETCH_LINES: usize = 8;

/// An ordered index with compact sorted leaves in each prefix partition.
pub struct Index<T: Translator, V: Send + Sync, const P: usize, G = Gauge, C = Counter> {
    /// Every range and the serving index must use the same translation,
    /// even when the translator chooses a seed on its first use.
    translator: Arc<T>,
    /// A worker owns only its range of partitions and addresses them by local slot.
    partitions: Box<[Partition<T::Key, V>]>,
    state: IndexState<G, C>,
}

/// Shared by direct mutations and cursors, including cursors that recreate a deleted key.
/// Worker gauges publish in batches. The full index is exclusively borrowed during
/// the build, so navigation sees the final counts after all ranges are installed.
#[derive(Default)]
struct IndexState<G, C> {
    keys: G,
    items: G,
    pruned: C,
    splits: C,
}

impl<G: GaugeHandle, C: CounterHandle> IndexState<G, C> {
    /// On a hit the caller decides whether to append the value or open a cursor.
    fn insert_unique<K: Ord + Copy, V>(
        &mut self,
        partition: &mut Partition<K, V>,
        key: K,
        value: V,
    ) -> Result<(), (usize, V)> {
        let split = partition.heads_mut().try_insert(key, value)?;
        self.keys.inc();
        self.items.inc();
        if split {
            self.splits.inc();
        }
        Ok(())
    }

    /// Appending after cursor exhaustion can recreate a key deleted during iteration.
    fn insert<K: Ord + Copy, V>(&mut self, partition: &mut Partition<K, V>, key: K, value: V) {
        if let Err((_, value)) = self.insert_unique(partition, key, value) {
            partition.tail_mut(key).push_back(value);
            self.items.inc();
        }
    }

    /// Apply `update` to the translated `key` in `partition`: replace its old value with its new
    /// one, add its new value, or remove its old value.
    ///
    /// # Panics
    ///
    /// Panics if the update's old value is not among the key's values.
    fn apply<K: Ord + Copy + Send + Sync + 'static, V: Copy + PartialEq + Send + Sync>(
        &mut self,
        partition: &mut Partition<K, V>,
        key: K,
        update: &SortedUpdate<'_, V>,
    ) {
        match (update.old, update.new) {
            (Some(old), new) => {
                let (slot, &head) = partition
                    .heads()
                    .get_with_slot(&key)
                    .expect("key should be known to exist");
                let mut cursor = Cursor::at_head(partition, self, key, slot);
                assert!(
                    head == old || cursor.find(|value| *value == old),
                    "known key with given old value should have been found"
                );
                match new {
                    Some(new) => cursor.update(new),
                    None => cursor.delete(),
                }
            }
            (None, Some(new)) => self.insert(partition, key, new),
            (None, None) => {}
        }
    }
}

impl<T: Translator, V: Send + Sync, const P: usize> Index<T, V, P> {
    /// Create a new [Index] with the given metrics context and translator.
    pub fn new(ctx: impl Metrics, translator: T) -> Self {
        const {
            assert!(P > 0 && P <= 3, "P must be in 1..=3");
        }
        let count = 1usize << (P * 8);
        let partitions = (0..count)
            .map(|_| Partition::default())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            translator: Arc::new(translator),
            partitions,
            state: IndexState {
                keys: ctx.gauge("keys", "Number of translated keys in the index"),
                items: ctx.gauge("items", "Number of items in the index"),
                pruned: ctx.counter("pruned", "Number of items pruned"),
                splits: ctx.counter("splits", "Number of ordered index leaf splits"),
            },
        }
    }
}

impl<T: Translator, V: Send + Sync, const P: usize, G: GaugeHandle, C: CounterHandle>
    Index<T, V, P, G, C>
{
    fn is_empty(&self) -> bool {
        self.state.keys.get() == 0
    }

    #[cfg(test)]
    pub(crate) fn split_partitions(&self) -> usize {
        self.partitions
            .iter()
            .filter(|p| !p.heads().is_leaf())
            .count()
    }

    /// Supplying a value inserts it on a miss. A hit always returns the original values.
    fn cursor(&mut self, key: &[u8], value: Option<V>) -> Option<Cursor<'_, T::Key, V, G, C>> {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let key = self.translator.transform(sub);
        let partition = &mut self.partitions[i];
        let slot = match value {
            Some(value) => self.state.insert_unique(partition, key, value).err()?.0,
            None => partition.heads().get_with_slot(&key)?.0,
        };
        Some(Cursor::new(partition, &mut self.state, key, slot))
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

    /// A worker uses the full index's translator and allocates only the `count`
    /// partition headers in its range.
    ///
    /// The range counts its metrics on [Batched] handles that publish to this index's metrics
    /// after every [WORKER_METRICS_BATCH] updates, so concurrent workers update the shared metrics
    /// once per batch.
    fn new_range(&self, offset: usize, count: usize) -> RangeIndex<T, V, P> {
        let partitions = (0..count)
            .map(|_| Partition::default())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        RangeIndex {
            index: Index {
                translator: Arc::clone(&self.translator),
                partitions,
                state: IndexState {
                    keys: Batched::new(&self.state.keys, WORKER_METRICS_BATCH),
                    items: Batched::new(&self.state.items, WORKER_METRICS_BATCH),
                    pruned: Batched::new(&self.state.pruned, WORKER_METRICS_BATCH),
                    splits: Batched::new(&self.state.splits, WORKER_METRICS_BATCH),
                },
            },
            offset,
        }
    }

    /// Each partition owns its tree and collisions. Dropping the worker publishes
    /// any remaining metric updates after the move.
    fn install_range(&mut self, worker: RangeIndex<T, V, P>) {
        let lo = worker.offset;
        let partitions = worker.index.partitions;
        for (dest, partition) in self.partitions[lo..lo + partitions.len()]
            .iter_mut()
            .zip(partitions)
        {
            assert!(
                dest.heads().is_empty(),
                "install target range must be empty"
            );
            *dest = partition;
        }
    }
}

/// A restricted view of an [Index] covering only a contiguous range of partitions, held by one
/// index-build task (created by [Index::new_range], folded back into a full index by
/// [Index::install_range]). It accepts only bulk loads, which map a key's global partition index
/// to the range's local slot. The [Unordered] operations index partitions globally and are
/// deliberately unavailable, so they cannot be miscalled on a range.
pub(crate) struct RangeIndex<T: Translator, V: Send + Sync, const P: usize> {
    /// The worker's partitions, addressed by local slot (`global partition - offset`).
    index: Index<T, V, P, Batched<raw::Gauge>, Batched<raw::Counter>>,

    /// The first global partition index the worker covers.
    offset: usize,
}

impl<T: Translator, V: Send + Sync, const P: usize> PartitionRange for RangeIndex<T, V, P> {
    type Value = V;

    fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], V)>) {
        if let Some((i, entries)) = sub_keys_of_partition::<P, _>(entries) {
            let partition = &mut self.index.partitions[i - self.offset];
            let items = entries.len();
            let (keys, values) = entries
                .map(|(sub, value)| (self.index.translator.transform(sub), value))
                .unzip();
            let distinct = partition.fill(keys, values);
            self.index.state.keys.inc_by(distinct as GaugeValue);
            self.index.state.items.inc_by(items as GaugeValue);
        }
    }
}

impl<T: Translator, V: Send + Sync, const P: usize> Factory for Index<T, V, P> {
    type Translator = T;

    fn new(ctx: impl Metrics, translator: T) -> Self {
        Self::new(ctx, translator)
    }
}

impl<T: Translator, V: Send + Sync, const P: usize, G: GaugeHandle, C: CounterHandle> Unordered
    for Index<T, V, P, G, C>
{
    type Value = V;
    type Cursor<'a>
        = Cursor<'a, T::Key, V, G, C>
    where
        Self: 'a;

    // A warm-up probe would repeat the tree descent and leaf search for each update.
    const LOOKUP_WARMS_UPDATE: bool = false;

    // Inline the iterator so a caller taking the first value can skip the rest.
    #[inline(always)]
    fn get<'a>(&'a self, key: &[u8]) -> impl Iterator<Item = &'a V> + Send + 'a {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let k = self.translator.transform(sub);
        self.partitions[i].get(k).into_iter().flat_map(values)
    }

    fn get_many<'a, K: AsRef<[u8]>>(
        &'a self,
        keys: impl IntoIterator<Item = K>,
        mut visit: impl FnMut(usize, &'a V),
    ) {
        // Probe in (partition, translated-key) order so consecutive probes hit the same partition
        // (one region of the 2^(8*P)-entry partition array) and the same value run within it,
        // instead of scattering across partitions in input order.
        let mut order: Vec<(usize, T::Key, usize)> = keys
            .into_iter()
            .enumerate()
            .map(|(key_idx, key)| {
                let (partition, sub) = partition_index_and_sub_key::<P>(key.as_ref());
                (partition, self.translator.transform(sub), key_idx)
            })
            .collect();
        order.sort_unstable();

        // Overlap the dependent loads for probe j. Only a split tree needs
        // to read a branch to locate the leaf's keys.
        //
        //   j-32      j-24          j-16         j-8           j
        //   header -> root hints -> key hints -> value hint -> visit
        //                                        |             ^
        //                                        +- slot j % 8-+
        //
        // Fill the first slots before the visit loop starts refilling them.
        let search = |&(partition, translated, _): &(usize, T::Key, usize)| {
            let values = self.partitions[partition].get_prefetched(translated);
            if let Some((first, _)) = values {
                prefetch::prefetch(first);
            }
            values
        };
        let mut slots = [None; SEARCH_AHEAD];
        for (slot, probe) in slots.iter_mut().zip(&order) {
            *slot = search(probe);
        }
        for (j, &(_, _, key_idx)) in order.iter().enumerate() {
            if prefetch::ENABLED {
                if let Some(&(ahead, _, _)) = order.get(j + HEADER_AHEAD) {
                    // A header can straddle two lines, so also hint the line of its last byte.
                    let header = self.partitions.as_ptr().wrapping_add(ahead);
                    prefetch::prefetch(header);
                    prefetch::prefetch(
                        header
                            .cast::<u8>()
                            .wrapping_add(size_of::<Partition<T::Key, V>>() - 1),
                    );
                }
                if let Some(&(ahead, _, _)) = order.get(j + ROOT_AHEAD) {
                    self.partitions[ahead]
                        .heads()
                        .prefetch_children(PREFETCH_LINES);
                }
                if let Some(&(ahead, key, _)) = order.get(j + KEYS_AHEAD) {
                    self.partitions[ahead].heads().prefetch_keys(&key);
                }
            }

            // Take this probe's values before its slot is refilled, then search ahead before
            // visiting so the prefetch is not delayed by the callback.
            let slot = &mut slots[j % SEARCH_AHEAD];
            let found = *slot;
            if let Some(ahead) = order.get(j + SEARCH_AHEAD) {
                *slot = search(ahead);
            }
            if let Some(run) = found {
                for value in values(run) {
                    visit(key_idx, value);
                }
            }
        }
    }

    fn get_mut<'a>(&'a mut self, key: &[u8]) -> Option<Self::Cursor<'a>> {
        self.cursor(key, None)
    }

    const APPLIES_SORTED_IN_PARALLEL: bool = true;

    /// Applies the strategy's batches to disjoint runs of whole partitions.
    fn apply_sorted<S: Strategy>(&mut self, updates: &[SortedUpdate<'_, V>], strategy: &S)
    where
        V: Copy + PartialEq,
    {
        let translator = &*self.translator;
        let batches = apply_sorted_by_partition::<P, _, _, _, _>(
            &mut self.partitions,
            updates,
            strategy,
            |partitions, offset, updates| {
                // Each batch counts its own changes, so batches never share a metric.
                let mut counts = IndexState::<GaugeValue, u64>::default();
                for update in updates {
                    let (i, sub) = partition_index_and_sub_key::<P>(update.key);
                    counts.apply(
                        &mut partitions[i - offset],
                        translator.transform(sub),
                        update,
                    );
                }
                counts
            },
        );
        for counts in batches {
            self.state.keys.inc_by(counts.keys);
            self.state.items.inc_by(counts.items);
            self.state.pruned.inc_by(counts.pruned);
            self.state.splits.inc_by(counts.splits);
        }
    }

    fn get_mut_or_insert<'a>(
        &'a mut self,
        key: &[u8],
        value: Self::Value,
    ) -> Option<Self::Cursor<'a>> {
        self.cursor(key, Some(value))
    }

    fn insert(&mut self, key: &[u8], value: Self::Value) {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let k = self.translator.transform(sub);
        self.state.insert(&mut self.partitions[i], k, value);
    }

    fn insert_and_retain(
        &mut self,
        key: &[u8],
        value: Self::Value,
        mut should_retain: impl FnMut(&Self::Value) -> bool,
    ) {
        if let Some(mut cursor) = self.get_mut(key) {
            cursor.retain(&mut should_retain);
            if should_retain(&value) {
                cursor.insert(value);
            }
        } else if should_retain(&value) {
            self.insert(key, value);
        }
    }

    fn remove(&mut self, key: &[u8]) {
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let k = self.translator.transform(sub);
        let partition = &mut self.partitions[i];
        if let Some(n) = partition.remove(k) {
            self.state.keys.dec();
            self.state.items.dec_by(n as i64);
            self.state.pruned.inc_by(n as u64);
        }
    }

    #[cfg(test)]
    fn keys(&self) -> usize {
        self.state.keys.get() as usize
    }

    #[cfg(test)]
    fn items(&self) -> usize {
        self.state.items.get() as usize
    }

    #[cfg(test)]
    fn pruned(&self) -> usize {
        self.state.pruned.get() as usize
    }
}

impl<T: OrderedTranslator, V: Send + Sync, const P: usize, G: GaugeHandle, C: CounterHandle> Ordered
    for Index<T, V, P, G, C>
{
    fn prev_translated_key<'a>(
        &'a self,
        key: &[u8],
    ) -> Option<(impl Iterator<Item = &'a V> + Send + 'a, bool)> {
        // Skip the all-partitions scan when there is nothing to find.
        if self.is_empty() {
            return None;
        }

        // The largest translated key strictly less than `k`: within the partition first, then the
        // last key of the nearest lower partition, else cycle to the global last key.
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let k = self.translator.transform(sub);
        if let Some(vals) = self.partitions[i].prev_before(k) {
            return Some((values(vals), false));
        }
        for p in (0..i).rev() {
            if let Some(vals) = self.partitions[p].last() {
                return Some((values(vals), false));
            }
        }
        for p in (0..self.partitions.len()).rev() {
            if let Some(vals) = self.partitions[p].last() {
                return Some((values(vals), true));
            }
        }
        None
    }

    fn next_translated_key<'a>(
        &'a self,
        key: &[u8],
    ) -> Option<(impl Iterator<Item = &'a V> + Send + 'a, bool)> {
        // Skip the all-partitions scan when there is nothing to find.
        if self.is_empty() {
            return None;
        }

        // The smallest translated key strictly greater than `k`: within the partition first, then
        // the first key of the nearest higher partition, else cycle to the global first key.
        let (i, sub) = partition_index_and_sub_key::<P>(key);
        let k = self.translator.transform(sub);
        if let Some(vals) = self.partitions[i].next_after(k) {
            return Some((values(vals), false));
        }
        for p in i + 1..self.partitions.len() {
            if let Some(vals) = self.partitions[p].first() {
                return Some((values(vals), false));
            }
        }
        for p in 0..self.partitions.len() {
            if let Some(vals) = self.partitions[p].first() {
                return Some((values(vals), true));
            }
        }
        None
    }

    fn first_translated_key<'a>(&'a self) -> Option<impl Iterator<Item = &'a V> + Send + 'a> {
        // Skip the all-partitions scan when there is nothing to find.
        if self.is_empty() {
            return None;
        }

        // Scan partitions in ascending order for the global first key.
        for p in 0..self.partitions.len() {
            if let Some(vals) = self.partitions[p].first() {
                return Some(values(vals));
            }
        }
        None
    }

    fn last_translated_key<'a>(&'a self) -> Option<impl Iterator<Item = &'a V> + Send + 'a> {
        // Skip the all-partitions scan when there is nothing to find.
        if self.is_empty() {
            return None;
        }

        // Scan partitions in descending order for the global last key.
        for p in (0..self.partitions.len()).rev() {
            if let Some(vals) = self.partitions[p].last() {
                return Some(values(vals));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        index::{
            partitioned::tests::assert_apply_sorted_matches_one_at_a_time,
            tests::{WideOneCap, new_partitioned_ordered_split as new_split_index},
        },
        translator::{EightCap, FourCap, OneCap, TwoCap},
    };
    use commonware_formatting::hex;
    use commonware_macros::test_traced;
    use commonware_parallel::mocks;
    use commonware_runtime::{Runner, Supervisor as _, deterministic};
    use commonware_utils::GOLDEN_RATIO;
    use std::{
        collections::BTreeMap,
        ops::Bound::{Excluded, Unbounded},
    };

    fn new_index(context: deterministic::Context) -> Index<OneCap, u64, 1> {
        Index::new(context, OneCap)
    }

    #[test]
    fn test_partition_header() {
        // At P=3 even one extra word per partition costs 128 MiB on a 64-bit host.
        assert_eq!(size_of::<Partition<u32, u64>>(), 2 * size_of::<Vec<u8>>());
    }

    /// Batches applied in parallel leave every partition as one-at-a-time updates would, including
    /// trees whose leaves split and merge.
    #[test]
    fn test_apply_sorted_matches_one_at_a_time() {
        mocks::explore(|strategy| {
            deterministic::Runner::default().start(|context| async move {
                let mut parallel = new_index(context.child("parallel"));
                let mut serial = new_index(context.child("serial"));
                assert_apply_sorted_matches_one_at_a_time(&mut parallel, &mut serial, strategy);

                let mut parallel = new_split_index(context.child("split_parallel"));
                let mut serial = new_split_index(context.child("split_serial"));
                assert_apply_sorted_matches_one_at_a_time(&mut parallel, &mut serial, strategy);
                assert!(parallel.split_partitions() > 0);
                assert_eq!(parallel.split_partitions(), serial.split_partitions());
                assert_eq!(parallel.state.splits.get(), serial.state.splits.get());
            })
        });
    }

    #[test_traced]
    fn test_empty_and_sparse_nav() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);

            // Empty index: every ordered navigation returns None (via the empty fast path, without
            // scanning all partitions).
            assert!(index.first_translated_key().is_none());
            assert!(index.last_translated_key().is_none());
            assert!(index.prev_translated_key(&[0x80, 0x00]).is_none());
            assert!(index.next_translated_key(&[0x80, 0x00]).is_none());

            // Two keys in widely separated partitions (0x05 and 0xF0): neighbor scans must still
            // cross the large empty gap between them.
            index.insert(&[0x05, 0x01], 1);
            index.insert(&[0xF0, 0x02], 2);
            assert_eq!(index.keys(), 2);
            assert_eq!(
                index
                    .first_translated_key()
                    .unwrap()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![1]
            );
            assert_eq!(
                index
                    .last_translated_key()
                    .unwrap()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![2]
            );

            // Forward across the gap, then wrap from the global last key.
            let (it, wrapped) = index.next_translated_key(&[0x05, 0x01]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![2], false));
            let (it, wrapped) = index.next_translated_key(&[0xF0, 0x02]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![1], true));

            // Backward across the gap, then wrap from the global first key.
            let (it, wrapped) = index.prev_translated_key(&[0xF0, 0x02]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![1], false));
            let (it, wrapped) = index.prev_translated_key(&[0x05, 0x01]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![2], true));

            // A query landing in an empty partition between the two finds both neighbors.
            let (it, wrapped) = index.prev_translated_key(&[0x80, 0x00]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![1], false));
            let (it, wrapped) = index.next_translated_key(&[0x80, 0x00]).unwrap();
            assert_eq!((it.copied().collect::<Vec<_>>(), wrapped), (vec![2], false));

            // Removing all keys returns to the empty fast path.
            index.remove(&[0x05, 0x01]);
            index.remove(&[0xF0, 0x02]);
            assert_eq!(index.keys(), 0);
            assert!(index.prev_translated_key(&[0x80, 0x00]).is_none());
            assert!(index.next_translated_key(&[0x80, 0x00]).is_none());
        });
    }

    #[test_traced]
    fn test_split_borrow_and_reinsert_at_cursor() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = Index::<_, u64, 1>::new(context, WideOneCap::<256>);

            // Insert into the middle of a full leaf and collide at the new boundary.
            //
            //   [10 20 30 40] + 25 -> [10 20] [25 30 40]
            for key in [40, 10, 30, 20, 25] {
                assert!(index.get_mut_or_insert(&[1, key], u64::from(key)).is_none());
            }
            let boundary = [1, 25];
            index.insert(&boundary, 250);
            assert_eq!(index.split_partitions(), 1);
            assert_eq!(index.state.splits.get(), 1);
            assert_eq!(index.get(&boundary).copied().collect::<Vec<_>>(), [25, 250]);
            assert_eq!(
                index.prev_translated_key(&boundary).unwrap().0.next(),
                Some(&20)
            );
            assert_eq!(
                index.next_translated_key(&boundary).unwrap().0.next(),
                Some(&30)
            );

            // Delete a head with a successor, then the last value of the leftmost key.
            // The left leaf borrows 25 from its sibling. Recreating 10 fits without a split.
            {
                let mut cursor = index.get_mut_or_insert(&boundary, 99).unwrap();
                assert_eq!(cursor.next(), Some(&25));
                cursor.delete();
                assert_eq!(cursor.next(), Some(&250));
                cursor.update(251);
            }
            {
                let mut cursor = index.get_mut(&[1, 10]).unwrap();
                assert_eq!(cursor.next(), Some(&10));
                cursor.delete();
                assert_eq!(cursor.next(), None);
                cursor.insert(11);
                cursor.insert(12);
            }
            assert_eq!(index.state.splits.get(), 1);
            assert_eq!(index.get(&[1, 10]).copied().collect::<Vec<_>>(), [11, 12]);
            assert_eq!(index.get(&boundary).copied().collect::<Vec<_>>(), [251]);
            assert_eq!((index.keys(), index.items(), index.pruned()), (5, 6, 2));

            // A full drain must leave one empty leaf ready for a fresh insertion.
            for key in [25, 30, 10, 40, 20] {
                index.remove(&[1, key]);
            }
            assert!(matches!(&index.partitions[1], Partition::Unique(tree) if tree.is_empty()));
            assert_eq!((index.keys(), index.items(), index.pruned()), (0, 0, 8));
            index.insert(&boundary, 1);
            assert_eq!(index.first_translated_key().unwrap().next(), Some(&1));
        });
    }

    #[test_traced]
    fn test_cursor_growth_does_not_split_a_key() {
        deterministic::Runner::default().start(|context| async move {
            // A cursor can append many collisions without growing a full leaf.
            let mut index = new_split_index(context);
            index.insert(&[1, 1], 0);
            index.insert(&[1, 3], 300);
            {
                let mut cursor = index.get_mut_or_insert(&[1, 1, 2], 99).unwrap();
                assert_eq!(cursor.next(), Some(&0));
                assert_eq!(cursor.next(), None);
                for value in 1..1000 {
                    cursor.insert(value);
                }
            }
            index.insert_and_retain(&[1, 1], 1000, |_| true);
            assert_eq!(index.state.splits.get(), 0);

            // Only a new translated key can split the leaf. A lookup from the
            // next leaf must still return the entire collision chain.
            index.insert(&[1, 2], 200);
            assert_eq!(index.state.splits.get(), 1);
            let (prev, wrapped) = index.prev_translated_key(&[1, 2]).unwrap();
            assert!(!wrapped);
            assert!(prev.copied().eq(0..=1000));
            index.retain(&[1, 1], |v| *v == 1000);
            assert!(index.get(&[1, 1]).copied().eq([1000]));
            assert_eq!((index.keys(), index.items(), index.pruned()), (3, 3, 1000));
        });
    }

    #[test_traced]
    fn test_neighbors_across_sparse_leaves() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = Index::<_, u64, 1>::new(context, WideOneCap::<256>);

            // Fill two partitions in opposite orders with gaps and colliding values.
            let mut expected = BTreeMap::new();
            for i in 0..120u8 {
                for key in [[5, 2 * i], [240, 238 - 2 * i]] {
                    let value = u64::from(u16::from_be_bytes(key));
                    index.insert(&key, value);
                    index.insert(&key, value + 1);
                    expected.insert(key, [value, value + 1]);
                }
            }
            assert_eq!(index.split_partitions(), 2);

            // Delete leaf minima and whole groups of neighbors. Compare every probe
            // with strict ordered ranges, including missing keys and both wraps.
            for stride in [1, 3, 7, 29] {
                if stride > 1 {
                    expected.retain(|key, _| {
                        if key[1] % stride == 0 {
                            return true;
                        }
                        index.remove(key);
                        false
                    });
                }
                for p in [0, 5, 80, 240, 255] {
                    for k in 0..=255u8 {
                        let key = [p, k];
                        let prev = expected.range(..key).next_back();
                        let next = expected.range((Excluded(key), Unbounded)).next();
                        let (actual, wrapped) = index.prev_translated_key(&key).unwrap();
                        assert_eq!(wrapped, prev.is_none());
                        assert!(
                            actual
                                .copied()
                                .eq(*prev.unwrap_or_else(|| expected.last_key_value().unwrap()).1)
                        );
                        let (actual, wrapped) = index.next_translated_key(&key).unwrap();
                        assert_eq!(wrapped, next.is_none());
                        assert!(
                            actual.copied().eq(*next
                                .unwrap_or_else(|| expected.first_key_value().unwrap())
                                .1)
                        );
                    }
                }
            }
            assert_eq!(index.split_partitions(), 0);
            assert_eq!((index.keys(), index.items()), (2, 4));
        });
    }

    /// A range load must preserve the insertion order of colliding values
    /// in both single-leaf and multi-leaf partitions.
    #[test_traced]
    fn test_range_load_matches_inserts() {
        deterministic::Runner::default().start(|context| async move {
            let mut loaded = new_split_index(context.child("loaded"));
            let mut inserted = new_split_index(context.child("inserted"));

            // Partition 0x80 fits in a single leaf. Partition 0x81 spans several.
            let loads: [&[(&[u8], u64)]; 4] = [
                &[
                    (&[0x80, 0x00], 9),
                    (&[0x80, 0x01], 1),
                    (&[0x80, 0x01, 0xAA], 2),
                ],
                &[
                    (&[0x81, 0x00], 11),
                    (&[0x81, 0x01], 4),
                    (&[0x81, 0x02], 5),
                    (&[0x81, 0x02, 0xAA], 6),
                    (&[0x81, 0x02, 0xBB], 12),
                    (&[0x81, 0x03], 7),
                    (&[0x81, 0x04], 8),
                ],
                &[],
                &[(&[0x82], 13)],
            ];
            // Workers publish both gauges after every two nonempty loads.
            // Empty loads do nothing. Installation publishes the last partial batch.
            assert_eq!(WORKER_METRICS_BATCH.get(), 2);
            let published = [(0, 0), (7, 10), (7, 10), (7, 10)];
            let mut range = loaded.new_range(0x80, 3);
            for (entries, counts) in loads.into_iter().zip(published) {
                range.load(entries.iter().copied());
                assert_eq!((loaded.keys(), loaded.items()), counts);
                for &(key, value) in entries {
                    inserted.insert(key, value);
                }
            }
            loaded.install_range(range);
            assert_eq!((loaded.keys(), loaded.items(), loaded.pruned()), (8, 11, 0));
            assert_eq!(loaded.keys(), inserted.keys());
            assert_eq!(loaded.items(), inserted.items());
            assert_eq!(loaded.split_partitions(), 1);
            assert_eq!(loaded.state.splits.get(), 0);
            for &(key, _) in loads.iter().copied().flatten() {
                assert_eq!(
                    loaded.get(key).collect::<Vec<_>>(),
                    inserted.get(key).collect::<Vec<_>>()
                );
            }
        });
    }

    #[test]
    #[should_panic(expected = "load target must be empty")]
    fn test_range_load_into_loaded_partition_panics() {
        deterministic::Runner::default().start(|context| async move {
            let index = Index::<OneCap, u64, 1>::new(context, OneCap);
            let mut range = index.new_range(0x80, 1);
            let entries: [(&[u8], u64); 1] = [(&[0x80, 0x01], 1)];
            range.load(entries.into_iter());
            range.load(entries.into_iter());
        });
    }

    #[test_traced]
    fn test_install_range_nonzero_offset() {
        deterministic::Runner::default().start(|context| async move {
            // Split the first partition and leave its neighbor in one leaf.
            let mut full = new_split_index(context);
            let mut worker = full.new_range(0x80, 2);
            let entries: [(&[u8], u64); 4] = [
                (&[0x80, 1], 1),
                (&[0x80, 2], 2),
                (&[0x80, 2, 1], 4),
                (&[0x80, 3], 3),
            ];
            worker.load(entries.into_iter());
            worker.load([(&[0x81, 7][..], 5)].into_iter());
            assert_eq!(worker.index.split_partitions(), 1);

            // The tree and its collision queues move to the global slot together.
            full.install_range(worker);
            assert_eq!(full.split_partitions(), 1);
            assert_eq!((full.keys(), full.items()), (4, 5));
            assert!(full.get(&[0x80, 1]).copied().eq([1]));
            assert!(full.get(&[0x80, 2]).copied().eq([2, 4]));
            assert!(full.get(&[0x80, 3]).copied().eq([3]));
            assert!(full.get(&[0x81, 7]).copied().eq([5]));
            assert!(full.get(&[0, 1]).next().is_none());
            assert!(full.get(&[1, 7]).next().is_none());
            assert!(
                full.next_translated_key(&[0x80, 1])
                    .unwrap()
                    .0
                    .copied()
                    .eq([2, 4])
            );
        });
    }

    #[test_traced]
    #[should_panic(expected = "must call Cursor::next()")]
    fn test_split_cursor_delete_before_next_panics() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_split_index(context);
            for key in 1..=3 {
                index.insert(&[1, key], u64::from(key));
            }
            index.get_mut(&[1, 1]).unwrap().delete();
        });
    }

    #[test_traced]
    fn test_basic() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            assert_eq!(index.keys(), 0);

            let key = b"duplicate".as_slice();
            index.insert(key, 1);
            index.insert(key, 2);
            index.insert(key, 3);
            assert_eq!(index.keys(), 1);
            assert_eq!(index.items(), 3);
            assert_eq!(index.get(key).copied().collect::<Vec<_>>(), vec![1, 2, 3]);

            {
                let mut cursor = index.get_mut(key).unwrap();
                assert_eq!(*cursor.next().unwrap(), 1);
                assert_eq!(*cursor.next().unwrap(), 2);
                assert_eq!(*cursor.next().unwrap(), 3);
                assert!(cursor.next().is_none());
            }

            index.insert(key, 3);
            index.insert(key, 4);
            index.retain(key, |i| *i != 3);
            assert_eq!(index.get(key).copied().collect::<Vec<_>>(), vec![1, 2, 4]);

            index.retain(key, |_| false);
            assert_eq!(
                index.get(key).copied().collect::<Vec<_>>(),
                Vec::<u64>::new()
            );
            assert_eq!(index.keys(), 0);
            assert!(index.get_mut(key).is_none());

            // No-op on a missing key.
            index.retain(key, |_| false);
        });
    }

    #[test_traced]
    fn test_cursor_find() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            let key = b"test_key";
            for v in [10u64, 20, 30, 40] {
                index.insert(key, v);
            }

            {
                let mut cursor = index.get_mut(key).unwrap();
                assert!(cursor.find(|&v| v == 30));
                cursor.update(35);
            }
            let values: Vec<u64> = index.get(key).copied().collect();
            assert!(values.contains(&35) && !values.contains(&30));

            {
                let mut cursor = index.get_mut(key).unwrap();
                assert!(!cursor.find(|&v| v == 100));
                assert!(cursor.next().is_none());
            }

            {
                let mut cursor = index.get_mut(key).unwrap();
                assert!(cursor.find(|&v| v == 20));
                cursor.delete();
            }
            let values: Vec<u64> = index.get(key).copied().collect();
            assert!(!values.contains(&20));
            assert_eq!(values.len(), 3);
        });
    }

    #[test_traced]
    fn test_get_many_and_partitions() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            // "ab"/"abX" share a partition+translated key; "zz" is a different partition.
            index.insert(b"ab", 1);
            index.insert(b"ab", 2);
            index.insert(b"abX", 3);
            index.insert(b"zz", 4);

            let keys: Vec<&[u8]> = vec![b"zz", b"missing", b"ab", b"zz"];
            let mut visits: Vec<Vec<u64>> = vec![Vec::new(); keys.len()];
            index.get_many(&keys, |key_idx, value| visits[key_idx].push(*value));
            assert_eq!(visits[0], vec![4]);
            assert!(visits[1].is_empty());
            assert_eq!(visits[2], vec![1, 2, 3]);
            assert_eq!(visits[3], vec![4]);
        });
    }

    #[test_traced]
    fn test_get_many_matches_get() {
        // Compare the batched search with both scalar and SIMD point lookups.
        check_get_many_matches_get(TwoCap);
        check_get_many_matches_get(FourCap);
        check_get_many_matches_get(EightCap);
    }

    fn check_get_many_matches_get(translator: impl Translator) {
        deterministic::Runner::default().start(move |context| async move {
            // Fill one partition with a split tree, one with a single leaf, and leave
            // the rest empty. Every eighth key has a second value.
            let mut index = Index::<_, u64, 1>::new(context, translator);
            for (p, n) in [(0, 600u16), (1, 32)] {
                for i in 0..n {
                    let [hi, lo] = i.to_be_bytes();
                    index.insert(&[p, hi, lo], u64::from(i));
                    if i % 8 == 0 {
                        index.insert(&[p, hi, lo], u64::from(i) + 1000);
                    }
                }
            }
            assert_eq!(index.split_partitions(), 1);

            // Include missing and repeated probes in every stage of the pipeline.
            let mut probes: Vec<_> = (0..1500u64)
                .map(|i| {
                    let h = i.wrapping_mul(GOLDEN_RATIO).to_be_bytes();
                    [h[0] % 3, h[1] % 3, h[2]]
                })
                .collect();
            probes.extend_from_within(..50);
            let mut visits = vec![Vec::new(); probes.len()];
            index.get_many(&probes, |idx, value| visits[idx].push(*value));
            for (probe, visited) in probes.iter().zip(&visits) {
                assert!(index.get(probe).eq(visited), "probe {probe:?}");
            }
            assert!(visits.iter().any(Vec::is_empty));
            assert!(visits.iter().any(|v| v.len() > 1));
        });
    }

    #[test_traced]
    fn test_insert_and_retain() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            // Keep both: new value appends to the run.
            index.insert(b"k", 1u64);
            index.insert_and_retain(b"k", 2, |_| true);
            assert_eq!(index.get(b"k").copied().collect::<Vec<_>>(), vec![1, 2]);

            // Drop the new value: no-op.
            index.insert_and_retain(b"k", 9, |v| *v != 9);
            assert_eq!(index.get(b"k").copied().collect::<Vec<_>>(), vec![1, 2]);

            // Drop everything.
            index.insert_and_retain(b"k", 9, |_| false);
            assert!(index.get_mut(b"k").is_none());
            assert_eq!(index.keys(), 0);

            // Vacant key: insert only if retained.
            index.insert_and_retain(b"new", 7, |_| true);
            assert_eq!(index.get(b"new").copied().collect::<Vec<_>>(), vec![7]);
            assert_eq!(index.keys(), 1);
        });
    }

    #[test_traced]
    fn test_remove() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            index.insert(b"k", 1u64);
            index.insert(b"k", 2);
            index.insert(b"other", 3);
            assert_eq!(index.items(), 3);
            assert_eq!(index.keys(), 2);

            index.remove(b"k");
            assert!(index.get_mut(b"k").is_none());
            assert_eq!(index.keys(), 1);
            assert_eq!(index.items(), 1);
            assert_eq!(index.pruned(), 2);
            assert_eq!(index.get(b"other").copied().collect::<Vec<_>>(), vec![3]);

            index.remove(b"missing"); // no-op
            assert_eq!(index.keys(), 1);
        });
    }

    #[test_traced]
    fn test_ordered() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);
            assert!(index.first_translated_key().is_none());
            assert!(index.last_translated_key().is_none());
            assert!(index.next_translated_key(b"key").is_none());
            assert!(index.prev_translated_key(b"key").is_none());

            // With OneCap + P=1, the full key orders as (prefix byte, first sub-key byte).
            let k1 = &hex!("0x0b02AA"); // -> partition 0b, sub-key 02
            let k2 = &hex!("0x1c04CC"); // -> partition 1c, sub-key 04
            let k2_collides = &hex!("0x1c0411"); // same (1c, 04) as k2
            let k3 = &hex!("0x2d06EE"); // -> partition 2d, sub-key 06
            index.insert(k1, 1);
            index.insert(k2, 21);
            index.insert(k2_collides, 22);
            index.insert(k3, 3);
            assert_eq!(index.keys(), 3);

            assert_eq!(index.first_translated_key().unwrap().next(), Some(&1));
            assert_eq!(index.last_translated_key().unwrap().next(), Some(&3));

            // From before the first key: the first key, not wrapped.
            let (mut it, wrapped) = index.next_translated_key(&[0x00]).unwrap();
            assert!(!wrapped);
            assert_eq!(it.next(), Some(&1));
            assert_eq!(it.next(), None);

            // From k1's bucket: jumps partitions to k2's collision run.
            let (mut it, wrapped) = index.next_translated_key(&hex!("0x0b02F2")).unwrap();
            assert!(!wrapped);
            assert_eq!(it.next(), Some(&21));
            assert_eq!(it.next(), Some(&22));
            assert_eq!(it.next(), None);

            // From the last key: cycles to the first.
            let (mut it, wrapped) = index.next_translated_key(k3).unwrap();
            assert!(wrapped);
            assert_eq!(it.next(), Some(&1));

            // From the first key going backwards: cycles to the last.
            let (mut it, wrapped) = index.prev_translated_key(k1).unwrap();
            assert!(wrapped);
            assert_eq!(it.next(), Some(&3));

            // Previous bucket below 1d is 1c's collision run.
            let (mut it, wrapped) = index.prev_translated_key(&hex!("0x1d0102")).unwrap();
            assert!(!wrapped);
            assert_eq!(it.next(), Some(&21));
            assert_eq!(it.next(), Some(&22));
            assert_eq!(it.next(), None);
        });
    }

    #[test_traced]
    fn test_ordered_exhaustive_traversal() {
        deterministic::Runner::default().start(|context| async move {
            let mut index = new_index(context);

            // A grid of (prefix, sub-key) keys spanning several partitions, including the edge
            // bytes 0x00/0xFF, each a distinct translated key (OneCap + P=1 orders by
            // (prefix, first sub-key byte)). `keys` is built in ascending order.
            let prefixes = [0x00u8, 0x05, 0xAA, 0xFF];
            let subkeys = [0x00u8, 0x80, 0xFF];
            let mut keys: Vec<[u8; 2]> = Vec::new();
            for &p in &prefixes {
                for &s in &subkeys {
                    keys.push([p, s]);
                }
            }
            let value_of = |k: &[u8; 2]| ((k[0] as u64) << 8) | k[1] as u64;
            let n = keys.len();

            // Traversal must yield sorted keys even when insertion order is scrambled.
            let mut scrambled = keys.clone();
            scrambled.reverse();
            scrambled.rotate_left(5);
            for k in &scrambled {
                index.insert(k, value_of(k));
            }
            assert_eq!(index.keys(), n);

            assert_eq!(
                index.first_translated_key().unwrap().next(),
                Some(&value_of(&keys[0]))
            );
            assert_eq!(
                index.last_translated_key().unwrap().next(),
                Some(&value_of(&keys[n - 1]))
            );

            // For every key, `next` is its successor and `prev` its predecessor, wrapping at the
            // ends. Check both directions at every partition boundary.
            for i in 0..n {
                let next = value_of(&keys[(i + 1) % n]);
                let (mut it, wrapped) = index.next_translated_key(&keys[i]).unwrap();
                assert_eq!(wrapped, i + 1 == n, "next wrap at index {i}");
                assert_eq!(it.next(), Some(&next), "next at {i}");
                assert_eq!(it.next(), None);

                let prev = value_of(&keys[(i + n - 1) % n]);
                let (mut it, wrapped) = index.prev_translated_key(&keys[i]).unwrap();
                assert_eq!(wrapped, i == 0, "prev wrap at index {i}");
                assert_eq!(it.next(), Some(&prev), "prev at {i}");
                assert_eq!(it.next(), None);
            }
        });
    }
}
