use super::Config;
use crate::{
    journal::{
        Error,
        segmented::{
            PrunedPrefix,
            variable::{Config as JConfig, Journal},
        },
    },
    rmap::RMap,
};
use commonware_codec::{Buf, CodecShared, EncodeSize, Read, ReadExt, Write, varint::UInt};
use commonware_runtime::{
    BufMut, Metrics, ReadOptions, Storage,
    telemetry::metrics::{Counter, Gauge, GaugeExt, MetricsExt as _},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
use tracing::debug;

/// Record stored in the `Cache`.
struct Record<V: CodecShared> {
    index: u64,
    value: V,
}

impl<V: CodecShared> Record<V> {
    /// Create a new `Record`.
    const fn new(index: u64, value: V) -> Self {
        Self { index, value }
    }
}

impl<V: CodecShared> Write for Record<V> {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.index).write(buf);
        self.value.write(buf);
    }
}

impl<V: CodecShared> Read for Record<V> {
    type Cfg = V::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let index = UInt::read(buf)?.into();
        let value = V::read_cfg(buf, cfg)?;
        Ok(Self { index, value })
    }
}

/// The journal bounds the input to one record, so the value can be skipped in place.
struct RecordIndex(u64);

impl Read for RecordIndex {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        let index = UInt::read(buf)?.into();
        buf.advance(buf.remaining());
        Ok(Self(index))
    }
}

impl<V: CodecShared> EncodeSize for Record<V> {
    fn encode_size(&self) -> usize {
        UInt(self.index).encode_size() + self.value.encode_size()
    }
}

#[cfg(feature = "arbitrary")]
impl<V: CodecShared> arbitrary::Arbitrary<'_> for Record<V>
where
    V: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::new(u.arbitrary()?, u.arbitrary()?))
    }
}

/// The cache's state, boxed so the public [Cache] handle stays pointer-sized.
struct Inner<E: Storage + Metrics, V: CodecShared> {
    items_per_blob: u64,
    journal: Journal<E, Record<V>>,
    pending: BTreeSet<u64>,

    /// First allowed index, independent of the oldest section still on disk.
    oldest_allowed: u64,
    /// Retired byte ranges in the section containing `oldest_allowed`.
    pruned: PrunedPrefix,
    indices: BTreeMap<u64, Range<u64>>,
    intervals: RMap,

    items_tracked: Gauge,
    gets: Counter,
    has: Counter,
    syncs: Counter,
}

impl<E: Storage + Metrics, V: CodecShared> Inner<E, V> {
    /// Calculate the section for a given index.
    const fn section(&self, index: u64) -> u64 {
        (index / self.items_per_blob) * self.items_per_blob
    }

    /// The journal reports the encoded payload length without its varint prefix.
    fn frame(offset: u64, len: u32) -> Range<u64> {
        offset..offset + UInt(len).encode_size() as u64 + u64::from(len)
    }

    /// See [Cache::init].
    async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        // Initialize journal
        let mut replay = Journal::<E, Record<V>>::init(
            context.child("journal"),
            JConfig {
                partition: cfg.partition,
                compression: cfg.compression,
                codec_config: cfg.codec_config,
                page_cache: cfg.page_cache,
                write_buffer: cfg.write_buffer,
                replay_buffer: cfg.replay_buffer,
            },
            ReadOptions::default(),
        )
        .await?;

        // The first full record checks the codec and compression settings. Compressed
        // bytes can start with a valid index when read as an uncompressed record.
        debug!("initializing cache");
        let mut indices = BTreeMap::new();
        let mut intervals = RMap::new();
        let mut insert = |index, offset, len| {
            indices.insert(index, Self::frame(offset, len));
            intervals.insert(index);
        };
        if let Some((_, offset, len, record)) = replay.next().await.transpose()? {
            insert(record.index, offset, len);
        }

        // Subsequent frames only contribute their index and stored byte range.
        while let Some(result) = replay.next_as::<RecordIndex>(|_| &()).await {
            let (_, offset, len, RecordIndex(index)) = result?;
            insert(index, offset, len);
        }
        debug!(items = indices.len(), "cache initialized");
        let journal = replay.finish()?;

        // Initialize metrics
        let items_tracked = context.gauge("items_tracked", "Number of items tracked");
        let gets = context.counter("gets", "Number of gets performed");
        let has = context.counter("has", "Number of has performed");
        let syncs = context.counter("syncs", "Number of syncs called");
        let _ = items_tracked.try_set(indices.len());

        // Return populated cache
        Ok(Self {
            items_per_blob: cfg.items_per_blob.get(),
            journal,
            pending: BTreeSet::new(),
            oldest_allowed: 0,
            pruned: PrunedPrefix::default(),
            indices,
            intervals,
            items_tracked,
            gets,
            has,
            syncs,
        })
    }

    /// See [Cache::get].
    async fn get(&self, index: u64) -> Result<Option<V>, Error> {
        // Update metrics
        self.gets.inc();

        // Get index location
        let offset = match self.indices.get(&index) {
            Some(frame) => frame.start,
            None => return Ok(None),
        };

        // Fetch item from disk
        let section = self.section(index);
        let record = self.journal.get(section, offset).await?;
        Ok(Some(record.value))
    }

    /// See [Cache::next_gap].
    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        self.intervals.next_gap(index)
    }

    /// See [Cache::first].
    fn first(&self) -> Option<u64> {
        self.intervals.iter().next().map(|(&start, _)| start)
    }

    /// See [Cache::missing_items].
    fn missing_items(&self, start: u64, max: usize) -> Vec<u64> {
        self.intervals.missing_items(start, max)
    }

    /// See [Cache::has].
    fn has(&self, index: u64) -> bool {
        // Update metrics
        self.has.inc();

        // Check if index exists
        self.indices.contains_key(&index)
    }

    /// See [Cache::prune].
    async fn prune(mut self: Box<Self>, min: u64) -> Result<Box<Self>, Error> {
        // Compare indices before rounding so the boundary can advance within a section.
        if min <= self.oldest_allowed {
            return Ok(self);
        }

        // Deleted sections need no further sync. Keep pending writes in the boundary section.
        let start = self.section(min);
        debug!(min, "pruning cache");
        if start > self.section(self.oldest_allowed) {
            (self.journal, _) = self.journal.prune(start).await?;
            self.pending = self.pending.split_off(&start);
            self.pruned = PrunedPrefix::default();
        }

        // Remove every hidden index. Track retired bytes only in the section we keep.
        while let Some(entry) = self.indices.first_entry()
            && *entry.key() < min
        {
            let (index, frame) = entry.remove_entry();
            if index >= start {
                self.pruned.retire(frame);
            }
        }

        // Out-of-order puts can leave live frames between retired ones. Evict only the prefix.
        if self.pruned.end() > 0 {
            self.journal.prune_prefix(start, self.pruned.end())?;
        }

        // Use the exact boundary for gap queries and late puts.
        self.intervals.remove(0, min - 1);
        self.oldest_allowed = min;
        let _ = self.items_tracked.try_set(self.indices.len());
        Ok(self)
    }

    /// See [Cache::put].
    async fn put(mut self: Box<Self>, index: u64, value: V) -> Result<(Box<Self>, bool), Error> {
        // A put below the prune floor is satisfied without storing
        let oldest_allowed = self.oldest_allowed;
        if index < oldest_allowed {
            debug!(index, oldest_allowed, "ignoring put below prune floor");
            return Ok((self, false));
        }

        // Check for existing index
        if self.indices.contains_key(&index) {
            return Ok((self, true));
        }

        // Store item in journal
        let record = Record::new(index, value);
        let section = self.section(index);
        let (offset, len);
        (self.journal, offset, len) = self.journal.append(section, &record).await?;

        // Store index
        self.indices.insert(index, Self::frame(offset, len));

        // Add index to intervals
        self.intervals.insert(index);

        // Add section to pending
        self.pending.insert(section);

        // Update metrics
        let _ = self.items_tracked.try_set(self.indices.len());
        Ok((self, true))
    }

    /// See [Cache::sync].
    async fn sync(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.syncs.inc_by(self.pending.len() as u64);
        self.journal = self.journal.sync(&self.pending).await?;
        self.pending.clear();
        Ok(self)
    }

    /// See [Cache::destroy].
    async fn destroy(self) -> Result<(), Error> {
        self.journal.destroy().await
    }
}

/// Implementation of `Cache` storage.
///
/// Mutating functions consume the cache and return it only on success: an error (or a dropped
/// future) destroys the handle.
pub struct Cache<E: Storage + Metrics, V: CodecShared>(Box<Inner<E, V>>);

impl<E: Storage + Metrics, V: CodecShared> std::fmt::Debug for Cache<E, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("first_index", &self.0.intervals.first_index())
            .field("last_index", &self.0.intervals.last_index())
            .finish_non_exhaustive()
    }
}

impl<E: Storage + Metrics, V: CodecShared> Cache<E, V> {
    /// Initialize a new `Cache` instance.
    ///
    /// Rebuilds the index from the journal. Only the first value is decoded on open.
    /// Other value decoding errors surface on [Self::get].
    pub async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        Ok(Self(Box::new(Inner::init(context, cfg).await?)))
    }

    /// Retrieve an item from the [Cache].
    pub async fn get(&self, index: u64) -> Result<Option<V>, Error> {
        self.0.get(index).await
    }

    /// Retrieve the next gap in the [Cache].
    pub fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        self.0.next_gap(index)
    }

    /// Returns the first index in the [Cache].
    pub fn first(&self) -> Option<u64> {
        self.0.first()
    }

    /// Returns up to `max` missing items starting from `start`.
    ///
    /// This method iterates through gaps between existing ranges, collecting missing indices
    /// until either `max` items are found or there are no more gaps to fill.
    pub fn missing_items(&self, start: u64, max: usize) -> Vec<u64> {
        self.0.missing_items(start, max)
    }

    /// Check if an item exists in the [Cache].
    pub fn has(&self, index: u64) -> bool {
        self.0.has(index)
    }

    /// Hide indices below `min` and ignore subsequent puts there until restart.
    /// The boundary never decreases. Only whole sections are deleted, so reopening can
    /// expose earlier indices in the first retained section.
    pub async fn prune(mut self, min: u64) -> Result<Self, Error> {
        self.0 = self.0.prune(min).await?;
        Ok(self)
    }

    /// Store an item in the [Cache].
    ///
    /// Puts at an occupied index or below the live prune boundary do nothing.
    /// Reopening can expose an earlier value in a retained section.
    pub async fn put(mut self, index: u64, value: V) -> Result<Self, Error> {
        (self.0, _) = self.0.put(index, value).await?;
        Ok(self)
    }

    /// Sync all pending writes.
    pub async fn sync(mut self) -> Result<Self, Error> {
        self.0 = self.0.sync().await?;
        Ok(self)
    }

    /// Stores an item in the [Cache] and syncs it, plus any other pending writes, to disk.
    ///
    /// If the index already exists, the cache is just synced. A put satisfied below the
    /// prune floor stored nothing, so it skips the sync.
    pub async fn put_sync(mut self, index: u64, value: V) -> Result<Self, Error> {
        let stored;
        (self.0, stored) = self.0.put(index, value).await?;
        if !stored {
            return Ok(self);
        }
        self.sync().await
    }

    /// Remove all persistent data created by this [Cache].
    pub async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<Record<u64>>,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::codec::ReplayValue;
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Runner, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{self, Context},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[rstest::rstest]
    #[test_traced]
    fn restart_reads_indexes_across_sections(#[values(None, Some(1))] compression: Option<u8>) {
        deterministic::Runner::default().start(|context| async move {
            // Write out of order across sections using multi-byte indexes and small pages.
            let decodes = Arc::new(AtomicUsize::new(0));
            let config = || Config {
                partition: "index-replay".into(),
                items_per_blob: NZU64!(128),
                compression,
                codec_config: decodes.clone(),
                write_buffer: NZUsize!(256),
                replay_buffer: NZUsize!(64),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(4)),
            };
            let mut cache = Cache::init(context.child("seed"), config()).await.unwrap();
            for index in [3, 1, 130, 128, 129] {
                cache = cache.put(index, ReplayValue(index as u8)).await.unwrap();
            }
            drop(cache.sync().await.unwrap());

            // Only the first record goes through the value decoder during recovery.
            decodes.store(0, Ordering::Relaxed);
            let cache = Cache::<_, ReplayValue>::init(context.child("reopen"), config())
                .await
                .unwrap();
            assert_eq!(cache.first(), Some(1));
            assert_eq!(cache.missing_items(127, 2), [127]);
            assert_eq!(decodes.load(Ordering::Relaxed), 1);

            // Prune within a section and read through the recovered frame offsets.
            let cache = cache.prune(129).await.unwrap();
            assert!(!cache.has(128));
            for index in [129, 130] {
                assert_eq!(cache.get(index).await.unwrap().unwrap().0, index as u8);
            }
            assert_eq!(decodes.load(Ordering::Relaxed), 3);
        });
    }

    #[test_traced]
    fn test_prune_out_of_order_frame_pages() {
        deterministic::Runner::default().start(|context| async move {
            // Two ten-byte frames per page, in a different order from their indices.
            let cfg = Config {
                partition: "frames".into(),
                codec_config: (),
                compression: None,
                write_buffer: NZUsize!(128),
                replay_buffer: NZUsize!(128),
                items_per_blob: NZU64!(8),
                page_cache: CacheRef::new(NZU16!(20), NZUsize!(10)),
            };
            let mut cache = Cache::<_, u64>::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();

            // Warm all three pages so a miss after pruning demonstrates eviction.
            for index in [1, 3, 2, 4, 5, 6] {
                cache = cache.put(index, index).await.unwrap();
            }
            cache = cache.sync().await.unwrap();
            for index in 1..=6 {
                assert_eq!(cache.get(index).await.unwrap(), Some(index));
            }

            // A shared page stays hot until its last live frame is hidden.
            cache = cache.prune(3).await.unwrap();
            assert_eq!(cache.first(), Some(3));
            assert!(!cache.has(2));
            assert!(cache.0.journal.try_get_sync(0, 0).is_some());

            // Hiding index 3 closes the gap before index 2. Index 4 keeps its page.
            cache = cache.prune(4).await.unwrap();
            assert!(cache.0.journal.try_get_sync(0, 0).is_none());
            assert!(cache.0.journal.try_get_sync(0, 30).is_some());
            cache = cache.prune(5).await.unwrap();
            assert!(cache.0.journal.try_get_sync(0, 20).is_none());
            assert!(cache.0.journal.try_get_sync(0, 40).is_some());

            // Empty the live range. A lower request cannot make a late put visible.
            cache = cache.prune(7).await.unwrap();
            cache = cache.prune(1).await.unwrap();
            cache = cache.put(0, 90).await.unwrap();
            assert_eq!(cache.first(), None);

            // Append at the boundary, then delete the first section with a write pending in each.
            cache = cache.put(7, 70).await.unwrap();
            cache = cache.put(8, 80).await.unwrap();
            cache = cache.prune(8).await.unwrap();
            assert_eq!(cache.first(), Some(8));

            // A partial prune keeps the second section's pending writes for sync and replay.
            cache = cache.put(9, 90).await.unwrap();
            cache = cache.prune(9).await.unwrap();
            cache.sync().await.unwrap();

            // Reopening restores index 8 from the retained section.
            let cache = Cache::<_, u64>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(cache.first(), Some(8));
            assert_eq!(cache.get(8).await.unwrap(), Some(80));
            assert_eq!(cache.get(9).await.unwrap(), Some(90));
        });
    }

    type TestCache = Cache<Context, u64>;

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_cache_futures_are_send(cache: &TestCache, key: &u64) {
        is_send(cache.get(*key));
    }

    #[allow(dead_code)]
    fn assert_cache_destroy_is_send(cache: TestCache) {
        is_send(cache.destroy());
    }
}
