//! Blob management for a contiguous journal.

use super::metrics::PrefetchMetrics;
use crate::{
    Context,
    journal::{
        Error,
        durability::sync_handle,
        frame::{FrameReader, Limited, decode_item, decode_length_prefix},
    },
};
use bytes::Bytes;
use commonware_codec::{Buf, Codec, EncodeSize, Error as CodecError, OwnedBytes, ReadExt, Write};
use commonware_formatting::hex;
use commonware_runtime::{
    Blob as RBlob, Buf as _, Error as RError, Handle, IoBuf, IoBufMut, IoBufs, ReadOptions,
    SyncCompletion,
    buffer::paged::{
        CacheRef, Recovery as PagedRecovery, Replay as PagedReplay, Sealed, WarmError, Writer,
    },
    telemetry::metrics::{Counter, Gauge, GaugeExt as _, MetricsExt as _},
};
use commonware_utils::{futures::try_join_all, radix::Map};
use std::{borrow::Cow, collections::BTreeMap, future::Future, num::NonZeroUsize, ops::Range};
use tracing::{debug, warn};

/// Metrics for a journal's blobs.
struct Metrics {
    tracked: Gauge,
    synced: Counter,
    pruned: Counter,
}

impl Metrics {
    fn new<E: Context>(context: &E) -> Self {
        Self {
            tracked: context.gauge("tracked", "Number of blobs held"),
            synced: context.counter("synced", "Number of blob sync requests"),
            pruned: context.counter("pruned", "Number of blobs pruned"),
        }
    }
}

/// A storage partition holding blobs.
pub(super) struct Partition<E: Context> {
    context: E,
    name: String,
    page_cache: CacheRef,
    write_buffer: NonZeroUsize,
}

impl<E: Context> Partition<E> {
    pub(super) const fn new(
        context: E,
        name: String,
        page_cache: CacheRef,
        write_buffer: NonZeroUsize,
    ) -> Self {
        Self {
            context,
            name,
            page_cache,
            write_buffer,
        }
    }

    /// Open the given blob as a [`Writer`], creating it if it does not exist.
    pub(super) async fn open(&self, blob: u64) -> Result<Writer<E::Blob>, Error> {
        let name = blob.to_be_bytes();
        let (blob, size) = self.context.open(&self.name, &name).await?;
        Ok(Writer::new(blob, size, self.write_buffer.get(), self.page_cache.clone()).await?)
    }

    /// Open a blob under exclusive initialization ownership.
    pub(super) async fn open_recovery(&self, index: u64) -> Result<PagedRecovery<E::Blob>, Error> {
        let (blob, size) = self.context.open(&self.name, &index.to_be_bytes()).await?;
        Ok(
            PagedRecovery::open(blob, size, self.write_buffer.get(), self.page_cache.clone())
                .await?,
        )
    }

    /// Scan a partition's blob names, treating a missing partition as empty.
    pub(super) async fn scan_names(context: &E, name: &str) -> Result<Vec<Vec<u8>>, Error> {
        match context.scan(name).await {
            Ok(names) => Ok(names),
            Err(RError::PartitionMissing(_)) => Ok(Vec::new()),
            Err(err) => Err(Error::Runtime(err)),
        }
    }

    /// Parse blob names into sorted indices.
    pub(super) fn indices(names: Vec<Vec<u8>>) -> Result<Vec<u64>, Error> {
        let mut indices = Vec::with_capacity(names.len());
        for name in names {
            let bytes: [u8; 8] = name
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidBlobName(hex(&name)))?;
            indices.push(u64::from_be_bytes(bytes));
        }
        indices.sort_unstable();
        Ok(indices)
    }

    /// Open every blob in `names` as a [`PagedRecovery`], keyed by blob index.
    pub(super) async fn open_many(
        &self,
        names: Vec<Vec<u8>>,
    ) -> Result<BTreeMap<u64, PagedRecovery<E::Blob>>, Error> {
        let mut blobs = BTreeMap::new();
        for name in names {
            let hex_name = hex(&name);
            let bytes: [u8; 8] = name
                .try_into()
                .map_err(|_| Error::InvalidBlobName(hex_name.clone()))?;
            let index = u64::from_be_bytes(bytes);
            let writer = self.open_recovery(index).await?;
            debug!(index, blob = hex_name, "loaded blob");
            blobs.insert(index, writer);
        }
        Ok(blobs)
    }

    /// Scan the partition and open every existing blob as a [`PagedRecovery`], keyed by blob index.
    pub(super) async fn open_all(&self) -> Result<BTreeMap<u64, PagedRecovery<E::Blob>>, Error> {
        let names = Self::scan_names(&self.context, &self.name).await?;
        self.open_many(names).await
    }

    /// Open only blobs that may contain items below a cap, returning discarded blob indices.
    pub(super) async fn open_bounded(
        &self,
        max_size: u64,
        items_per_blob: u64,
    ) -> Result<(BTreeMap<u64, PagedRecovery<E::Blob>>, Vec<u64>), Error> {
        let names = Self::scan_names(&self.context, &self.name).await?;
        let indices = Self::indices(names)?;
        let mut pending = BTreeMap::new();
        let mut discarded = Vec::new();
        for index in indices {
            let first = super::blob_first_position(index, items_per_blob)?;
            if first >= max_size {
                discarded.push(index);
            } else {
                pending.insert(index, self.open_recovery(index).await?);
            }
        }
        Ok((pending, discarded))
    }

    /// Remove the given blob.
    pub(super) async fn remove(&self, blob: u64) -> Result<(), Error> {
        self.context
            .remove(&self.name, Some(&blob.to_be_bytes()))
            .await?;
        Ok(())
    }

    /// Remove an entire partition by name, treating "already missing" as success.
    pub(super) async fn remove_all(context: &E, name: &str) -> Result<(), Error> {
        match context.remove(name, None).await {
            Ok(()) | Err(RError::PartitionMissing(_)) => Ok(()),
            Err(err) => Err(Error::Runtime(err)),
        }
    }

    /// Select the blob partition for `prefix` using legacy-first compatibility rules: the
    /// legacy partition (`prefix` itself) if it contains data, otherwise `{prefix}-blobs`.
    /// Both containing data is corruption.
    ///
    /// Returns the chosen partition's name together with the blob names found in it while
    /// selecting, so the caller can open those blobs without listing the partition a second time.
    // TODO(#2941): Remove legacy partition support
    pub(super) async fn select(context: &E, prefix: &str) -> Result<(String, Vec<Vec<u8>>), Error> {
        let new_partition = format!("{prefix}-blobs");
        let legacy_blobs = Self::scan_names(context, prefix).await?;
        let new_blobs = Self::scan_names(context, &new_partition).await?;

        if !legacy_blobs.is_empty() && !new_blobs.is_empty() {
            return Err(Error::Corruption(format!(
                "both legacy and blobs partitions contain data: legacy={prefix} blobs={new_partition}"
            )));
        }

        if !legacy_blobs.is_empty() {
            Ok((prefix.into(), legacy_blobs))
        } else {
            Ok((new_partition, new_blobs))
        }
    }
}

/// A journal's blobs: contiguous sealed blobs ending in one writable tail.
pub(super) struct Writable<E: Context> {
    partition: Partition<E>,
    metrics: Metrics,

    /// The writable tail.
    tail: Writer<E::Blob>,

    /// The sealed range is `oldest_blob_index..tail_blob_index`.
    oldest_blob_index: u64,
    tail_blob_index: u64,

    /// Absolute indices let snapshots share every untouched subtree across rolls and prunes.
    sealed: Map<Sealed<E::Blob>>,

    /// Sync of the tail's predecessor.
    tail_predecessor_sync: Option<SyncCompletion>,
}

impl<E: Context> Writable<E> {
    /// Build from recovered writers: seal every blob below `tail_blob` and install the tail,
    /// opening an empty one if absent.
    ///
    /// # Invariants
    ///
    /// - Retained blobs must be contiguous.
    /// - No blob may exceed `tail_blob`.
    /// - Any blobs present must end at `tail_blob`.
    pub(super) async fn recover(
        partition: Partition<E>,
        pending: BTreeMap<u64, PagedRecovery<E::Blob>>,
        tail_blob: u64,
    ) -> Result<Self, Error> {
        if let Some(&newest) = pending.keys().next_back()
            && newest > tail_blob
        {
            return Err(Error::Corruption(format!(
                "blobs > tail blob {tail_blob} exist (newest={newest})"
            )));
        }
        let oldest = pending.keys().next().copied();
        let mut sealed = Map::new();
        let mut syncs = Vec::with_capacity(pending.len());
        let mut tail: Option<Writer<E::Blob>> = None;
        let mut expected = oldest;
        for (blob, writer) in pending {
            let writer: Writer<_> = writer.into();
            if expected != Some(blob) {
                return Err(Error::Corruption(format!(
                    "retained blobs must be contiguous (expected {expected:?}, got {blob})"
                )));
            }
            expected = blob.checked_add(1);
            if blob == tail_blob {
                tail = Some(writer);
            } else {
                let (sealed_blob, sync) = writer.seal().await?;
                syncs.push(sync);
                sealed.insert(blob, sealed_blob);
            }
        }

        // Each sealed blob contributes one sync, excluding the writable tail.
        let sealed_count = syncs.len();
        try_join_all(syncs).await?;
        let tail = match tail {
            Some(writer) => writer,
            None => partition.open(tail_blob).await?,
        };

        // A nonempty sealed range must reach the writable tail.
        let oldest_blob_index = tail_blob
            .checked_sub(sealed_count as u64)
            .filter(|&idx| sealed_count == 0 || Some(idx) == oldest)
            .ok_or_else(|| {
                Error::Corruption(format!("retained blobs must end at tail blob {tail_blob}"))
            })?;

        let metrics = Metrics::new(&partition.context);
        let _ = metrics.tracked.try_set(sealed_count + 1);
        Ok(Self {
            partition,
            metrics,
            tail,
            oldest_blob_index,
            tail_blob_index: tail_blob,
            sealed,
            tail_predecessor_sync: None,
        })
    }

    /// Index of the oldest retained blob.
    pub(super) const fn oldest_blob_index(&self) -> u64 {
        self.oldest_blob_index
    }

    /// Index of the newest blob.
    pub(super) const fn tail_blob_index(&self) -> u64 {
        self.tail_blob_index
    }

    /// Encode a value directly into the tail's write buffer if it fits, returning its logical
    /// offset. See [Writer::try_append_value].
    pub(super) fn try_append_value<T: EncodeSize + Write>(&mut self, value: &T) -> Option<u64> {
        self.tail.try_append_value(value)
    }

    /// Append `buf` to the tail's write buffer if it fits, returning its logical offset. See
    /// [Writer::try_append].
    pub(super) fn try_append(&mut self, buf: &[u8]) -> Option<u64> {
        self.tail.try_append(buf)
    }

    /// Append owned bytes to the tail, returning the logical offset of the first byte.
    pub(super) async fn append_owned(mut self, buf: IoBuf) -> Result<(Self, u64), Error> {
        let (tail, offset) = self.tail.append_owned(buf).await?;
        self.tail = tail;
        Ok((self, offset))
    }

    /// Borrow the current blobs for a live reader.
    pub(super) const fn reader(&self) -> Blobs<'_, E::Blob> {
        Blobs {
            tail_blob_index: self.tail_blob_index,
            sealed: Cow::Borrowed(&self.sealed),
            tail: Blob::Writer(&self.tail),
        }
    }

    /// Capture owned blob handles for a snapshot reader.
    pub(super) async fn snapshot(mut self) -> Result<(Self, Blobs<'static, E::Blob>), Error> {
        // Freeze the live tail before combining it with the immutable history.
        let (tail, snapshot) = self.tail.snapshot().await?;
        self.tail = tail;
        let blobs = Blobs {
            tail_blob_index: self.tail_blob_index,
            sealed: Cow::Owned(self.sealed.clone()),
            tail: Blob::Sealed(snapshot),
        };
        Ok((self, blobs))
    }

    /// Seal the tail, start syncing it, and open the next blob as the new tail.
    pub(super) async fn seal_tail(mut self) -> Result<Self, Error> {
        // Observe both outstanding syncs before creating a successor blob.
        self.drain_tail_predecessor_sync().await?;
        self.tail = self.tail.wait_for_sync().await?;

        // Install a fresh tail and retain the sealed predecessor's durability completion.
        let next_blob = self
            .tail_blob_index()
            .checked_add(1)
            .ok_or(Error::OffsetOverflow)?;
        let new_writer = self.partition.open(next_blob).await?;
        let old_writer = std::mem::replace(&mut self.tail, new_writer);
        let (sealed, handle) = old_writer.seal().await?;
        self.metrics.tracked.inc();
        self.metrics.synced.inc();
        self.sealed.insert(self.tail_blob_index, sealed);
        self.tail_blob_index = next_blob;
        assert!(self.tail_predecessor_sync.is_none());
        self.tail_predecessor_sync = Some(handle.share_sync());
        Ok(self)
    }

    /// Return the first blob to retain and its first item position if pruning advances.
    pub(super) fn prune_target(
        &self,
        min_position: u64,
        items_per_blob: u64,
    ) -> Option<(u64, u64)> {
        let blob =
            super::position_to_blob(min_position, items_per_blob).min(self.tail_blob_index());
        if blob <= self.oldest_blob_index() {
            return None;
        }

        // The retained blob starts at or before min_position, so the product fits.
        Some((blob, blob * items_per_blob))
    }

    /// Drop every blob below `min_blob` and remove its file, oldest-first. Safe with live readers:
    /// snapshot readers keep their own handles, which the runtime's read-after-remove contract keeps
    /// valid.
    ///
    /// # Invariants
    ///
    /// - `oldest_blob_index < min_blob <= tail_blob_index`
    pub(super) async fn prune(mut self, min_blob: u64) -> Result<Self, Error> {
        assert!(self.oldest_blob_index < min_blob && min_blob <= self.tail_blob_index());

        // Observe outstanding sync failures before removing any retained data.
        self.drain_tail_predecessor_sync().await?;
        self.tail = self.tail.wait_for_sync().await?;

        // Release the prefix in the live view before unlinking its blobs.
        let prev_oldest_blob_index = self.oldest_blob_index;
        self.sealed.remove_below(min_blob);
        self.oldest_blob_index = min_blob;

        for blob in prev_oldest_blob_index..min_blob {
            self.partition.remove(blob).await?;
            self.metrics.tracked.dec();
            self.metrics.pruned.inc();
        }
        Ok(self)
    }

    /// Prune the oldest retained blob below logical `offset`. A sealed blob prunes through
    /// [Sealed::prune] and the tail through [Writer::prune]. The pages lying entirely below the
    /// pruned bytes leave the page cache, and snapshots taken earlier read them from the blob
    /// without caching them again.
    pub(super) fn prune_below(&self, offset: u64) {
        match self.sealed.get(self.oldest_blob_index) {
            Some(sealed) => sealed.prune(offset),
            None => self.tail.prune(offset),
        }
    }

    /// Remove every blob and start an empty journal with its tail at `tail_blob`.
    ///
    /// Safe with live readers, like [Self::prune]: snapshot readers keep their own handles, which
    /// the runtime's read-after-remove contract keeps valid.
    pub(super) async fn clear(mut self, tail_blob: u64) -> Result<Self, Error> {
        // Observe outstanding sync failures before removing any retained data.
        self.drain_tail_predecessor_sync().await?;
        self.tail = self.tail.wait_for_sync().await?;

        for blob in self.oldest_blob_index..=self.tail_blob_index() {
            self.partition.remove(blob).await?;
        }
        let _ = self.metrics.tracked.try_set(0);
        self.tail = self.partition.open(tail_blob).await?;
        self.metrics.tracked.inc();
        self.oldest_blob_index = tail_blob;
        self.tail_blob_index = tail_blob;
        self.sealed = Map::new();
        Ok(self)
    }

    /// Wait for the predecessor's durability completion.
    async fn drain_tail_predecessor_sync(&mut self) -> Result<(), Error> {
        if let Some(predecessor) = self.tail_predecessor_sync.take() {
            predecessor.await?;
        }
        Ok(())
    }

    /// Start syncing the tail, returning a handle that completes once both the tail and its
    /// predecessor are durable.
    pub(super) async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        let (blobs, writes) = self.start_syncs().await?;
        Ok((blobs, sync_handle(writes.into_iter().flatten())))
    }

    /// The sealed predecessor and writable tail can finish independently.
    pub(super) async fn start_syncs(
        mut self,
    ) -> Result<(Self, [Option<SyncCompletion>; 2]), Error> {
        // Only the preceding sync of this same tail must finish before submission.
        self.tail = self.tail.wait_for_sync().await?;
        let (tail, sync) = self.tail.start_sync().await?;
        self.tail = tail;
        self.metrics.synced.inc();
        let writes = [self.tail_predecessor_sync.clone(), Some(sync.share_sync())];
        Ok((self, writes))
    }

    /// Wait for every started sync to complete, surfacing a failure without changing any blob.
    pub(super) async fn wait_for_sync(mut self) -> Result<Self, Error> {
        self.drain_tail_predecessor_sync().await?;
        self.tail = self.tail.wait_for_sync().await?;
        Ok(self)
    }

    /// Remove every blob and the partition itself, after observing any started sync so a failed
    /// sync removes nothing.
    pub(super) async fn destroy(self) -> Result<(), Error> {
        let blobs = self.wait_for_sync().await?;
        let tail_blob = blobs.tail_blob_index();
        drop(blobs.tail);
        for blob in blobs.oldest_blob_index..=tail_blob {
            blobs.partition.remove(blob).await?;
        }
        Partition::remove_all(&blobs.partition.context, &blobs.partition.name).await
    }
}

/// Byte ranges of immutable blob views to read into the page cache.
///
/// Holds its own immutable blob views (see [Blobs::immutable]), so warming borrows nothing from
/// the journal. A warm can run concurrently with any journal operation and be dropped at any
/// point. Its views hold blobs open even before the warm is first polled. Finish or drop the warm
/// before reopening the journal. A view's pages never change under its cache id, since writers
/// only append and a reopened blob gets a fresh id. A view stays readable after the journal prunes
/// or clears its blob, since a removed blob's open handles remain readable (see
/// [commonware_runtime::Storage::remove]).
pub(super) struct Warm<B: RBlob> {
    /// Each blob with its byte ranges.
    groups: Vec<(Sealed<B>, ByteRanges)>,
    /// What the warm expects of its pages.
    expectation: Expectation,
    /// Where each read is recorded.
    metrics: PrefetchMetrics,
}

/// `(offset, len)` byte ranges of one blob, ascending by offset.
type ByteRanges = Vec<(u64, u64)>;

impl<B: RBlob> Warm<B> {
    pub(super) const fn new(metrics: PrefetchMetrics, expectation: Expectation) -> Self {
        Self {
            groups: Vec::new(),
            expectation,
            metrics,
        }
    }

    /// Add `blob`'s `(offset, len)` byte ranges, given in ascending offset order, as far as
    /// `budget` allows.
    pub(super) fn push(
        &mut self,
        blob: Sealed<B>,
        ranges: impl IntoIterator<Item = (u64, u64)>,
        budget: &mut Budget,
    ) {
        let ranges = budget.admit(&blob, ranges);
        if !ranges.is_empty() {
            self.groups.push((blob, ranges));
        }
    }

    /// Read the missing pages in one batch per blob (see [Expectation::warm]).
    pub(super) async fn run(self) -> Result<(), RError> {
        let expectation = self.expectation;
        if let [(blob, ranges)] = self.groups.as_slice() {
            return self.metrics.record(expectation.warm(blob, ranges).await);
        }
        let reads = self
            .groups
            .iter()
            .map(|(blob, ranges)| expectation.warm(blob, ranges));
        warm_all(&self.metrics, reads).await
    }
}

/// Record each completed read even if the caller drops the remaining work.
pub(super) async fn warm_all(
    metrics: &PrefetchMetrics,
    reads: impl Iterator<Item = impl Future<Output = Result<usize, WarmError>>>,
) -> Result<(), RError> {
    try_join_all(reads.map(|read| async move { metrics.record(read.await) })).await?;
    Ok(())
}

/// What a prefetch expects of the pages it warms until their first read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Expectation {
    /// A read soon, so its pages wait in the page cache's Main section (see [Sealed::warm]).
    #[default]
    Soon,
    /// A single read soon, so its pages are admitted like demand misses (see
    /// [Sealed::warm_once]).
    Once,
}

impl Expectation {
    /// The capacity of the section of `blob`'s page cache that bounds how many pages warmed with
    /// this expectation stay cached together until read.
    fn capacity<B: RBlob>(self, blob: &Sealed<B>) -> usize {
        match self {
            Self::Soon => blob.page_cache().main_capacity(),
            Self::Once => blob.page_cache().small_capacity(),
        }
    }

    /// Read the pages covering `ranges` of `blob` into the page cache (see [Sealed::warm] and
    /// [Sealed::warm_once]).
    pub(super) async fn warm<B: RBlob>(
        self,
        blob: &Sealed<B>,
        ranges: &[(u64, u64)],
    ) -> Result<usize, WarmError> {
        match self {
            Self::Soon => blob.warm(ranges).await,
            Self::Once => blob.warm_once(ranges).await,
        }
    }
}

/// How many of the pages in the page cache section a prefetch warms into (see
/// [Expectation::capacity]) one logical prefetch may warm, as a divisor of that section's
/// capacity. Warmed pages survive until read only while they fit in it, so half lets two
/// prefetches in flight fit together.
const SECTION_SHARE: usize = 2;

/// The pages one logical prefetch may still warm, shared by every blob it reads.
///
/// Ranges are admitted in order until one covers more pages than remain, after which the rest are
/// skipped, so one oversized prefetch does not evict its own pages before they are read. A prefetch
/// that expects a single read promises less: a page it finds already in Small keeps its place
/// there, so the pages it admits afterward can evict that page. Every page a range covers counts,
/// whether the warm reads it, joins another read of it, or finds it resident. A sealed blob's
/// partial last page is held in memory and never warmed, so it is free. Pages are deduplicated
/// within one call, so a page covered by ranges offered in separate calls can be charged once per
/// call, which only makes the budget stricter.
#[derive(Default)]
pub(super) struct Budget {
    /// What the prefetch expects of its pages, which selects the page cache section it shares.
    expectation: Expectation,
    /// The capacity of that section, the budget, and the pages it has left, once the first range
    /// is offered.
    state: Option<BudgetState>,
    /// Whether [Self::admit] skipped a range, after which it skips every later one.
    exhausted: bool,
    /// Pages the skipped ranges cover, each counted once per call.
    skipped: u64,
}

/// See [Budget::state].
struct BudgetState {
    capacity: usize,
    limit: usize,
    remaining: usize,
}

/// A share of a [Budget] set aside by [Budget::reserve] for ranges admitted across several calls.
pub(super) struct Share {
    /// Pages left in the share.
    pages: usize,
    /// Whether a range was skipped, after which every later one is.
    skipping: bool,
}

impl Budget {
    /// A budget for one logical prefetch with `expectation`.
    pub(super) fn new(expectation: Expectation) -> Self {
        Self {
            expectation,
            ..Self::default()
        }
    }

    /// The budget's state, read from `blob`'s page cache when first needed.
    fn state<B: RBlob>(&mut self, blob: &Sealed<B>) -> &mut BudgetState {
        let expectation = self.expectation;
        self.state.get_or_insert_with(|| {
            let capacity = expectation.capacity(blob);
            let limit = (capacity / SECTION_SHARE).max(1);
            BudgetState {
                capacity,
                limit,
                remaining: limit,
            }
        })
    }

    /// Whether [Self::admit] has skipped a range, after which it skips every later one.
    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Keep the ranges (ascending by offset) of `blob` that fit and cover at least one new
    /// page. Once a range does not fit, every later range is skipped.
    pub(super) fn admit<B: RBlob>(
        &mut self,
        blob: &Sealed<B>,
        ranges: impl IntoIterator<Item = (u64, u64)>,
    ) -> ByteRanges {
        let mut share = Share {
            pages: usize::MAX,
            skipping: self.exhausted,
        };
        let admitted = self.admit_within(blob, ranges, &mut share);
        self.exhausted = share.skipping;
        admitted
    }

    /// Set aside `1 / divisor` of the pages left, for ranges admitted with
    /// [Self::admit_within]. The rest stays available to [Self::admit]. `blob` supplies the page
    /// cache if no range was offered yet.
    pub(super) fn reserve<B: RBlob>(&mut self, blob: &Sealed<B>, divisor: usize) -> Share {
        let skipping = self.exhausted;
        Share {
            pages: self.state(blob).remaining / divisor,
            skipping,
        }
    }

    /// Like [Self::admit], drawing on `share` as well as the budget. A range that does not fit
    /// in either skips the share's later ranges, in this call and later ones, but not those of
    /// [Self::admit].
    pub(super) fn admit_within<B: RBlob>(
        &mut self,
        blob: &Sealed<B>,
        ranges: impl IntoIterator<Item = (u64, u64)>,
        share: &mut Share,
    ) -> ByteRanges {
        let page_size = u64::from(blob.page_cache().page_size().get());
        let full_pages_end = blob.size() / page_size * page_size;
        let state = self.state(blob);
        let mut admitted = Vec::new();
        let mut skipped = 0;
        // Skip ranges already covered by a previous page before computing page numbers.
        // Many consecutive frames or offsets can share one page.
        let mut covered = 0;
        for (offset, len) in ranges {
            let start = offset.max(covered);
            let end = offset.saturating_add(len).min(full_pages_end);
            if start >= end {
                continue;
            }
            let next = end.div_ceil(page_size);
            let pages = next - start / page_size;
            covered = next * page_size;
            let fits = usize::try_from(pages)
                .is_ok_and(|pages| pages <= share.pages && pages <= state.remaining);
            if share.skipping || !fits {
                share.skipping = true;
                skipped += pages;
                continue;
            }
            share.pages -= pages as usize;
            state.remaining -= pages as usize;
            admitted.push((offset, len));
        }
        self.skipped += skipped;
        admitted
    }

    /// Log, once, how many pages the budget skipped, if any.
    pub(super) fn finish(&self) {
        if let Some(state) = &self.state
            && self.skipped > 0
        {
            warn!(
                expectation = ?self.expectation,
                capacity = state.capacity,
                budget = state.limit,
                skipped_pages = self.skipped,
                "prefetch truncated by its page budget"
            );
        }
    }
}

/// Blob handles for a contiguous journal view.
///
/// Stores sealed history separately from the tail because the tail can use a different read path.
pub(super) struct Blobs<'a, B: RBlob> {
    tail_blob_index: u64,
    /// Live readers borrow the map. An owned snapshot shares its root.
    sealed: Cow<'a, Map<Sealed<B>>>,
    /// Tail blob.
    tail: Blob<'a, B>,
}

/// A read handle for one journal blob.
pub(super) enum Blob<'a, B: RBlob> {
    /// Writable tail. Point reads go through the writer's cache-aware logical view, and
    /// [`Self::replay_range`] chooses the replay path.
    Writer(&'a Writer<B>),
    /// Immutable historical blob.
    Sealed(Sealed<B>),
}

impl<B: RBlob> Clone for Blob<'_, B> {
    fn clone(&self) -> Self {
        match self {
            Self::Writer(writer) => Self::Writer(writer),
            Self::Sealed(sealed) => Self::Sealed(sealed.clone()),
        }
    }
}

impl<'a, B: RBlob> Blob<'a, B> {
    /// Return the blob's logical size.
    pub(super) fn size(&self) -> u64 {
        match self {
            Self::Writer(writer) => writer.size(),
            Self::Sealed(sealed) => sealed.size(),
        }
    }

    /// Read into `buf` if the data is already cached.
    pub(super) fn try_read_sync_into(&self, buf: &mut [u8], offset: u64) -> bool {
        match self {
            Self::Writer(writer) => writer.try_read_sync_into(buf, offset),
            Self::Sealed(sealed) => sealed.try_read_sync_into(buf, offset),
        }
    }

    /// Read exactly `len` bytes at `offset`.
    pub(super) async fn read_at(&self, offset: u64, len: usize) -> Result<IoBufs, Error> {
        match self {
            Self::Writer(writer) => Ok(writer.read_at(offset, len).await?),
            Self::Sealed(sealed) => Ok(sealed.read_at(offset, len).await?),
        }
    }

    /// Read up to `len` bytes at `offset`.
    pub(super) async fn read_up_to(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufMut> + Send,
    ) -> Result<(IoBufMut, usize), Error> {
        match self {
            Self::Writer(writer) => Ok(writer.read_up_to(offset, len, bufs).await?),
            Self::Sealed(sealed) => Ok(sealed.read_up_to(offset, len, bufs).await?),
        }
    }

    /// Return a sequential replay handle over the bytes in `range`, which ends with the blob if
    /// the blob is shorter. The handle yields nothing past the range and reads no page past the
    /// one that holds its last byte, so a replay of part of a blob does not read ahead into the
    /// rest of it.
    ///
    /// Constructing the handle is cheap. Paged replay stores prefetch settings, and writer-view
    /// replay starts with an empty buffer. Read buffers are allocated later by `Replay::ensure`.
    ///
    /// A sealed blob, or a writable tail whose write buffer holds no unwritten full page (as
    /// after a sync), is replayed from the blob in batches with `read_options`. A tail still
    /// holding one is replayed through a live view of the writer, which reads through its page
    /// cache without flushing it.
    pub(super) fn replay_range(
        self,
        range: Range<u64>,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<Replay<'a, B>, Error> {
        let sealed = match self {
            Self::Writer(writer) => match writer.try_snapshot() {
                Some(snapshot) => snapshot,
                None => return Replay::view(Self::Writer(writer), range, buffer_size),
            },
            Self::Sealed(sealed) => sealed,
        };
        let mut replay = sealed.replay(buffer_size, read_options)?;
        let end = range.end.min(replay.blob_size());
        replay.seek_to_range(range.start..end)?;
        Ok(Replay::paged(replay))
    }

    /// Read fixed-size items at sorted byte offsets into `buf`.
    pub(super) async fn read_many_into(
        &self,
        buf: &mut [u8],
        offsets: &[u64],
        item_size: NonZeroUsize,
    ) -> Result<usize, Error> {
        match self {
            Self::Writer(writer) => Ok(writer.read_many_into(buf, offsets, item_size).await?),
            Self::Sealed(sealed) => Ok(sealed.read_many_into(buf, offsets, item_size).await?),
        }
    }

    /// Like [`Self::read_many_into`], but each `(offset, len)` range has its own length.
    pub(super) async fn read_ranges_into(
        &self,
        buf: &mut [u8],
        ranges: &[(u64, usize)],
    ) -> Result<usize, Error> {
        match self {
            Self::Writer(writer) => Ok(writer.read_ranges_into(buf, ranges).await?),
            Self::Sealed(sealed) => Ok(sealed.read_ranges_into(buf, ranges).await?),
        }
    }

    /// Like [`Self::read_many_into`], but synchronous and cache-only. Returns the indices of
    /// items that require a blob read. Their slots in `buf` hold unspecified bytes.
    pub(super) fn try_read_many_sync_into(
        &self,
        buf: &mut [u8],
        offsets: &[u64],
        item_size: NonZeroUsize,
    ) -> Vec<usize> {
        match self {
            Self::Writer(writer) => writer.try_read_many_sync_into(buf, offsets, item_size),
            Self::Sealed(sealed) => sealed.try_read_many_sync_into(buf, offsets, item_size),
        }
    }

    /// Like [`Self::try_read_many_sync_into`], but for variable-length `(offset, len)` ranges.
    pub(super) fn try_read_ranges_sync_into(
        &self,
        buf: &mut [u8],
        ranges: &[(u64, usize)],
    ) -> Vec<usize> {
        match self {
            Self::Writer(writer) => writer.try_read_ranges_sync_into(buf, ranges),
            Self::Sealed(sealed) => sealed.try_read_ranges_sync_into(buf, ranges),
        }
    }
}

impl<B: RBlob> FrameReader for Blob<'_, B> {
    async fn read_up_to(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufMut> + Send,
    ) -> Result<IoBufMut, Error> {
        Self::read_up_to(self, offset, len, bufs)
            .await
            .map(|(buf, _)| buf)
    }

    async fn read_at(&self, offset: u64, len: usize) -> Result<IoBufs, Error> {
        Self::read_at(self, offset, len).await
    }
}

/// Sequential replay over either a sealed paged blob or a live writer view.
///
/// Decoding methods select a concrete backing buffer before reading fields so the
/// compiler can specialize length checks and field-copy loops. Only the concrete
/// buffers implement [`Buf`], keeping codec readers behind this dispatch.
pub(super) struct Replay<'a, B: RBlob> {
    inner: ReplayInner<'a, B>,
}

/// Backing strategy for sequential blob replay.
enum ReplayInner<'a, B: RBlob> {
    /// Paged replay over sealed data. CRC bytes are validated and skipped by the runtime buffer.
    Paged(PagedReplay<B>),
    /// Logical replay over a live writer or any other blob view.
    View(ViewReplay<'a, B>),
}

impl<'a, B: RBlob> Replay<'a, B> {
    /// Decode an item through its concrete backing buffer.
    pub(super) fn read<A: ReadExt>(&mut self) -> Result<A, CodecError> {
        match &mut self.inner {
            ReplayInner::Paged(replay) => A::read(replay),
            ReplayInner::View(replay) => A::read(replay),
        }
    }

    /// Decode a frame length through its concrete backing buffer.
    #[inline]
    pub(super) fn read_length(&mut self) -> Result<(usize, usize), Error> {
        match &mut self.inner {
            ReplayInner::Paged(replay) => decode_length_prefix(replay),
            ReplayInner::View(replay) => decode_length_prefix(replay),
        }
    }

    /// Decode a frame payload bounded to `len` bytes through its concrete backing buffer.
    pub(super) fn decode<V: Codec>(
        &mut self,
        len: usize,
        cfg: &V::Cfg,
        compressed: bool,
    ) -> Result<V, Error> {
        match &mut self.inner {
            ReplayInner::Paged(replay) => {
                decode_item::<V>(Limited::new(replay, len), cfg, compressed)
            }
            ReplayInner::View(replay) => decode_item::<V>(replay.take(len), cfg, compressed),
        }
    }

    /// Wrap a paged replay handle.
    const fn paged(replay: PagedReplay<B>) -> Self {
        Self {
            inner: ReplayInner::Paged(replay),
        }
    }

    /// Build a replay handle over the bytes of a logical blob view in `range`.
    fn view(
        blob: Blob<'a, B>,
        range: Range<u64>,
        buffer_size: NonZeroUsize,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: ReplayInner::View(ViewReplay::new(blob, range, buffer_size)?),
        })
    }

    /// Return whether the replay has read up to its end: the end of its range, or of the blob
    /// if the blob is shorter.
    ///
    /// The replay buffer may still hold bytes after this becomes true.
    pub(super) const fn is_exhausted(&self) -> bool {
        match &self.inner {
            ReplayInner::Paged(replay) => replay.is_exhausted(),
            ReplayInner::View(replay) => replay.is_exhausted(),
        }
    }

    /// Ensure at least `n` logical bytes are buffered unless the replay ends first.
    pub(super) async fn ensure(&mut self, n: usize) -> Result<bool, Error> {
        match &mut self.inner {
            ReplayInner::Paged(replay) => Ok(replay.ensure(n).await?),
            ReplayInner::View(replay) => replay.ensure(n).await,
        }
    }
}

impl<B: RBlob> bytes::Buf for Replay<'_, B> {
    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        match &mut self.inner {
            ReplayInner::Paged(replay) => replay.copy_to_bytes(len),
            ReplayInner::View(replay) => replay.copy_to_bytes(len),
        }
    }

    fn remaining(&self) -> usize {
        match &self.inner {
            ReplayInner::Paged(replay) => replay.remaining(),
            ReplayInner::View(replay) => replay.remaining(),
        }
    }

    fn chunk(&self) -> &[u8] {
        match &self.inner {
            ReplayInner::Paged(replay) => replay.chunk(),
            ReplayInner::View(replay) => replay.chunk(),
        }
    }

    fn advance(&mut self, cnt: usize) {
        match &mut self.inner {
            ReplayInner::Paged(replay) => replay.advance(cnt),
            ReplayInner::View(replay) => replay.advance(cnt),
        }
    }
}

/// Sequential read buffer over a live journal blob view.
struct ViewReplay<'a, B: RBlob> {
    /// The source blob view.
    blob: Blob<'a, B>,
    /// Next logical offset to read from `blob`.
    offset: u64,
    /// The logical offset the replay ends at, unless the source blob ends first.
    end: u64,
    /// Minimum read size when more bytes are needed.
    buffer_size: NonZeroUsize,
    /// Buffered logical bytes.
    buf: IoBufs,
    /// Whether `offset` has reached `end` or the source blob's logical size.
    exhausted: bool,
}

impl<'a, B: RBlob> ViewReplay<'a, B> {
    /// Create a view replay of the bytes in `range`.
    fn new(blob: Blob<'a, B>, range: Range<u64>, buffer_size: NonZeroUsize) -> Result<Self, Error> {
        if range.start > blob.size() {
            return Err(Error::Runtime(RError::BlobInsufficientLength));
        }

        Ok(Self {
            blob,
            offset: range.start,
            end: range.end,
            buffer_size,
            buf: IoBufs::default(),
            exhausted: false,
        })
    }

    /// Return whether the replay has read up to its end.
    const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Ensure at least `n` bytes are available through the [`bytes::Buf`] implementation.
    async fn ensure(&mut self, n: usize) -> Result<bool, Error> {
        while self.remaining() < n && !self.exhausted {
            let end = self.end.min(self.blob.size());
            let remaining = end.saturating_sub(self.offset);
            if remaining == 0 {
                self.exhausted = true;
                break;
            }

            // Read enough to satisfy the request, but keep ordinary prefetch bounded by the replay
            // budget and never ask past the replay's end or the current logical EOF.
            let needed = n.saturating_sub(self.remaining());
            let read_len = self
                .buffer_size
                .get()
                .max(needed)
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let (buf, read) = self
                .blob
                .read_up_to(self.offset, read_len, IoBufMut::with_capacity(read_len))
                .await?;
            self.offset = self
                .offset
                .checked_add(read as u64)
                .ok_or(Error::OffsetOverflow)?;
            self.buf.append(buf.freeze());
            if self.offset == end {
                self.exhausted = true;
            }
        }

        Ok(self.remaining() >= n)
    }
}

impl<B: RBlob> Buf for ViewReplay<'_, B> {
    fn take_owned<T: OwnedBytes>(&mut self, len: usize) -> T {
        self.buf.take_owned(len)
    }
}

impl<B: RBlob> bytes::Buf for ViewReplay<'_, B> {
    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        self.buf.copy_to_bytes(len)
    }

    fn remaining(&self) -> usize {
        self.buf.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.buf.chunk()
    }

    fn advance(&mut self, cnt: usize) {
        self.buf.advance(cnt);
    }
}

impl<'a, B: RBlob> Blobs<'a, B> {
    /// Index of the newest blob (the tail).
    pub(super) const fn tail_blob_index(&self) -> u64 {
        self.tail_blob_index
    }

    /// Return an immutable view of blob `blob`, if retained. The view is a sealed blob, or the
    /// bytes of a writable tail already written to storage.
    pub(super) fn immutable(&self, blob: u64) -> Option<Sealed<B>> {
        Some(match self.get(blob)? {
            Blob::Writer(writer) => writer.written(),
            Blob::Sealed(sealed) => sealed,
        })
    }

    /// Resolve a blob, if retained.
    pub(super) fn get(&self, blob: u64) -> Option<Blob<'a, B>> {
        if blob == self.tail_blob_index() {
            return Some(self.tail.clone());
        }
        self.sealed.get(blob).cloned().map(Blob::Sealed)
    }
}

#[cfg(test)]
impl<E: Context> Writable<E> {
    pub(in crate::journal::contiguous) const fn has_tail_predecessor_sync(&self) -> bool {
        self.tail_predecessor_sync.is_some()
    }

    /// Open `blob` as an independent writer, outside this journal's tracking
    /// (simulates a crash-artifact blob).
    pub(crate) async fn open_blob(&self, blob: u64) -> Result<Writer<E::Blob>, Error> {
        self.partition.open(blob).await
    }

    /// Make one blob durable.
    pub(crate) async fn sync_blob(mut self, blob: u64) -> Result<Self, Error> {
        if blob == self.tail_blob_index() {
            self.tail = self.tail.sync().await?;
            return Ok(self);
        }
        if blob < self.oldest_blob_index || blob >= self.tail_blob_index() {
            return Ok(self);
        }
        self.drain_tail_predecessor_sync().await?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{journal::frame::encode_frame_into, utils::codec::View};
    use commonware_runtime::{IoBufMut, Runner as _, Storage as _, deterministic};
    use commonware_utils::{NZU16, NZUsize};

    impl<E: crate::Context> Writable<E> {
        pub(in super::super) fn test_configuration(&self) -> (E, String, CacheRef, NonZeroUsize) {
            (
                self.partition.context.child("recovery_fixture"),
                self.partition.name.clone(),
                self.partition.page_cache.clone(),
                self.partition.write_buffer,
            )
        }
    }

    /// A sealed view of `len` bytes, read through `cache`, whose pages are 64 bytes.
    async fn sealed_view(
        context: &deterministic::Context,
        name: &[u8],
        len: usize,
        cache: &CacheRef,
    ) -> Sealed<<deterministic::Context as commonware_runtime::Storage>::Blob> {
        let (blob, size) = context.open("budget", name).await.unwrap();
        let writer = Writer::new(blob, size, 1024, cache.clone()).await.unwrap();
        let (writer, _) = writer.append(&vec![7u8; len]).await.unwrap();
        writer.seal().await.unwrap().0
    }

    /// A 50-page cache whose Main holds 45 pages, giving each prefetch a budget of 22.
    fn budget_cache() -> CacheRef {
        CacheRef::new(NZU16!(64), NZUsize!(50))
    }

    const PAGE: u64 = 64;

    #[test]
    fn snapshots_share_untouched_blobs_across_rollover_and_prune() {
        deterministic::Runner::default().start(|context| async move {
            // Keep a sealed blob well away from both the prune and the rollover.
            let partition =
                Partition::new(context, "shared".into(), budget_cache(), NZUsize!(1024));
            let mut journal = Writable::recover(partition, BTreeMap::new(), 0)
                .await
                .unwrap();
            let blobs = 64;
            for _ in 0..blobs {
                assert_eq!(journal.try_append(&[7]), Some(0));
                journal = journal.seal_tail().await.unwrap();
            }

            // Keep all three generations live. The middle handle must stay in place.
            let (mut journal, before) = journal.snapshot().await.unwrap();
            assert_eq!(journal.try_append(&[8]), Some(0));
            let journal = journal.seal_tail().await.unwrap();
            let (journal, rolled) = journal.snapshot().await.unwrap();
            let journal = journal.prune(1).await.unwrap();
            let (_, pruned) = journal.snapshot().await.unwrap();
            let middle = blobs / 2;
            let handle = before.sealed.get(middle).unwrap();
            assert!(std::ptr::eq(handle, rolled.sealed.get(middle).unwrap()));
            assert!(std::ptr::eq(handle, pruned.sealed.get(middle).unwrap()));

            // The snapshots still have distinct bounds and tails.
            assert!(pruned.get(0).is_none());
            assert_eq!(
                before.get(0).unwrap().read_at(0, 1).await.unwrap().chunk(),
                &[7]
            );
            assert_eq!(before.get(before.tail_blob_index()).unwrap().size(), 0);
            assert_eq!(rolled.get(before.tail_blob_index()).unwrap().size(), 1);
        });
    }

    #[test]
    fn test_budget_counts_each_page_once_and_stops_at_the_first_misfit() {
        deterministic::Runner::default().start(|context| async move {
            let cache = budget_cache();
            let view = sealed_view(&context, b"a", 40 * PAGE as usize, &cache).await;
            let mut budget = Budget::default();

            // Two ranges on one page cost one page, and 20 more fit, leaving one. A two-page range
            // then does not fit, and every later range is skipped even when it would fit.
            let ranges = [
                (0, 10),
                (10, 10),
                (PAGE, 20 * PAGE),
                (21 * PAGE, 2 * PAGE),
                (30 * PAGE, 10),
            ];
            let admitted = budget.admit(&view, ranges);
            assert_eq!(admitted, [ranges[0], ranges[2]]);
            assert_eq!(budget.state.as_ref().unwrap().remaining, 1);
            assert_eq!(budget.skipped, 3);
            assert!(budget.admit(&view, [(39 * PAGE, 10)]).is_empty());
        });
    }

    #[test]
    fn test_budget_counts_a_skipped_page_once() {
        deterministic::Runner::default().start(|context| async move {
            let cache = budget_cache();
            let view = sealed_view(&context, b"b", 40 * PAGE as usize, &cache).await;
            let mut budget = Budget::default();

            // Exhaust the budget, then offer eight ranges on the next page.
            assert_eq!(budget.admit(&view, [(0, 22 * PAGE)]).len(), 1);
            let ranges = (0..8).map(|i| (22 * PAGE + 8 * i, 8));
            assert!(budget.admit(&view, ranges).is_empty());
            assert_eq!(budget.skipped, 1);
        });
    }

    #[test]
    fn test_budget_does_not_charge_a_partial_last_page() {
        deterministic::Runner::default().start(|context| async move {
            // Three full pages and a 30-byte partial page, which is held in memory.
            let cache = budget_cache();
            let view = sealed_view(&context, b"c", 3 * PAGE as usize + 30, &cache).await;
            let mut budget = Budget::default();

            // A range inside the partial page costs nothing and warms nothing, and one ending in
            // it is charged only for its full pages.
            assert!(budget.admit(&view, [(3 * PAGE + 4, 20)]).is_empty());
            assert_eq!(budget.state.as_ref().unwrap().remaining, 22);
            assert_eq!(budget.admit(&view, [(2 * PAGE, PAGE + 30)]).len(), 1);
            assert_eq!(budget.state.as_ref().unwrap().remaining, 21);
            assert_eq!(budget.skipped, 0);
        });
    }

    #[test]
    fn test_budget_share_spans_calls() {
        deterministic::Runner::default().start(|context| async move {
            let cache = budget_cache();
            let first = sealed_view(&context, b"d", 40 * PAGE as usize, &cache).await;
            let second = sealed_view(&context, b"e", 40 * PAGE as usize, &cache).await;
            let mut budget = Budget::default();

            // Half of the 22 pages are set aside once. The first blob spends 8 of them, so 5 pages
            // of the second blob do not fit in the 3 left, and the share skips its later ranges
            // in later calls too.
            let mut share = budget.reserve(&first, 2);
            assert_eq!(
                budget
                    .admit_within(&first, [(0, 8 * PAGE)], &mut share)
                    .len(),
                1
            );
            assert!(
                budget
                    .admit_within(&second, [(0, 5 * PAGE)], &mut share)
                    .is_empty()
            );
            assert!(
                budget
                    .admit_within(&second, [(10 * PAGE, 10)], &mut share)
                    .is_empty()
            );

            // The rest of the budget stays available outside the share.
            assert_eq!(budget.admit(&first, [(8 * PAGE, 14 * PAGE)]).len(), 1);
            assert_eq!(budget.state.as_ref().unwrap().remaining, 0);
        });
    }

    fn assert_insufficient_length(result: Result<(IoBufMut, usize), Error>) {
        assert!(matches!(
            result,
            Err(Error::Runtime(RError::BlobInsufficientLength))
        ));
    }

    #[test]
    fn test_paged_replay_decodes_bulk_fields_at_page_boundaries() {
        const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(64);

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // The first frame fills the first page, and the second frame's payload ends one
            // byte into the third page.
            let exact_page = [0x11; 63];
            let cross_page = [0x22; 64];
            let mut encoded = Vec::new();
            encode_frame_into(None, &exact_page, &mut encoded).unwrap();
            encode_frame_into(None, &cross_page, &mut encoded).unwrap();

            // Replay a sealed snapshot so payloads are copied out of the paged replay buffer.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(3));
            let (blob, size) = context
                .open("paged-replay-bulk-fields", b"blob")
                .await
                .unwrap();
            let writer = Writer::new(blob, size, 128, cache).await.unwrap();
            let (writer, _) = writer.append(&encoded).await.unwrap();
            let (_, snapshot) = writer.snapshot().await.unwrap();
            let source = Blob::Sealed(snapshot);
            let mut replay = source
                .replay_range(0..u64::MAX, NZUsize!(128), ReadOptions::default())
                .unwrap();

            // A payload ending exactly at a page boundary is copied from one page.
            assert!(replay.ensure(1).await.unwrap());
            let (len, _) = replay.read_length().unwrap();
            assert_eq!(len, exact_page.len());
            assert!(replay.ensure(len).await.unwrap());
            assert_eq!(
                replay.decode::<[u8; 63]>(len, &(), false).unwrap(),
                exact_page
            );

            // The next frame starts on the second page, and its payload crosses into the third.
            assert!(replay.ensure(1).await.unwrap());
            let (len, _) = replay.read_length().unwrap();
            assert_eq!(len, cross_page.len());
            assert!(replay.ensure(len).await.unwrap());
            assert_eq!(
                replay.decode::<[u8; 64]>(len, &(), false).unwrap(),
                cross_page
            );
            assert_eq!(replay.remaining(), 0);
        });
    }

    #[test]
    fn test_replay_preserves_byte_views_across_fills() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache = CacheRef::new(NZU16!(64), NZUsize!(3));
            let (blob, size) = context.open("replay-views", b"blob").await.unwrap();
            let writer = Writer::new(blob, size, 128, cache.clone()).await.unwrap();
            let (writer, _) = writer.append(b"abcdefghijklmnopqrstuvwx").await.unwrap();
            let (writer, snapshot) = writer.snapshot().await.unwrap();

            // A writer holding an unwritten full page is replayed through a live view. Its
            // page of filler precedes the same bytes, which the view reads from the tip.
            let (blob, size) = context.open("replay-views", b"pending").await.unwrap();
            let pending = Writer::new(blob, size, 128, cache).await.unwrap();
            let (pending, _) = pending.append(&[0; 40]).await.unwrap();
            let (pending, _) = pending.append(b"abcdefghijklmnopqrstuvwx").await.unwrap();
            assert!(pending.try_snapshot().is_none());

            for (source, offset, paged) in [
                (Blob::Writer(&pending), 40, false),
                (Blob::Writer(&writer), 0, true),
                (Blob::Sealed(snapshot), 0, true),
            ] {
                let mut replay = source
                    .replay_range(offset..u64::MAX, NZUsize!(12), ReadOptions::default())
                    .unwrap();
                assert!(replay.ensure(12).await.unwrap());
                let first_range = replay.chunk().as_ptr_range();
                let first = replay.read::<View>().unwrap().bytes;
                assert!(first_range.contains(&first.as_ptr()));

                assert!(replay.ensure(16).await.unwrap());
                let middle = replay.read::<View>().unwrap().bytes;
                assert_eq!(first_range.contains(&middle.as_ptr()), paged);

                let last_range = replay.chunk().as_ptr_range();
                let last = replay.copy_to_bytes(8);
                assert!(last_range.contains(&last.as_ptr()));
                assert_eq!(replay.remaining(), 0);
                assert!(!replay.ensure(1).await.unwrap());
                assert!(replay.is_exhausted());
                drop(replay);
                assert_eq!(first.as_ref(), b"abcdefgh");
                assert_eq!(middle.as_ref(), b"ijklmnop");
                assert_eq!(last.as_ref(), b"qrstuvwx");
            }
        });
    }

    /// A replay of a byte range yields the range's bytes and no more, through a live view of a
    /// writer and through a paged replay alike. A range that extends past the blob ends with it.
    #[test]
    fn test_replay_range_ends_with_its_range() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache = CacheRef::new(NZU16!(64), NZUsize!(3));
            let (blob, size) = context.open("replay-range", b"blob").await.unwrap();
            let writer = Writer::new(blob, size, 128, cache.clone()).await.unwrap();
            let (writer, _) = writer.append(b"abcdefghijklmnopqrstuvwx").await.unwrap();
            let (writer, snapshot) = writer.snapshot().await.unwrap();

            // A writer holding an unwritten full page is replayed through a live view. Its
            // page of filler precedes the same bytes.
            let (blob, size) = context.open("replay-range", b"pending").await.unwrap();
            let pending = Writer::new(blob, size, 128, cache).await.unwrap();
            let (pending, _) = pending.append(&[0; 40]).await.unwrap();
            let (pending, _) = pending.append(b"abcdefghijklmnopqrstuvwx").await.unwrap();
            assert!(pending.try_snapshot().is_none());

            for (source, offset) in [
                (Blob::Writer(&pending), 40),
                (Blob::Writer(&writer), 0),
                (Blob::Sealed(snapshot), 0),
            ] {
                for (range, expected) in [(0..2, "ab"), (2..10, "cdefghij"), (20..100, "uvwx")] {
                    // The replay buffer has room for more than the range holds, and a request
                    // for one byte more than that finds exactly the range's bytes.
                    let bytes = offset + range.start..offset + range.end;
                    let mut replay = source
                        .clone()
                        .replay_range(bytes, NZUsize!(12), ReadOptions::default())
                        .unwrap();
                    assert!(!replay.ensure(expected.len() + 1).await.unwrap());
                    assert!(replay.is_exhausted());
                    assert_eq!(replay.remaining(), expected.len());
                    let yielded = replay.copy_to_bytes(expected.len());
                    assert_eq!(yielded.as_ref(), expected.as_bytes());
                }
            }
        });
    }

    /// A writer-view replay decodes an `IoBuf` item as a view of its read buffer when the frame
    /// lies within one read, and as one native copy when it spans reads; either way the item ends
    /// up as the sole owner of native storage.
    #[test]
    fn test_view_replay_decodes_iobuf_views() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut encoded = Vec::new();
            encode_frame_into(None, &IoBuf::from(b"abcdefgh"), &mut encoded).unwrap();
            let cache = CacheRef::new(NZU16!(64), NZUsize!(3));
            let (blob, size) = context.open("replay-views", &[0]).await.unwrap();
            let pending = Writer::new(blob, size, 256, cache).await.unwrap();
            let (pending, _) = pending.append(&[0; 64]).await.unwrap();
            let (pending, _) = pending.append(&encoded).await.unwrap();
            assert!(pending.try_snapshot().is_none());

            for (buffer_size, contiguous) in [(64, true), (4, false)] {
                let mut replay = Blob::Writer(&pending)
                    .replay_range(64..u64::MAX, NZUsize!(buffer_size), ReadOptions::default())
                    .unwrap();
                assert!(replay.ensure(1).await.unwrap());
                let (len, _) = replay.read_length().unwrap();
                assert!(replay.ensure(len).await.unwrap());
                assert_eq!(replay.chunk().len() >= len, contiguous);
                let range = replay.chunk().as_ptr_range();
                let item = replay.decode::<IoBuf>(len, &(..).into(), false).unwrap();
                assert_eq!(item, b"abcdefgh");
                assert_eq!(range.contains(&item.as_ptr()), contiguous);
                drop(replay);
                assert!(item.try_into_mut().is_ok());
            }
        });
    }

    #[test]
    fn test_replay_decodes_bounded_frames() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items = [
                Bytes::from_static(b"abcdefgh"),
                Bytes::from_static(b"ijklmnop"),
                Bytes::from_static(b"qrstuvwx"),
            ];
            for compression in [None, Some(1)] {
                let mut encoded = Vec::new();
                for item in &items {
                    encode_frame_into(compression, item, &mut encoded).unwrap();
                }
                let cache = CacheRef::new(NZU16!(64), NZUsize!(3));
                let (blob, size) = context
                    .open("replay-frames", &[compression.unwrap_or(0)])
                    .await
                    .unwrap();
                let writer = Writer::new(blob, size, 128, cache.clone()).await.unwrap();
                let (writer, _) = writer.append(&encoded).await.unwrap();
                let (writer, snapshot) = writer.snapshot().await.unwrap();

                // A writer holding an unwritten full page is replayed through a live view. Its
                // page of filler precedes the same frames.
                let (blob, size) = context
                    .open("replay-frames-pending", &[compression.unwrap_or(0)])
                    .await
                    .unwrap();
                let pending = Writer::new(blob, size, 256, cache).await.unwrap();
                let (pending, _) = pending.append(&[0; 64]).await.unwrap();
                let (pending, _) = pending.append(&encoded).await.unwrap();
                assert!(pending.try_snapshot().is_none());

                for (source, offset) in [
                    (Blob::Writer(&pending), 64),
                    (Blob::Writer(&writer), 0),
                    (Blob::Sealed(snapshot), 0),
                ] {
                    let mut replay = source
                        .clone()
                        .replay_range(offset..u64::MAX, NZUsize!(12), ReadOptions::default())
                        .unwrap();
                    let mut retained = Vec::new();
                    for _ in &items {
                        assert!(replay.ensure(1).await.unwrap());
                        let (len, prefix_len) = replay.read_length().unwrap();
                        assert_eq!(prefix_len, 1);
                        assert!(replay.ensure(len).await.unwrap());
                        let contiguous = replay.chunk().len() >= len;
                        let range = replay.chunk().as_ptr_range();
                        let item = replay
                            .decode::<Bytes>(len, &(8..=8).into(), compression.is_some())
                            .unwrap();
                        if compression.is_none() && contiguous {
                            assert!(range.contains(&item.as_ptr()));
                        }
                        retained.push(item);
                    }
                    assert!(!replay.ensure(1).await.unwrap());
                    assert_eq!(replay.remaining(), 0);
                    drop(replay);
                    assert_eq!(retained, items);

                    if compression.is_none() {
                        for case in 0..3 {
                            let mut replay = source
                                .clone()
                                .replay_range(
                                    offset..u64::MAX,
                                    NZUsize!(12),
                                    ReadOptions::default(),
                                )
                                .unwrap();
                            assert!(replay.ensure(12).await.unwrap());
                            let (len, _) = replay.read_length().unwrap();
                            match case {
                                0 => assert!(matches!(
                                    replay.decode::<Bytes>(len, &(..=7).into(), false),
                                    Err(Error::Codec(CodecError::InvalidLength(8)))
                                )),
                                1 => {
                                    let remaining = replay.remaining();
                                    assert!(matches!(
                                        replay.decode::<u64>(1, &(), false),
                                        Err(Error::Codec(CodecError::EndOfBuffer))
                                    ));
                                    assert_eq!(replay.remaining(), remaining);
                                }
                                _ => assert!(matches!(
                                    replay.decode::<u8>(len, &(), false),
                                    Err(Error::Codec(CodecError::ExtraData(8)))
                                )),
                            }
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn test_read_up_to_eof_parity() {
        const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(64);

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(3));
            let (blob, size) = context
                .open("read_up_to_eof_parity", b"blob")
                .await
                .unwrap();
            let writer = Writer::new(blob, size, 128, cache_ref).await.unwrap();
            let (writer, _) = writer.append(b"abc").await.unwrap();

            let size = writer.size();
            let tail = Blob::Writer(&writer);
            assert_insufficient_length(tail.read_up_to(size, 1, IoBufMut::with_capacity(1)).await);
            assert_eq!(
                tail.read_up_to(size, 0, IoBufMut::with_capacity(0))
                    .await
                    .unwrap()
                    .1,
                0
            );

            let (writer, snapshot) = writer.snapshot().await.unwrap();
            let snapshot_blob = Blob::Sealed(snapshot);
            assert_insufficient_length(
                snapshot_blob
                    .read_up_to(size, 1, IoBufMut::with_capacity(1))
                    .await,
            );
            assert_eq!(
                snapshot_blob
                    .read_up_to(size, 0, IoBufMut::with_capacity(0))
                    .await
                    .unwrap()
                    .1,
                0
            );

            let (sealed, sync) = writer.seal().await.unwrap();
            sync.await.unwrap();
            let sealed_blob = Blob::Sealed(sealed);
            assert_insufficient_length(
                sealed_blob
                    .read_up_to(size, 1, IoBufMut::with_capacity(1))
                    .await,
            );
            assert_eq!(
                sealed_blob
                    .read_up_to(size, 0, IoBufMut::with_capacity(0))
                    .await
                    .unwrap()
                    .1,
                0
            );
        });
    }
}
