//! Blob management for a contiguous journal.

use super::metrics::PrefetchMetrics;
use crate::{
    Context, SyncCompletion,
    journal::{
        Error,
        frame::{FrameReader, Limited, decode_item, decode_length_prefix},
    },
};
use bytes::Bytes;
use commonware_codec::{Buf, Codec, EncodeSize, Error as CodecError, OwnedBytes, ReadExt, Write};
use commonware_formatting::hex;
use commonware_runtime::{
    Blob as RBlob, Buf as _, Error as RError, Handle, IoBuf, IoBufMut, IoBufs, ReadOptions,
    Removal,
    buffer::paged::{CacheRef, Recovery as PagedRecovery, Replay as PagedReplay, Sealed, Writer},
    telemetry::metrics::{Counter, Gauge, GaugeExt as _, MetricsExt as _},
};
use commonware_utils::{
    Widen,
    channel::{fallible::OneshotExt as _, oneshot},
    futures::try_join_all,
    sync::Mutex,
};
use futures::{
    FutureExt as _,
    future::{self, BoxFuture},
};
use std::{
    collections::BTreeMap,
    future::{Future, poll_fn},
    num::NonZeroUsize,
    ops::Range,
    sync::Arc,
    task::{Poll, ready},
};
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
    pub(super) async fn open(&self, blob: u64) -> Result<Writer<E::Blob>, RError> {
        let name = blob.to_be_bytes();
        let (blob, size) = self.context.open(&self.name, &name).await?;
        Writer::new(blob, size, self.write_buffer.get(), self.page_cache.clone()).await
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

/// A journal's writable tail.
enum Tail<B: RBlob> {
    /// The open tail.
    Open(Writer<B>),
    /// A tail whose blob is still being created. It holds no data.
    Opening {
        /// The durable open of the blob. Dropping it with the journal drops the open.
        open: Open<B>,
        /// Polls `open` and sends its writer to `created`. It advances only while it is polled,
        /// and it finishes without a writer once the journal is gone.
        creation: Creation,
        /// Receives the tail when `creation` finishes.
        created: oneshot::Receiver<Result<Writer<B>, RError>>,
    },
}

/// The durable open of a tail's blob, owned by the journal.
///
/// The creation polls the open under the slot's lock. Dropping this takes the same lock, so it
/// waits for a poll in progress and then drops the open, and no later poll can advance it. That
/// matches dropping an append that awaited the open.
struct Open<B: RBlob>(Arc<Mutex<OpenSlot<B>>>);

/// An open in flight, or nothing once it has finished or its journal has dropped it.
type OpenSlot<B> = Option<BoxFuture<'static, Result<Writer<B>, RError>>>;

impl<B: RBlob> Drop for Open<B> {
    fn drop(&mut self) {
        self.0.lock().take();
    }
}

/// The creation of a tail's blob, shared so that a sync handle can start it and wait for it
/// without owning the open it polls.
///
/// A handle can be dropped right after a poll in which the creation was woken. The shared future
/// then wakes the journal's own clone, so an operation waiting on the creation still finishes it.
type Creation = commonware_utils::futures::Shared<BoxFuture<'static, ()>>;

impl<B: RBlob> Tail<B> {
    /// Return the tail's writer, first waiting for its blob to be created.
    async fn open(self) -> Result<Writer<B>, Error> {
        match self {
            Self::Open(writer) => Ok(writer),
            Self::Opening {
                open: _open,
                creation,
                created,
            } => {
                creation.await;
                Ok(created.await.map_err(|_| RError::Closed)??)
            }
        }
    }
}

/// A journal's blobs: contiguous sealed blobs ending in one writable tail.
///
/// # Rollover
///
/// [Self::seal_tail] seals a full tail without creating its successor, so an append that ends
/// exactly where a blob fills does not pay for a durable blob creation. An append that continues
/// past that point creates the successor in the same call. Until the successor is created, storage
/// holds the sealed blob and nothing after it. Recovery accepts a full newest blob and creates
/// the tail that follows it.
///
/// The successor holds no data, so reads, snapshots, and [Self::start_sync] proceed without it.
/// An operation that writes to the tail or releases blobs first creates it and returns a failure
/// to do so. The blobs it releases are therefore deleted only once the tail exists, and a
/// journal reduced to its tail keeps that blob as the durable record of its position.
///
/// The creation syncs a directory, and that sync can delay other writes to the same storage. It
/// therefore starts neither in the append that sealed the blob nor in the call that starts the
/// next sync. A caller polls a handle from [Self::drive_tail] once it has left its append path
/// to wait for durability, so that poll starts the creation, and the handle completes only once
/// the creation has finished.
///
/// Otherwise the first operation that needs the tail creates it. A journal that is never synced
/// creates each successor in the first append after the rollover.
pub(super) struct Writable<E: Context> {
    /// A successor's creation holds its own reference, because it outlives the borrow that
    /// prepared it.
    partition: Arc<Partition<E>>,
    metrics: Metrics,

    /// The writable tail.
    tail: Tail<E::Blob>,

    /// Index of the first blob in [Self::sealed].
    oldest_blob_index: u64,

    /// Sealed historical blobs.
    sealed: Vec<Sealed<E::Blob>>,

    /// Cached owned snapshot of [Self::sealed].
    sealed_snapshot: Option<Arc<[Sealed<E::Blob>]>>,

    /// Sync of the tail's predecessor.
    tail_predecessor_sync: Option<SyncCompletion>,

    /// Completion of the latest deletion submitted for released blobs. Each deletion runs only
    /// once the one submitted before it has succeeded, so this also covers earlier deletions.
    removal: Option<Removal>,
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
        let mut sealed = Vec::with_capacity(pending.len());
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
                sealed.push(sealed_blob);
            }
        }
        try_join_all(syncs).await?;
        let tail = match tail {
            Some(writer) => writer,
            None => partition.open(tail_blob).await?,
        };

        // The retained blobs must reach the tail: `oldest_blob_index = tail_blob - sealed.len()`.
        // A gap (scanned blobs that do not end at `tail_blob`) is corruption.
        let oldest_blob_index = tail_blob
            .checked_sub(sealed.len() as u64)
            .filter(|&idx| sealed.is_empty() || Some(idx) == oldest)
            .ok_or_else(|| {
                Error::Corruption(format!("retained blobs must end at tail blob {tail_blob}"))
            })?;

        let metrics = Metrics::new(&partition.context);
        let _ = metrics.tracked.try_set(sealed.len() + 1);
        Ok(Self {
            partition: Arc::new(partition),
            metrics,
            oldest_blob_index,
            tail: Tail::Open(tail),
            sealed,
            sealed_snapshot: None,
            tail_predecessor_sync: None,
            removal: None,
        })
    }

    /// Index of the oldest retained blob.
    pub(super) const fn oldest_blob_index(&self) -> u64 {
        self.oldest_blob_index
    }

    /// Index of the newest blob.
    pub(super) const fn tail_blob_index(&self) -> u64 {
        self.oldest_blob_index + self.sealed.len() as u64
    }

    /// Encode a value directly into the tail's write buffer if it fits, returning its logical
    /// offset. See [Writer::try_append_value]. Nothing fits while the tail is still being created.
    pub(super) fn try_append_value<T: EncodeSize + Write>(&mut self, value: &T) -> Option<u64> {
        match &mut self.tail {
            Tail::Open(tail) => tail.try_append_value(value),
            Tail::Opening { .. } => None,
        }
    }

    /// Append `buf` to the tail's write buffer if it fits, returning its logical offset. See
    /// [Writer::try_append]. Nothing fits while the tail is still being created.
    pub(super) fn try_append(&mut self, buf: &[u8]) -> Option<u64> {
        match &mut self.tail {
            Tail::Open(tail) => tail.try_append(buf),
            Tail::Opening { .. } => None,
        }
    }

    /// Append owned bytes to the tail, returning the logical offset of the first byte.
    pub(super) async fn append_owned(mut self, buf: IoBuf) -> Result<(Self, u64), Error> {
        let (tail, offset) = self.tail.open().await?.append_owned(buf).await?;
        self.tail = Tail::Open(tail);
        Ok((self, offset))
    }

    /// Borrow the current blobs for a live reader.
    pub(super) fn reader(&self) -> Blobs<'_, E::Blob> {
        Blobs {
            oldest_blob_index: self.oldest_blob_index,
            sealed: SealedBlobs::Borrowed(&self.sealed),
            tail: match &self.tail {
                Tail::Open(tail) => Some(Blob::Writer(tail)),
                Tail::Opening { .. } => None,
            },
        }
    }

    /// Capture owned blob handles for a snapshot reader.
    pub(super) async fn snapshot(mut self) -> Result<(Self, Blobs<'static, E::Blob>), Error> {
        // Reuse the immutable history shared by snapshots until its membership changes.
        let sealed = match &self.sealed_snapshot {
            Some(sealed) => sealed.clone(),
            None => {
                let sealed: Arc<[Sealed<E::Blob>]> = Arc::from(self.sealed.as_slice());
                self.sealed_snapshot = Some(sealed.clone());
                sealed
            }
        };

        // Freeze the live tail before combining it with the immutable history.
        let tail = match self.tail {
            Tail::Open(tail) => {
                let (tail, snapshot) = tail.snapshot().await?;
                self.tail = Tail::Open(tail);
                Some(Blob::Sealed(snapshot))
            }
            Tail::Opening { .. } => None,
        };
        let blobs = Blobs {
            oldest_blob_index: self.oldest_blob_index,
            sealed: SealedBlobs::Owned(sealed),
            tail,
        };
        Ok((self, blobs))
    }

    /// Seal the tail, start syncing it, and prepare the creation of the next blob as the new
    /// tail.
    pub(super) async fn seal_tail(mut self) -> Result<Self, Error> {
        // Observe both outstanding syncs before sealing the tail.
        self.drain_tail_predecessor_sync().await?;
        let next_blob = self
            .tail_blob_index()
            .checked_add(1)
            .ok_or(Error::OffsetOverflow)?;
        let tail = self.tail.open().await?.wait_for_sync().await?;

        // Seal the full tail and retain its durability completion.
        let (sealed, handle) = tail.seal().await?;
        self.metrics.tracked.inc();
        self.metrics.synced.inc();
        self.sealed.push(sealed);
        self.sealed_snapshot = None;
        assert!(self.tail_predecessor_sync.is_none());
        self.tail_predecessor_sync = Some(handle.boxed().shared());

        // Leave the successor's creation unstarted, so that it cannot delay the writes that
        // follow the seal.
        let partition = self.partition.clone();
        let open = Open(Arc::new(Mutex::new(Some(
            async move { partition.open(next_blob).await }.boxed(),
        ))));

        // The creation polls the open and delivers its writer under the slot's lock. It watches
        // the journal's receiver so that a handle waiting for it wakes when the journal is
        // dropped.
        let slot = open.0.clone();
        let (sender, created) = oneshot::channel();
        let mut sender = Some(sender);
        let creation = poll_fn(move |cx| {
            let Some(journal) = sender.as_mut() else {
                return Poll::Ready(());
            };
            if journal.poll_closed(cx).is_ready() {
                return Poll::Ready(());
            }
            let mut slot = slot.lock();
            let Some(open) = slot.as_mut() else {
                return Poll::Ready(());
            };
            let opened = ready!(open.poll_unpin(cx));
            *slot = None;
            if let Some(journal) = sender.take() {
                journal.send_lossy(opened);
            }
            Poll::Ready(())
        })
        .boxed();
        let creation = Creation::new(creation);
        self.tail = Tail::Opening {
            open,
            creation,
            created,
        };
        Ok(self)
    }

    /// Return the first blob to retain and its first item position if pruning advances.
    pub(super) fn prune_target(
        &self,
        min_position: u64,
        items_per_blob: u64,
    ) -> Option<(u64, u64)> {
        // Cap the target to the tail. The tail exists before any blob below it is released.
        let blob =
            super::position_to_blob(min_position, items_per_blob).min(self.tail_blob_index());
        if blob <= self.oldest_blob_index() {
            return None;
        }

        // The retained blob starts at or before min_position, so the product fits.
        Some((blob, blob * items_per_blob))
    }

    /// Return a handle that completes with `sync` once the creation of a tail that is still
    /// being created has also finished. Polling the handle starts that creation.
    ///
    /// The handle reports a failed `sync` only once the creation has finished. A failed creation
    /// is returned by the next operation that needs the tail, not by the handle.
    ///
    /// A handle that outlives the journal starts no creation and holds no open. A creation that
    /// storage has already begun may still finish and leave an empty blob, which recovery takes
    /// as the tail.
    pub(super) fn drive_tail(
        &self,
        sync: impl Future<Output = Result<(), RError>> + Send + 'static,
    ) -> Handle<()> {
        let Tail::Opening { creation, .. } = &self.tail else {
            return Handle::from_future(sync);
        };

        // Boxing erases the shared future's type. Without it the compiler rejects the joined
        // future with a higher-ranked lifetime error.
        let creation = creation.clone().boxed();
        Handle::from_future(async move { future::join(creation, sync).await.1 })
    }

    /// Drop every blob below `min_blob`, returning the deletions to submit, oldest first. Safe
    /// with live readers: snapshot readers keep their own handles, which the runtime's
    /// read-after-remove contract keeps valid. The tracked gauge counts the blobs the journal
    /// retains, and the pruned counter counts the blobs it releases, even while their deletion is
    /// pending.
    ///
    /// # Invariants
    ///
    /// - `oldest_blob_index < min_blob <= tail_blob_index`
    pub(super) async fn release(
        mut self,
        min_blob: u64,
    ) -> Result<(Self, Vec<(String, Vec<u8>)>), Error> {
        assert!(self.oldest_blob_index < min_blob && min_blob <= self.tail_blob_index());

        // Observe outstanding sync failures before releasing any retained data. The release can
        // leave the tail as the only blob, so its creation finishes first.
        self = self.wait_for_sync().await?;

        // A released blob's cached pages are retired with its last handle, so a snapshot that
        // still holds the blob can keep reading them.
        let drop_count = (min_blob - self.oldest_blob_index) as usize;
        let removals = (self.oldest_blob_index..min_blob)
            .map(|blob| (self.partition.name.clone(), blob.to_be_bytes().to_vec()))
            .collect();
        self.sealed.drain(..drop_count);
        self.sealed_snapshot = None;
        self.oldest_blob_index = min_blob;
        let _ = self.metrics.tracked.try_set(self.sealed.len() + 1);
        self.metrics.pruned.inc_by(Widen::widen(drop_count));
        Ok((self, removals))
    }

    /// Submit `removals` to storage and record their completion. Storage runs them only once
    /// the deletion submitted before them has succeeded, so a failure stops the deletions of every
    /// later prune of this journal.
    pub(super) async fn submit_removals(
        &mut self,
        removals: Vec<(String, Vec<u8>)>,
    ) -> Result<(), Error> {
        self.check_removals()?;
        let after = crate::journal::pending_after(self.removal.clone());
        let removal = self
            .partition
            .context
            .start_remove_many(removals, after)
            .await;
        self.removal = Some(removal);
        Ok(())
    }

    /// Record the completion of a deletion another journal submitted together with this one's.
    ///
    /// Only a composite's combined submission sets a component's completion, and that submission
    /// follows the component's previous completion. Recovery prunes delete synchronously, outside
    /// any lineage, before the journal is published.
    pub(super) fn set_removal(&mut self, removal: Option<Removal>) {
        self.removal = removal;
    }

    /// The completion of the latest submitted deletion.
    pub(super) fn removal(&self) -> Option<Removal> {
        self.removal.clone()
    }

    /// A [Removal] that completes once every submitted deletion has.
    pub(super) fn removals(&self) -> Removal {
        self.removal
            .clone()
            .unwrap_or_else(|| Removal::ready(Ok(())))
    }

    /// Whether every submitted deletion has completed successfully. Never waits.
    pub(super) fn removals_settled(&self) -> bool {
        self.removal
            .as_ref()
            .is_none_or(|removal| matches!(removal.peek(), Some(Ok(()))))
    }

    /// Return the failure of a submitted deletion that already finished, without waiting.
    pub(super) fn check_removals(&self) -> Result<(), Error> {
        match self.removal.as_ref().and_then(Removal::peek) {
            Some(Err(err)) => Err(self.removal_failed(err)),
            _ => Ok(()),
        }
    }

    /// Wait for every submitted deletion, surfacing its failure.
    pub(super) async fn wait_for_removals(&self) -> Result<(), Error> {
        if let Some(removal) = self.removal.clone() {
            removal.await.map_err(|err| self.removal_failed(err))?;
        }
        Ok(())
    }

    /// Log a failed deletion as it surfaces, since nothing observes the batch itself.
    fn removal_failed(&self, err: RError) -> Error {
        warn!(partition = %self.partition.name, %err, "removal of pruned blobs failed");
        Error::Removal(err)
    }

    /// Prune the oldest retained blob below logical `offset`. A sealed blob prunes through
    /// [Sealed::prune] and the tail through [Writer::prune]. The pages lying entirely below the
    /// pruned bytes leave the page cache, and snapshots taken earlier read them from the blob
    /// without caching them again.
    pub(super) fn prune_below(&self, offset: u64) {
        match self.sealed.first() {
            Some(sealed) => sealed.prune(offset),
            None => {
                if let Tail::Open(tail) = &self.tail {
                    tail.prune(offset);
                }
            }
        }
    }

    /// Remove every blob and start an empty journal with its tail at `tail_blob`.
    ///
    /// Safe with live readers, like [Self::release]: snapshot readers keep their own handles, which
    /// the runtime's read-after-remove contract keeps valid.
    pub(super) async fn clear(mut self, tail_blob: u64) -> Result<Self, Error> {
        // Observe outstanding sync failures and finish the tail's creation before removing any
        // retained data.
        self = self.wait_for_sync().await?;

        for blob in self.oldest_blob_index..=self.tail_blob_index() {
            self.partition.remove(blob).await?;
        }
        let _ = self.metrics.tracked.try_set(0);
        self.tail = Tail::Open(self.partition.open(tail_blob).await?);
        self.metrics.tracked.inc();
        self.oldest_blob_index = tail_blob;
        self.sealed.clear();
        self.sealed_snapshot = None;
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
    pub(super) async fn start_sync(mut self) -> Result<(Self, Handle<()>), Error> {
        self.check_removals()?;

        // Keep at most one tail sync in flight. A pending predecessor sync is not awaited here:
        // the returned handle joins it, so handles from consecutive calls can be pending at once.
        // The tail writer retains its completion. A tail still being created has nothing to sync.
        let tail_sync = match self.tail {
            Tail::Open(tail) => {
                let (tail, tail_sync) = tail.wait_for_sync().await?.start_sync().await?;
                self.tail = Tail::Open(tail);
                self.metrics.synced.inc();
                tail_sync
            }
            Tail::Opening { .. } => Handle::ready(Ok(())),
        };

        // The returned handle also joins the predecessor.
        let predecessor = self.tail_predecessor_sync.clone();
        let handle = Handle::from_future(async move {
            if let Some(predecessor) = predecessor {
                let (predecessor, tail) = future::join(predecessor, tail_sync).await;
                predecessor?;
                tail
            } else {
                tail_sync.await
            }
        });
        Ok((self, handle))
    }

    /// Wait for every started sync and for the tail's creation, surfacing a failure without
    /// starting any other change to storage.
    pub(super) async fn wait_for_sync(mut self) -> Result<Self, Error> {
        self.drain_tail_predecessor_sync().await?;
        self.tail = Tail::Open(self.tail.open().await?.wait_for_sync().await?);
        Ok(self)
    }

    /// Remove every blob and the partition itself, after observing any started sync and the
    /// tail's creation so a failure removes nothing.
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
    /// Where each read is recorded.
    metrics: PrefetchMetrics,
}

/// `(offset, len)` byte ranges of one blob, ascending by offset.
type ByteRanges = Vec<(u64, u64)>;

impl<B: RBlob> Warm<B> {
    pub(super) const fn new(metrics: PrefetchMetrics) -> Self {
        Self {
            groups: Vec::new(),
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

    /// Read every page the ranges cover that is not already cached or being read, one batched
    /// read per blob (see [Sealed::warm]), recording each read.
    pub(super) async fn run(self) {
        let reads = self
            .groups
            .into_iter()
            .map(|(blob, ranges)| async move { blob.warm(&ranges).await });
        for result in future::join_all(reads).await {
            self.metrics.record(result);
        }
    }
}

/// How many of the page cache's Main pages one logical prefetch may warm, as a divisor of Main's
/// capacity. Warmed pages survive until read only while they fit in Main, so half lets two
/// prefetches in flight fit together.
const MAIN_SHARE: usize = 2;

/// The pages one logical prefetch may still warm, shared by every blob it reads.
///
/// Ranges are admitted in order until one covers more pages than remain, after which the rest are
/// skipped, so one oversized prefetch does not evict its own pages before they are read. Every
/// page a range covers counts, whether the warm reads it, joins another read of it, or finds it
/// resident. A sealed blob's partial last page is held in memory and never warmed, so it is free.
/// Pages are deduplicated within one call, so a page covered by ranges offered in separate calls
/// can be charged once per call, which only makes the budget stricter.
#[derive(Default)]
pub(super) struct Budget {
    /// The page cache's Main capacity, the budget, and the pages it has left, once the first
    /// range is offered.
    state: Option<BudgetState>,
    /// Whether [Self::admit] skipped a range, after which it skips every later one.
    exhausted: bool,
    /// Pages the skipped ranges cover, each counted once per call.
    skipped: u64,
}

/// See [Budget::state].
struct BudgetState {
    main: usize,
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
    /// The budget's state, read from `blob`'s page cache when first needed.
    fn state<B: RBlob>(&mut self, blob: &Sealed<B>) -> &mut BudgetState {
        self.state.get_or_insert_with(|| {
            let main = blob.page_cache().main_capacity();
            let limit = (main / MAIN_SHARE).max(1);
            BudgetState {
                main,
                limit,
                remaining: limit,
            }
        })
    }

    /// Keep the ranges (ascending by offset) of `blob` that fit, counting a page shared by
    /// consecutive ranges once. Once a range does not fit, every later range is skipped.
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
        let mut next_page = 0;
        for (offset, len) in ranges {
            let end = offset.saturating_add(len).min(full_pages_end);
            if offset >= end {
                continue;
            }
            let first = (offset / page_size).max(next_page);
            let last = (end - 1) / page_size;
            let pages = (last + 1).saturating_sub(first);
            next_page = next_page.max(last + 1);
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
                main_capacity = state.main,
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
    /// Index of the first sealed blob.
    oldest_blob_index: u64,
    /// Sealed historical blobs.
    sealed: SealedBlobs<'a, B>,
    /// Tail blob, absent while it is still being created.
    tail: Option<Blob<'a, B>>,
}

/// Storage for the sealed history slice.
enum SealedBlobs<'a, B: RBlob> {
    /// Borrowed sealed slice.
    Borrowed(&'a [Sealed<B>]),
    /// Owned sealed slice.
    Owned(Arc<[Sealed<B>]>),
}

impl<B: RBlob> SealedBlobs<'_, B> {
    fn as_slice(&self) -> &[Sealed<B>] {
        match self {
            Self::Borrowed(sealed) => sealed,
            Self::Owned(sealed) => sealed,
        }
    }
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
    pub(super) fn tail_blob_index(&self) -> u64 {
        self.oldest_blob_index + self.sealed.as_slice().len() as u64
    }

    /// Return an immutable view of blob `blob`, if retained. The view is a sealed blob, or the
    /// bytes of a writable tail already written to storage.
    pub(super) fn immutable(&self, blob: u64) -> Option<Sealed<B>> {
        Some(match self.get(blob)? {
            Blob::Writer(writer) => writer.written(),
            Blob::Sealed(sealed) => sealed,
        })
    }

    /// Resolve a blob, if retained. A tail still being created holds no position and does not
    /// resolve.
    pub(super) fn get(&self, blob: u64) -> Option<Blob<'a, B>> {
        if blob == self.tail_blob_index() {
            return self.tail.clone();
        }
        self.sealed
            .as_slice()
            .get(blob.checked_sub(self.oldest_blob_index)? as usize)
            .cloned()
            .map(Blob::Sealed)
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
        Ok(self.partition.open(blob).await?)
    }

    /// Make one blob durable.
    pub(crate) async fn sync_blob(mut self, blob: u64) -> Result<Self, Error> {
        if blob == self.tail_blob_index() {
            self.tail = Tail::Open(self.tail.open().await?.sync().await?);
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
            assert_eq!(admitted, ranges[..3]);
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
