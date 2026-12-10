use crate::{
    BlobVersion, Buf, Error, Handle, IoBufs, IoBufsMut, ReadOptions, Removal, WriteOptions,
    telemetry::{
        metrics::{Counter, Gauge, Register, raw},
        traces::TracedExt as _,
    },
};
use commonware_utils::Widen;
use std::{ops::RangeInclusive, sync::Arc};
use tracing::Instrument as _;

pub struct Metrics {
    pub open_blobs: Gauge,
    pub storage_reads: Counter,
    pub storage_read_bytes: Counter,
    pub storage_writes: Counter,
    pub storage_write_bytes: Counter,
    pub storage_syncs: Counter,
    pub storage_resizes: Counter,
    /// Removal batches submitted through this storage's [crate::Storage::start_remove_many]. A
    /// context that runs a batch through its own [crate::Storage::remove], as the deterministic
    /// runtime does, counts no batches here.
    ///
    /// A batch is counted as finished once its result is observed, at submission or at the next
    /// poll of its completion. A pending batch whose completion is never polled again stays
    /// counted as pending.
    pub storage_removals_submitted: Counter,
    pub storage_removals_completed: Counter,
    pub storage_removals_failed: Counter,
    pub storage_removals_pending: Gauge,
}

impl Metrics {
    /// Initialize the `Metrics` struct and register the metrics in the provided registry.
    fn new(registry: &mut impl Register) -> Self {
        Self {
            open_blobs: registry.register(
                "open_blobs",
                "Number of open blobs",
                raw::Gauge::default(),
            ),
            storage_reads: registry.register(
                "storage_reads",
                "Total number of storage reads",
                raw::Counter::default(),
            ),
            storage_read_bytes: registry.register(
                "storage_read_bytes",
                "Total amount of data read from storage",
                raw::Counter::default(),
            ),
            storage_writes: registry.register(
                "storage_writes",
                "Total number of storage writes",
                raw::Counter::default(),
            ),
            storage_write_bytes: registry.register(
                "storage_write_bytes",
                "Total amount of data written to storage",
                raw::Counter::default(),
            ),
            storage_syncs: registry.register(
                "storage_syncs",
                "Total number of storage sync requests",
                raw::Counter::default(),
            ),
            storage_resizes: registry.register(
                "storage_resizes",
                "Total number of storage resizes",
                raw::Counter::default(),
            ),
            storage_removals_submitted: registry.register(
                "storage_removals_submitted",
                "Total number of removal batches submitted",
                raw::Counter::default(),
            ),
            storage_removals_completed: registry.register(
                "storage_removals_completed",
                "Total number of removal batches that removed every blob",
                raw::Counter::default(),
            ),
            storage_removals_failed: registry.register(
                "storage_removals_failed",
                "Total number of removal batches that failed",
                raw::Counter::default(),
            ),
            storage_removals_pending: registry.register(
                "storage_removals_pending",
                "Number of removal batches submitted but not finished",
                raw::Gauge::default(),
            ),
        }
    }

    /// Count a finished removal batch.
    fn finish_removals(&self, result: &Result<(), Error>) {
        match result {
            Ok(()) => self.storage_removals_completed.inc(),
            Err(_) => self.storage_removals_failed.inc(),
        };
    }
}

/// A wrapper around a `Storage` implementation that tracks metrics.
#[derive(Clone)]
pub struct Storage<S> {
    inner: S,
    metrics: Arc<Metrics>,
}

impl<S> Storage<S> {
    pub(crate) fn new(inner: S, registry: &mut impl Register) -> Self {
        Self {
            inner,
            metrics: Metrics::new(registry).into(),
        }
    }

    /// Get a reference to the inner storage.
    pub const fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: crate::Storage> crate::Storage for Storage<S> {
    type Blob = Blob<S::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let (inner, len, blob_version) =
            self.inner.open_versioned(partition, name, versions).await?;
        self.metrics.open_blobs.inc();
        Ok((
            Blob {
                inner,
                partition: partition.into(),
                metrics: self.metrics.clone(),
            },
            len,
            blob_version,
        ))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await
    }

    async fn start_remove_many(
        &self,
        removals: Vec<(String, Vec<u8>)>,
        after: Option<Removal>,
    ) -> Removal {
        let removal = self.inner.start_remove_many(removals, after).await;
        self.metrics.storage_removals_submitted.inc();
        if let Some(result) = removal.peek() {
            self.metrics.finish_removals(&result);
            return removal;
        }

        // A batch still running is counted as finished once its completion is next polled. Its
        // outcome is recorded before it stops counting as pending, so a reader that sees none
        // pending finds every outcome recorded.
        self.metrics.storage_removals_pending.inc();
        let metrics = self.metrics.clone();
        Removal::submitted(async move {
            let result = removal.await;
            metrics.finish_removals(&result);
            metrics.storage_removals_pending.dec();
            result
        })
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

/// A wrapper around a `Blob` implementation that tracks metrics
pub struct Blob<B> {
    inner: B,
    partition: String,
    metrics: Arc<Metrics>,
}

impl<B> Drop for Blob<B> {
    fn drop(&mut self) {
        self.metrics.open_blobs.dec();
    }
}

impl<B: crate::Blob> crate::Blob for Blob<B> {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.metrics.storage_reads.inc();
        self.metrics.storage_read_bytes.inc_by(len as u64);
        self.inner.read_at(offset, len, options).await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.metrics.storage_reads.inc();
        self.metrics.storage_read_bytes.inc_by(len as u64);
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    fn read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> impl futures::Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
        self.metrics
            .storage_reads
            .inc_by(Widen::widen(ranges.len()));
        self.metrics.storage_read_bytes.inc_by(
            ranges
                .iter()
                .fold(0, |sum, &(_, len)| sum.saturating_add(Widen::widen(len))),
        );
        self.inner.read_many(ranges, options)
    }

    fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> impl Future<Output = Handle<Vec<IoBufsMut>>> + Send {
        self.metrics
            .storage_reads
            .inc_by(Widen::widen(ranges.len()));
        self.metrics.storage_read_bytes.inc_by(
            ranges
                .iter()
                .fold(0, |sum, &(_, len)| sum.saturating_add(Widen::widen(len))),
        );
        self.inner.start_read_many(ranges, options)
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        let bufs = bufs.into();
        let bufs_len = bufs.remaining();
        self.metrics.storage_writes.inc();
        self.metrics
            .storage_write_bytes
            .inc_by(Widen::widen(bufs_len));
        if options.contains(WriteOptions::SYNC) {
            self.metrics.storage_syncs.inc();
        }

        // The span is built here, not with `#[tracing::instrument]`, because `bytes` is known only
        // after converting `bufs`, and `Span::current().record` would write into the caller's span
        // when this span is disabled.
        self.inner
            .write_at(offset, bufs, options)
            .instrument(tracing::debug_span!(
                "runtime.storage.blob.write_at",
                partition = %self.partition,
                bytes = bufs_len.traced(),
                options = options.0.traced(),
            ))
            .await
    }

    #[tracing::instrument(
        name = "runtime.storage.blob.resize",
        level = "debug",
        skip_all,
        fields(partition = %self.partition, len = len.traced())
    )]
    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.metrics.storage_resizes.inc();
        self.inner.resize(len).await
    }

    #[tracing::instrument(
        name = "runtime.storage.blob.sync",
        level = "debug",
        skip_all,
        fields(partition = %self.partition)
    )]
    async fn sync(&self) -> Result<(), Error> {
        self.metrics.storage_syncs.inc();
        self.inner.sync().await
    }

    #[tracing::instrument(
        name = "runtime.storage.blob.start_sync",
        level = "debug",
        skip_all,
        fields(partition = %self.partition)
    )]
    #[allow(clippy::async_yields_async)]
    async fn start_sync(&self) -> Handle<()> {
        self.metrics.storage_syncs.inc();
        let handle = self.inner.start_sync().await;
        Handle::from_future(handle.instrument(tracing::debug_span!(
            "runtime.storage.blob.sync",
            partition = %self.partition,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Blob, IoBufMut, Runner, Spawner, Storage as _,
        mocks::{DeferredRemoveContext, RecordingContext},
        storage::{memory::Storage as MemoryStorage, tests::run_storage_tests},
        telemetry::metrics::Registry,
    };
    use rstest::rstest;

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_metered_storage<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let mut registry = crate::telemetry::metrics::Registry::default();
            let inner = MemoryStorage::new();
            let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

            run_storage_tests(context, storage).await;
        });
    }

    #[tokio::test]
    async fn test_metered_blob_forwards_read_options_and_counts_reads() {
        let mut registry = Registry::default();
        let inner = MemoryStorage::new();
        let (inner, recordings) = RecordingContext::new(inner);
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        blob.write_at(0, b"data", WriteOptions::default())
            .await
            .unwrap();
        recordings.clear();

        // Both read entry points forward DONT_CACHE while contributing to the same metrics.
        let read = blob.read_at(0, 4, ReadOptions::DONT_CACHE).await.unwrap();
        assert_eq!(read.coalesce(), b"data");
        let read = blob
            .read_at_buf(0, 4, IoBufMut::with_capacity(4), ReadOptions::DONT_CACHE)
            .await
            .unwrap();
        assert_eq!(read.coalesce(), b"data");

        assert_eq!(
            recordings.snapshot().reads,
            vec![ReadOptions::DONT_CACHE, ReadOptions::DONT_CACHE]
        );
        assert_eq!(storage.metrics.storage_reads.get(), 2);
        assert_eq!(storage.metrics.storage_read_bytes.get(), 8);
    }

    /// Test that batches still pending at submission count as pending, then as completed or
    /// failed once their completion is polled, once per batch however many clones observe it.
    #[tokio::test]
    async fn test_pending_removals_settle_once() {
        let mut registry = Registry::default();
        let memory = MemoryStorage::new();
        let (inner, removes) = DeferredRemoveContext::new(memory.clone());
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));
        drop(storage.open("partition", b"blob").await.unwrap());
        let removal = |name: &[u8]| vec![("partition".to_string(), name.to_vec())];

        // Both batches are parked, so neither has finished.
        let succeeding = storage.start_remove_many(removal(b"blob"), None).await;
        let failing = storage.start_remove_many(removal(b"missing"), None).await;
        let metrics = &storage.metrics;
        assert_eq!(metrics.storage_removals_submitted.get(), 2);
        assert_eq!(metrics.storage_removals_pending.get(), 2);
        assert_eq!(metrics.storage_removals_completed.get(), 0);
        assert_eq!(metrics.storage_removals_failed.get(), 0);

        // Releasing and observing each batch through several clones settles it once.
        removes.release(&memory).await;
        for _ in 0..2 {
            succeeding.clone().await.unwrap();
            assert!(failing.clone().await.is_err());
        }
        assert!(matches!(succeeding.peek(), Some(Ok(()))));
        assert_eq!(metrics.storage_removals_submitted.get(), 2);
        assert_eq!(metrics.storage_removals_pending.get(), 0);
        assert_eq!(metrics.storage_removals_completed.get(), 1);
        assert_eq!(metrics.storage_removals_failed.get(), 1);
    }

    /// Test that a failed open does not count an open blob.
    #[tokio::test]
    async fn test_failed_open_does_not_count_open_blob() {
        let mut registry = crate::telemetry::metrics::Registry::default();
        let inner = MemoryStorage::new();
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

        // Create a blob at the default version and release it
        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        assert_eq!(storage.metrics.open_blobs.get(), 0);

        // Reopen with a disjoint version range
        let result = storage
            .open_versioned(
                "partition",
                b"test_blob",
                BlobVersion::new(7)..=BlobVersion::new(7),
            )
            .await;
        assert!(matches!(result, Err(Error::BlobVersionMismatch { .. })));
        assert_eq!(
            storage.metrics.open_blobs.get(),
            0,
            "failed open must not count an open blob"
        );
    }

    /// Test that metrics are updated correctly for basic operations.
    #[tokio::test]
    async fn test_metered_blob_metrics() {
        let mut registry = crate::telemetry::metrics::Registry::default();
        let inner = MemoryStorage::new();
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

        // Open a blob
        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();

        // Verify that the open_blobs metric is incremented
        let open_blobs = storage.metrics.open_blobs.get();
        assert_eq!(
            open_blobs, 1,
            "open_blobs metric was not incremented after opening a blob"
        );

        // Write data to the blob
        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        let writes = storage.metrics.storage_writes.get();
        let write_bytes = storage.metrics.storage_write_bytes.get();
        assert_eq!(
            writes, 1,
            "storage_writes metric was not incremented after write"
        );
        assert_eq!(
            write_bytes, 11,
            "storage_write_bytes metric was not updated correctly after write"
        );

        // Read data from the blob
        let read = blob.read_at(0, 11, ReadOptions::default()).await.unwrap();
        assert_eq!(read.coalesce(), b"hello world");
        let reads = storage.metrics.storage_reads.get();
        let read_bytes = storage.metrics.storage_read_bytes.get();
        assert_eq!(
            reads, 1,
            "storage_reads metric was not incremented after read"
        );
        assert_eq!(
            read_bytes, 11,
            "storage_read_bytes metric was not updated correctly after read"
        );

        // Sync the blob
        blob.sync().await.unwrap();
        let syncs = storage.metrics.storage_syncs.get();
        assert_eq!(
            syncs, 1,
            "storage_syncs metric was not incremented after sync"
        );

        // Write and sync in a single call
        blob.write_at(11, b" again", WriteOptions::SYNC)
            .await
            .unwrap();
        assert_eq!(
            storage.metrics.storage_writes.get(),
            2,
            "storage_writes metric was not incremented after write_at(SYNC)"
        );
        assert_eq!(
            storage.metrics.storage_syncs.get(),
            2,
            "storage_syncs metric was not incremented after write_at(SYNC)"
        );

        // Resize the blob
        blob.resize(11).await.unwrap();
        assert_eq!(
            storage.metrics.storage_resizes.get(),
            1,
            "storage_resizes metric was not incremented after resize"
        );

        // Drop the blob
        drop(blob);

        // Verify that the open_blobs metric is decremented
        let open_blobs_after_drop = storage.metrics.open_blobs.get();
        assert_eq!(
            open_blobs_after_drop, 0,
            "open_blobs metric was not decremented after dropping the blob"
        );
    }

    /// Test that `start_sync` increments the sync metric, matching `sync`.
    #[tokio::test]
    async fn test_metered_start_sync_increments_metric() {
        let mut registry = Registry::default();
        let inner = MemoryStorage::new();
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();
        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        blob.start_sync().await.await.unwrap();
        assert_eq!(
            storage.metrics.storage_syncs.get(),
            1,
            "storage_syncs metric was not incremented after start_sync"
        );
    }

    /// Test that metrics are updated correctly when multiple blobs are opened and dropped.
    #[tokio::test]
    async fn test_metered_blob_multiple_blobs() {
        let mut registry = Registry::default();
        let inner = MemoryStorage::new();
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

        // Open multiple blobs
        let (blob1, _) = storage.open("partition", b"blob1").await.unwrap();
        let (blob2, _) = storage.open("partition", b"blob2").await.unwrap();

        // Verify that the open_blobs metric is incremented correctly
        let open_blobs = storage.metrics.open_blobs.get();
        assert_eq!(
            open_blobs, 2,
            "open_blobs metric was not updated correctly after opening multiple blobs"
        );

        // Sync and drop one blob
        blob1.sync().await.unwrap();
        drop(blob1);

        // Verify that the open_blobs metric is decremented correctly
        let open_blobs_after_close_one = storage.metrics.open_blobs.get();
        assert_eq!(
            open_blobs_after_close_one, 1,
            "open_blobs metric was not decremented correctly after dropping one blob"
        );

        // Sync and drop the second blob
        blob2.sync().await.unwrap();
        drop(blob2);

        // Verify that the open_blobs metric is decremented to zero
        let open_blobs_after_drop_all = storage.metrics.open_blobs.get();
        assert_eq!(
            open_blobs_after_drop_all, 0,
            "open_blobs metric was not decremented to zero after dropping all blobs"
        );
    }

    /// Shared blob owners count as one open until the final owner drops.
    #[tokio::test]
    async fn test_shared_blob_owners_share_metrics() {
        let mut registry = Registry::default();
        let inner = MemoryStorage::new();
        let storage = Storage::new(inner, &mut registry.sub_registry("storage"));

        // Open a blob
        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();
        let blob = Arc::new(blob);

        // Verify that the open_blobs metric is incremented
        assert_eq!(
            storage.metrics.open_blobs.get(),
            1,
            "open_blobs metric was not incremented after opening a blob"
        );

        // Share one open blob across several owners.
        let owner1 = blob.clone();
        let owner2 = blob.clone();

        // Sharing the open does not change the open_blobs metric.
        assert_eq!(
            storage.metrics.open_blobs.get(),
            1,
            "open_blobs metric should not change when its owner is shared"
        );

        // Operations through every owner update the same metrics.
        blob.write_at(0, b"hello", WriteOptions::default())
            .await
            .unwrap();
        owner1
            .write_at(5, b"world", WriteOptions::default())
            .await
            .unwrap();
        let _ = owner1.read_at(0, 10, ReadOptions::default()).await.unwrap();
        let _ = owner2.read_at(0, 10, ReadOptions::default()).await.unwrap();

        // Verify that operations through shared owners update the metrics.
        assert_eq!(
            storage.metrics.storage_writes.get(),
            2,
            "Operations on shared blob owners should update shared metrics"
        );

        assert_eq!(
            storage.metrics.storage_reads.get(),
            2,
            "Operations on shared blob owners should update shared metrics"
        );

        // Dropping an owner leaves the open count unchanged while others remain.
        drop(owner1);
        assert_eq!(
            storage.metrics.open_blobs.get(),
            1,
            "open_blobs metric should not change when other owners are dropped"
        );

        drop(owner2);
        assert_eq!(
            storage.metrics.open_blobs.get(),
            1,
            "open_blobs metric should not change when other owners are dropped"
        );

        // Sync and drop the original blob - this should finally decrement the counter
        drop(blob);
        assert_eq!(
            storage.metrics.open_blobs.get(),
            0,
            "open_blobs metric should be decremented only when the last blob owner is dropped"
        );
    }
}
