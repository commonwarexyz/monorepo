use crate::{
    BlobVersion, Error, Handle, IoBufs, IoBufsMut, ReadOptions, WriteOptions,
    deterministic::Auditor,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct Storage<S: crate::Storage> {
    inner: S,
    auditor: Arc<Auditor>,
}

impl<S: crate::Storage> Storage<S> {
    pub const fn new(inner: S, auditor: Arc<Auditor>) -> Self {
        Self { inner, auditor }
    }

    /// Get a reference to the inner storage.
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Record an open before forwarding its namespace transaction.
    pub(crate) async fn open_versioned_with(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
        open: impl std::future::Future<Output = Result<(S::Blob, u64, BlobVersion), Error>> + Send,
    ) -> Result<(Blob<S::Blob>, u64, BlobVersion), Error> {
        self.auditor.event(b"open", |hasher| {
            hasher.update(partition.as_bytes());
            hasher.update(name);
            hasher.update(versions.start().get().to_be_bytes());
            hasher.update(versions.end().get().to_be_bytes());
        });
        open.await.map(|(blob, len, blob_version)| {
            (
                Blob {
                    auditor: self.auditor.clone(),
                    inner: blob,
                    partition: partition.into(),
                    name: name.to_vec(),
                },
                len,
                blob_version,
            )
        })
    }

    /// Record a removal before forwarding its namespace transaction.
    pub(crate) async fn remove_with<R>(
        &self,
        partition: &str,
        name: Option<&[u8]>,
        remove: impl std::future::Future<Output = Result<R, Error>> + Send,
    ) -> Result<R, Error> {
        self.auditor.event(b"remove", |hasher| {
            hasher.update(partition.as_bytes());
            match name {
                Some(name) => {
                    hasher.update([1]);
                    hasher.update(name);
                }
                None => hasher.update([0]),
            }
        });
        remove.await
    }
}

impl<S: crate::Storage> crate::Storage for Storage<S> {
    type Blob = Blob<S::Blob>;

    async fn open_with_mode(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
        mode: crate::BlobMode,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        self.open_versioned_with(
            partition,
            name,
            versions.clone(),
            self.inner.open_with_mode(partition, name, versions, mode),
        )
        .await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.remove_with(partition, name, self.inner.remove(partition, name))
            .await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.auditor.event(b"scan", |hasher| {
            hasher.update(partition.as_bytes());
        });
        self.inner.scan(partition).await
    }
}

pub struct Blob<B: crate::Blob> {
    auditor: Arc<Auditor>,
    partition: String,
    name: Vec<u8>,
    inner: B,
}

impl<B: crate::Blob> crate::Blob for Blob<B> {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.auditor.event(b"read_at", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
            hasher.update(offset.to_be_bytes());
            hasher.update(len.to_be_bytes());
            hasher.update([options.0]);
        });
        self.inner.read_at(offset, len, options).await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let bufs = bufs.into();
        self.auditor.event(b"read_at_buf", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
            hasher.update(offset.to_be_bytes());
            hasher.update(len.to_be_bytes());
            hasher.update([options.0]);
        });
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        let bufs = bufs.into();
        self.auditor.event(b"write_at", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
            hasher.update(offset.to_be_bytes());
            hasher.update_bufs(&bufs);
            hasher.update([options.0]);
        });
        self.inner.write_at(offset, bufs, options).await
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.auditor.event(b"resize", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
            hasher.update(len.to_be_bytes());
        });
        self.inner.resize(len).await
    }

    async fn sync(&self) -> Result<(), Error> {
        self.auditor.event(b"sync", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
        });
        self.inner.sync().await
    }

    async fn start_sync(&self) -> Handle<()> {
        self.auditor.event(b"start_sync", |hasher| {
            hasher.update(self.partition.as_bytes());
            hasher.update(&self.name);
        });
        self.inner.start_sync().await
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Blob as _, Error, Handle, IoBuf, IoBufMut, IoBufs, IoBufsMut, ReadOptions, Runner, Spawner,
        Storage as _, WriteOptions,
        deterministic::Auditor,
        mocks::RecordingContext,
        storage::{
            audited::Storage as AuditedStorage, memory::Storage as MemStorage,
            tests::run_storage_tests,
        },
    };
    use commonware_utils::sync::Mutex;
    use rstest::rstest;
    use std::sync::Arc;

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_audited_storage<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let inner = MemStorage::new();
            let auditor = Arc::new(crate::deterministic::Auditor::default());
            let storage = AuditedStorage::new(inner, auditor.clone());

            run_storage_tests(context, storage).await;
        });
    }

    #[tokio::test]
    async fn test_audited_storage_separates_partition_and_blob_names() {
        let auditor1 = Arc::new(Auditor::default());
        let storage1 = AuditedStorage::new(MemStorage::new(), auditor1.clone());
        let auditor2 = Arc::new(Auditor::default());
        let storage2 = AuditedStorage::new(MemStorage::new(), auditor2.clone());

        storage1.open("a", b"bc").await.unwrap();
        storage2.open("ab", b"c").await.unwrap();

        assert_ne!(auditor1.state(), auditor2.state());
    }

    #[tokio::test]
    async fn test_write_options_change_audit_event() {
        let mut states = Vec::new();
        for options in [
            WriteOptions::default(),
            WriteOptions::SYNC,
            WriteOptions::DONT_CACHE,
            WriteOptions::SYNC | WriteOptions::DONT_CACHE,
        ] {
            let auditor = Arc::new(Auditor::default());
            let storage = AuditedStorage::new(MemStorage::new(), auditor.clone());
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, b"data", options).await.unwrap();
            states.push(auditor.state());
        }

        states.sort_unstable();
        states.dedup();
        assert_eq!(states.len(), 4);
    }

    #[tokio::test]
    async fn test_read_options_change_audit_event() {
        for use_provided_buffer in [false, true] {
            let mut states = Vec::new();
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                let auditor = Arc::new(Auditor::default());
                let storage = AuditedStorage::new(MemStorage::new(), auditor.clone());
                let (blob, _) = storage.open("partition", b"blob").await.unwrap();
                blob.write_at(0, b"data", WriteOptions::default())
                    .await
                    .unwrap();

                if use_provided_buffer {
                    blob.read_at_buf(0, 4, IoBufMut::with_capacity(4), options)
                        .await
                        .unwrap();
                } else {
                    blob.read_at(0, 4, options).await.unwrap();
                }
                states.push(auditor.state());
            }
            assert_ne!(states[0], states[1]);
        }
    }

    #[tokio::test]
    async fn test_audited_blob_forwards_read_options() {
        let (inner, recordings) = RecordingContext::new(MemStorage::new());
        let storage = AuditedStorage::new(inner, Arc::new(Auditor::default()));
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        blob.write_at(0, b"data", WriteOptions::default())
            .await
            .unwrap();
        recordings.clear();

        // Both read entry points must preserve their independently selected policy.
        blob.read_at(0, 4, ReadOptions::DONT_CACHE).await.unwrap();
        blob.read_at_buf(0, 4, IoBufMut::with_capacity(4), ReadOptions::default())
            .await
            .unwrap();

        assert_eq!(
            recordings.snapshot().reads,
            vec![ReadOptions::DONT_CACHE, ReadOptions::default()]
        );
    }

    #[tokio::test]
    async fn test_audited_start_sync() {
        // Two independent storages run the same sequence of operations.
        let auditor1 = Arc::new(Auditor::default());
        let storage1 = AuditedStorage::new(MemStorage::new(), auditor1.clone());
        let auditor2 = Arc::new(Auditor::default());
        let storage2 = AuditedStorage::new(MemStorage::new(), auditor2.clone());

        let (blob1, _) = storage1.open("partition", b"test_blob").await.unwrap();
        let (blob2, _) = storage2.open("partition", b"test_blob").await.unwrap();
        blob1
            .write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        blob2
            .write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        // `start_sync` must record an auditor event, so the state advances.
        let before = auditor1.state();
        blob1.start_sync().await.await.unwrap();
        assert_ne!(
            auditor1.state(),
            before,
            "start_sync must record an auditor event"
        );

        // The recorded event must be deterministic across independent runs.
        blob2.start_sync().await.await.unwrap();
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after start_sync"
        );
    }

    #[tokio::test]
    async fn test_audited_storage_combined() {
        // Initialize the first storage and auditor
        let inner1 = MemStorage::new();
        let auditor1 = Arc::new(Auditor::default());
        let storage1 = AuditedStorage::new(inner1, auditor1.clone());

        // Initialize the second storage and auditor
        let inner2 = MemStorage::new();
        let auditor2 = Arc::new(Auditor::default());
        let storage2 = AuditedStorage::new(inner2, auditor2.clone());

        // Perform a sequence of operations on both storages simultaneously
        let (blob1, _) = storage1.open("partition", b"test_blob").await.unwrap();
        let (blob2, _) = storage2.open("partition", b"test_blob").await.unwrap();

        // Write data to the blobs
        blob1
            .write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        blob2
            .write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after write"
        );

        // Read data from the blobs
        let read = blob1.read_at(0, 11, ReadOptions::default()).await.unwrap();
        assert_eq!(
            read.coalesce(),
            b"hello world",
            "Blob1 content does not match"
        );
        let read = blob2.read_at(0, 11, ReadOptions::default()).await.unwrap();
        assert_eq!(
            read.coalesce(),
            b"hello world",
            "Blob2 content does not match"
        );
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after read"
        );

        // Resize the blobs
        blob1.resize(5).await.unwrap();
        blob2.resize(5).await.unwrap();
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after resize"
        );

        // Sync the blobs
        blob1.sync().await.unwrap();
        blob2.sync().await.unwrap();
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after sync"
        );

        // Drop the blobs
        drop(blob1);
        drop(blob2);

        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after drop"
        );

        // Remove the blobs
        storage1
            .remove("partition", Some(b"test_blob"))
            .await
            .unwrap();
        storage2
            .remove("partition", Some(b"test_blob"))
            .await
            .unwrap();
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after remove"
        );

        // Scan the partitions
        let blobs1 = storage1.scan("partition").await.unwrap();
        let blobs2 = storage2.scan("partition").await.unwrap();
        assert!(
            blobs1.is_empty(),
            "Partition1 should be empty after blob removal"
        );
        assert!(
            blobs2.is_empty(),
            "Partition2 should be empty after blob removal"
        );
        assert_eq!(
            auditor1.state(),
            auditor2.state(),
            "Hashes do not match after scan"
        );
    }

    struct RecordingBlob {
        writes: Arc<Mutex<Vec<(usize, WriteOptions)>>>,
    }

    impl crate::Blob for RecordingBlob {
        async fn read_at(
            &self,
            _offset: u64,
            _len: usize,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("not used in test");
        }

        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("not used in test");
        }

        async fn write_at(
            &self,
            _offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            self.writes
                .lock()
                .push((bufs.into().chunk_count(), options));
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    #[tokio::test]
    async fn test_audited_blob_writes_preserve_chunking_and_options() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let blob = super::Blob {
            auditor: Arc::new(crate::deterministic::Auditor::default()),
            partition: "partition".into(),
            name: b"blob".to_vec(),
            inner: RecordingBlob {
                writes: writes.clone(),
            },
        };

        let chunked = IoBufs::from(vec![
            IoBuf::from(b"a".to_vec()),
            IoBuf::from(b"b".to_vec()),
            IoBuf::from(b"c".to_vec()),
            IoBuf::from(b"d".to_vec()),
        ]);
        blob.write_at(0, chunked.clone(), WriteOptions::default())
            .await
            .unwrap();

        blob.write_at(0, chunked, WriteOptions::SYNC).await.unwrap();

        let options = WriteOptions::SYNC | WriteOptions::DONT_CACHE;
        blob.write_at(0, IoBuf::from(b"e".to_vec()), options)
            .await
            .unwrap();

        assert_eq!(
            *writes.lock(),
            vec![
                (4, WriteOptions::default()),
                (4, WriteOptions::SYNC),
                (1, options),
            ]
        );
    }
}
