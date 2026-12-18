//! Implementations of the `Storage` trait that can be used by the runtime.

use commonware_macros::stability_scope;

stability_scope!(BETA, cfg(not(target_arch = "wasm32")) {
    use crate::{BlobVersion, Error};
    use cfg_if::cfg_if;
    use commonware_formatting::hex;
    use commonware_utils::Widen;
    use std::{
        fs::{self, File, OpenOptions},
        io,
        ops::RangeInclusive,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        path::Path,
    };

    mod pending;
    pub(crate) use pending::{Generation, Pending, Sender};
    mod tracker;
    pub(crate) use tracker::Tracker;

    cfg_if! {
        if #[cfg(target_os = "linux")] {
            use once_cell::sync::OnceCell;
            use std::os::fd::AsRawFd;

            /// Return the `O_DIRECT` descriptor memoized in `direct` for `file`, opening it on
            /// first use.
            ///
            /// The descriptor reopens `file` through `/proc/self/fd` read only with `O_DIRECT`, so
            /// it reaches the same inode after the name is removed or reused. The open blocks the
            /// caller. When the filesystem rejects direct I/O for this file, `direct` remembers the
            /// rejection and every call returns `None`. Any other failure, such as a descriptor
            /// limit or a permission change, returns `None` and leaves `direct` empty for the next
            /// call to try again.
            pub(crate) fn open_direct<'a>(
                direct: &'a OnceCell<Option<File>>,
                file: &File,
            ) -> Option<&'a File> {
                direct
                    .get_or_try_init(|| {
                        match std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_DIRECT)
                            .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
                        {
                            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(None),
                            result => result.map(Some),
                        }
                    })
                    .ok()?
                    .as_ref()
            }

            /// Make what a prior process wrote crash-durable before any storage structure reads by
            /// flushing the whole filesystem containing `dir` with `syncfs(2)`.
            ///
            /// Assumes storage lives on a single filesystem. Reliable error detection needs
            /// kernel >= 5.8.
            pub(crate) fn sync(dir: &Path) -> io::Result<()> {
                let file = File::open(dir)?;
                // SAFETY: `file` owns a valid fd that lives across the call; `syncfs` takes only
                // that fd, performs no memory access, and returns -1 on error.
                if unsafe { libc::syncfs(file.as_raw_fd()) } == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }

            /// Read into `buf` at `offset` with one `preadv2(2)` carrying `flags`, returning the
            /// number of bytes read.
            pub(crate) fn preadv2(
                file: &File,
                buf: &mut bytes::buf::UninitSlice,
                offset: libc::off_t,
                flags: libc::c_int,
            ) -> io::Result<usize> {
                let iovec = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };

                // SAFETY: `file` owns a valid fd for this call. `iovec` describes the exclusive
                // writable slice borrowed for the duration of the syscall.
                let read = unsafe { libc::preadv2(file.as_raw_fd(), &iovec, 1, offset, flags) };
                usize::try_from(read).map_err(|_| io::Error::last_os_error())
            }

            /// Write `bufs` at `offset` with one `pwritev2(2)` carrying `flags`, returning the
            /// number of bytes written.
            pub(crate) fn pwritev2(
                file: &File,
                bufs: &[io::IoSlice<'_>],
                offset: libc::off_t,
                flags: libc::c_int,
            ) -> io::Result<usize> {
                let count = libc::c_int::try_from(bufs.len())
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;

                // SAFETY: `IoSlice` is ABI-compatible with `libc::iovec` on Unix. `bufs` points to
                // valid readable buffers held alive for this syscall.
                let written = unsafe {
                    libc::pwritev2(file.as_raw_fd(), bufs.as_ptr().cast(), count, offset, flags)
                };
                usize::try_from(written).map_err(|_| io::Error::last_os_error())
            }

            /// Read `file`'s leading `len` bytes, or all of them if the file is shorter.
            ///
            /// The read asks the kernel not to keep the pages in the OS page cache, and reads
            /// normally where the request is unsupported.
            fn read_prefix(file: &File, len: usize) -> io::Result<Vec<u8>> {
                let mut buf = vec![0; len];
                let mut flags = libc::RWF_DONTCACHE;
                let mut read = 0;
                while read < len {
                    let offset = libc::off_t::try_from(read)
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                    match preadv2(file, bytes::buf::UninitSlice::new(&mut buf[read..]), offset, flags) {
                        Ok(0) => break,
                        Ok(n) => read += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if flags != 0 && e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                            flags = 0;
                        }
                        Err(e) => return Err(e),
                    }
                }
                buf.truncate(read);
                Ok(buf)
            }

            /// Write `buf` at the start of `file`.
            ///
            /// The write asks the kernel not to keep the pages in the OS page cache once they are
            /// written back, and writes normally where the request is unsupported.
            fn write_prefix(file: &File, buf: &[u8]) -> io::Result<()> {
                let mut flags = libc::RWF_DONTCACHE;
                let mut written = 0;
                while written < buf.len() {
                    let offset = libc::off_t::try_from(written)
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                    match pwritev2(file, &[io::IoSlice::new(&buf[written..])], offset, flags) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if flags != 0 && e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                            flags = 0;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
        } else {
            use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

            /// Make inherited partition entries durable before user code starts. Partition
            /// directories and existing blob contents are synchronized on their first access.
            pub(crate) fn sync(dir: &Path) -> io::Result<()> {
                File::open(dir)?.sync_all()
            }

            /// Read `file`'s leading `len` bytes, or all of them if the file is shorter.
            fn read_prefix(mut file: &File, len: usize) -> io::Result<Vec<u8>> {
                let mut buf = Vec::with_capacity(len);
                file.seek(SeekFrom::Start(0))?;
                file.take(Widen::widen(len)).read_to_end(&mut buf)?;
                Ok(buf)
            }

            /// Write `buf` at the start of `file`.
            fn write_prefix(mut file: &File, buf: &[u8]) -> io::Result<()> {
                file.seek(SeekFrom::Start(0))?;
                file.write_all(buf)
            }
        }
    }

    /// Syncs a directory to ensure directory entry changes are durable.
    /// On Unix, directory metadata (file creation/deletion) must be explicitly fsynced.
    pub(crate) fn sync_dir(path: &Path) -> Result<(), Error> {
        let dir = File::open(path).map_err(|e| {
            Error::BlobOpenFailed(
                path.to_string_lossy().to_string(),
                "directory".to_string(),
                e.into(),
            )
        })?;
        sync_open_dir(&dir, path)
    }

    /// Open the directory of `partition` at `path` for the sync that makes the removal of its
    /// blob `name` durable. A missing partition, or a `path` that is not a directory, holds no
    /// such blob. The open fails at once rather than waiting when `path` names a FIFO.
    ///
    /// A removal opens the directory before it unlinks the blob, so the descriptor it may keep
    /// for the unlinked blob (see [unlink]) is never the one its directory sync needed.
    pub(crate) fn open_partition_dir(
        path: &Path,
        partition: &str,
        name: &[u8],
    ) -> Result<File, Error> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(path)
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
                    Error::BlobMissing(partition.into(), hex(name))
                }
                _ => Error::BlobOpenFailed(
                    path.to_string_lossy().to_string(),
                    "directory".to_string(),
                    e.into(),
                ),
            })
    }

    /// Syncs the open directory `dir` at `path` (see [sync_dir]).
    pub(crate) fn sync_open_dir(dir: &File, path: &Path) -> Result<(), Error> {
        dir.sync_all().map_err(|e| {
            Error::BlobSyncFailed(
                path.to_string_lossy().to_string(),
                "directory".to_string(),
                e.into(),
            )
        })
    }

    /// Unlink the file at `path`, returning it open when the unlink left it with no name.
    ///
    /// A file system frees an unlinked file's blocks once nothing holds the file open, which can
    /// take time that grows with the file's size. Holding the file open across the unlink defers
    /// that work to a later close, the returned descriptor's or that of another handle still
    /// open, so the caller chooses where its own close runs. Closing the descriptor makes nothing
    /// durable and cannot fail the removal.
    ///
    /// Returns `None` when the file cannot be opened, in which case the unlink may free its
    /// blocks itself. The open neither follows a symbolic link nor waits on a FIFO, so a symbolic
    /// link is unlinked itself and returns `None`.
    /// Also returns `None` when the file still has a name after the unlink, as with a second
    /// hard link or on a file system that unlinks an open file by renaming it. That file is
    /// closed before returning, so a renamed entry leaves the directory ahead of the caller's
    /// directory sync.
    pub(crate) fn unlink(path: &Path) -> io::Result<Option<File>> {
        // A read-only open of a FIFO would otherwise wait for a writer.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
            .ok();
        fs::remove_file(path)?;
        Ok(file.filter(|file| file.metadata().is_ok_and(|metadata| metadata.nlink() == 0)))
    }

    /// Reads a blob's leading bytes and resolves its header (see [header::resolve]).
    pub(crate) fn resolve_header(
        file: &mut File,
        raw_len: u64,
        layouts: &RangeInclusive<Layout>,
        versions: &RangeInclusive<BlobVersion>,
        partition: &str,
        name: &[u8],
    ) -> Result<Option<(u64, BlobVersion, u64)>, Error> {
        let requested = Header::resolve_len(raw_len);
        let raw = read_prefix(file, requested)?;

        // V0's prefix includes mutable payload that may shrink after metadata was read.
        // A complete prefix must retain the original length, which yields the logical size.
        let parse_len = if raw.len() < requested { Widen::widen(raw.len()) } else { raw_len };
        header::resolve(&raw, parse_len, layouts, versions, partition, name)
    }

    /// Write and sync a fresh header, returning the new blob's size, version, and data offset.
    ///
    /// Callers make the blob's directory entries durable first, so a parseable header implies
    /// they are.
    pub(crate) fn create_header(
        file: &mut File,
        layouts: &RangeInclusive<Layout>,
        versions: &RangeInclusive<BlobVersion>,
        generation: &Generation,
    ) -> Result<(u64, BlobVersion, u64), Error> {
        let (partition, name) = &generation.key;
        let (region, blob_version) = Header::create(layouts, versions);
        let data_offset = Widen::widen(region.len());

        // Clear any previous bytes so a partial write cannot splice them into a valid header.
        file.set_len(0)
            .map_err(|e| Error::BlobResizeFailed(partition.clone(), hex(name), e.into()))?;
        #[cfg(test)]
        if let Some(len) = generation.pending.test.fail_creation_after.lock().take() {
            write_prefix(file, &region[..len.min(region.len())])?;
            return Err(Error::Closed);
        }
        write_prefix(file, &region)?;
        file.sync_all()
            .map_err(|e| Error::BlobSyncFailed(partition.clone(), hex(name), e.into()))?;
        Ok((0, blob_version, data_offset))
    }

    pub(crate) mod hold;
});

stability_scope!(ALPHA {
    pub mod audited;
    pub mod faulty;
    pub mod memory;
});
stability_scope!(ALPHA, cfg(target_os = "linux") {
    pub mod iouring;
});
stability_scope!(BETA, cfg(not(target_arch = "wasm32")) {
    pub mod tokio;
});
stability_scope!(BETA {
    pub mod metered;

    mod removal;
    pub use removal::Removal;

    mod header;
    pub(crate) use crate::BlobLayout as Layout;
    pub(crate) use header::Header;

    /// Return the physical start of the `len` bytes at `offset` in a blob whose data begins at
    /// `data_offset`.
    ///
    /// `None` when no buffer can hold `len` bytes, the start overflows `u64`, or the range is not
    /// empty and its end is not an offset a blob can have (see [crate::Blob]).
    pub(crate) fn read_offset(data_offset: u64, offset: u64, len: usize) -> Option<u64> {
        std::alloc::Layout::array::<u8>(len).ok()?;
        let start = data_offset.checked_add(offset)?;
        if len > 0 {
            start
                .checked_add(commonware_utils::Widen::widen(len))
                .filter(|end| *end <= i64::MAX as u64)?;
        }
        Some(start)
    }

    /// Validate the names of a namespace operation before it changes the namespace.
    ///
    /// `None` names the whole partition. Enforces the name rules of [crate::Storage].
    pub(crate) fn validate_names(partition: &str, name: Option<&[u8]>) -> Result<(), crate::Error> {
        if partition.is_empty()
            || !partition
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(crate::Error::PartitionNameInvalid(partition.into()));
        }
        let reason = match name {
            _ if partition.len() > 255 => "partition name exceeds 255 bytes",
            Some([]) => "blob name is empty",
            Some(name) if name.len() > 127 => "blob name exceeds 127 bytes",
            _ => return Ok(()),
        };
        Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, reason).into())
    }

    /// Validate the names of every removal in a batch, returning the first invalid one's error.
    pub(crate) fn validate_removals(removals: &[(String, Vec<u8>)]) -> Result<(), crate::Error> {
        removals
            .iter()
            .try_for_each(|(partition, name)| validate_names(partition, Some(name)))
    }
});

#[cfg(test)]
pub(crate) mod shared;

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::header::tests::v0_blob_bytes;
    use crate::{
        Blob, BlobVersion, Buf, Error, IoBuf, IoBufMut, IoBufs, IoBufsMut, ReadOptions, Spawner,
        Storage, WriteOptions,
    };
    use futures::{FutureExt, TryStreamExt as _};
    use std::sync::Arc;

    /// Runs the full suite of tests on the provided storage implementation.
    pub(crate) async fn run_storage_tests<S>(context: impl Spawner, storage: S)
    where
        S: Storage,
    {
        test_open_and_write(&storage).await;
        test_remove(&storage).await;
        test_read_after_remove_blob(&storage).await;
        test_read_after_remove_partition(&storage).await;
        test_recreate_after_remove(&storage).await;
        test_read_after_remove_unsynced(&storage).await;
        test_write_after_remove(&storage).await;
        test_read_after_remove_shared_owners(&storage).await;
        test_recreate_generations(&storage).await;
        test_read_after_remove_partition_multi(&storage).await;
        test_scan(&storage).await;
        test_concurrent_access(context, &storage).await;
        test_large_data(&storage).await;
        test_overwrite_data(&storage).await;
        test_read_beyond_bound(&storage).await;
        test_read_unrepresentable_length(&storage).await;
        test_write_at_large_offset(&storage).await;
        test_write_at_unrepresentable_extent(&storage).await;
        test_empty_write(&storage).await;
        test_empty_write_at_unrepresentable_offset(&storage).await;
        test_write_at_sync(&storage).await;
        test_start_sync(&storage).await;
        test_append_data(&storage).await;
        test_vectored_write_at(&storage).await;
        test_vectored_write_at_large_offset(&storage).await;
        test_sequential_read_write(&storage).await;
        test_sequential_chunk_read_write(&storage).await;
        test_read_empty_blob(&storage).await;
        test_overlapping_writes(&storage).await;
        test_resize_then_open(&storage).await;
        test_partition_name_validation(&storage).await;
        test_blob_name_validation(&storage).await;
        test_name_limits(&storage).await;
        test_blob_version_mismatch(&storage).await;
        test_aligned_layout(&storage).await;
        test_read_zero_length(&storage).await;
        test_read_offset_overflow(&storage).await;
        test_read_at_buf_returns_same_buffer(&storage).await;
        test_read_at_buf_insufficient_capacity(&storage).await;
        test_read_at_buf_larger_capacity(&storage).await;
        test_read_options(&storage).await;
        test_remove_many(&storage).await;
        test_remove_many_invalid_partition(&storage).await;
    }

    /// Test that a batch naming an invalid partition fails at submission with that error, without
    /// waiting for its `after` and without removing anything.
    async fn test_remove_many_invalid_partition<S>(storage: &S)
    where
        S: Storage,
    {
        let batch = || {
            vec![
                ("remove_many_invalid".to_string(), b"a".to_vec()),
                ("invalid/partition".to_string(), b"b".to_vec()),
            ]
        };
        let invalid = |removal: &crate::Removal| {
            matches!(
                removal.peek(),
                Some(Err(Error::PartitionNameInvalid(partition))) if partition == "invalid/partition"
            )
        };
        drop(storage.open("remove_many_invalid", b"a").await.unwrap());

        // A failed `after` does not hide the invalid name.
        let removal = storage
            .start_remove_many(batch(), Some(crate::Removal::ready(Err(Error::Closed))))
            .await;
        assert!(invalid(&removal));

        // A pending `after` is not waited for.
        let (sender, receiver) = commonware_utils::channel::oneshot::channel();
        let after = crate::Removal::submitted(crate::Handle::from_receiver(receiver));
        let removal = storage
            .start_remove_many(batch(), Some(after))
            .now_or_never()
            .expect("submission must not wait for a pending after");
        assert!(invalid(&removal));
        drop(sender);

        // A successful `after` does not let the valid first removal run.
        let removal = storage
            .start_remove_many(batch(), Some(crate::Removal::ready(Ok(()))))
            .await;
        assert!(invalid(&removal));
        assert_eq!(
            storage.scan("remove_many_invalid").await.unwrap(),
            vec![b"a".to_vec()]
        );
    }

    /// Test that batched removals run in submission order and are visible to later scans, that a
    /// failure stops only its own batch, that a batch runs only after the batch it follows
    /// succeeded, and that a batch can name several partitions.
    async fn test_remove_many<S>(storage: &S)
    where
        S: Storage,
    {
        let removal = |partition: &str, name: &[u8]| (partition.to_string(), name.to_vec());
        for name in [b"a", b"b", b"c"] {
            drop(storage.open("remove_many", name).await.unwrap());
        }

        // Two batches submitted in order run in order, and a later scan observes both.
        let first = storage
            .start_remove_many(vec![removal("remove_many", b"a")], None)
            .await;
        let second = storage
            .start_remove_many(vec![removal("remove_many", b"b")], None)
            .await;
        assert_eq!(
            storage.scan("remove_many").await.unwrap(),
            vec![b"c".to_vec()]
        );
        first.await.unwrap();
        second.await.unwrap();

        // A batch naming a blob an earlier batch removed fails only if it runs second.
        drop(storage.open("remove_many_order", b"a").await.unwrap());
        let first = storage
            .start_remove_many(vec![removal("remove_many_order", b"a")], None)
            .await;
        let second = storage
            .start_remove_many(vec![removal("remove_many_order", b"a")], None)
            .await;
        first.await.unwrap();
        assert!(matches!(second.await, Err(Error::BlobMissing(_, _))));

        // A failure stops its batch, and a batch following it fails with the same error without
        // removing anything.
        for name in [b"a", b"b", b"c"] {
            drop(storage.open("remove_many_fail", name).await.unwrap());
        }
        let failed = storage
            .start_remove_many(
                vec![
                    removal("remove_many_fail", b"a"),
                    removal("remove_many_fail", b"missing"),
                    removal("remove_many_fail", b"b"),
                ],
                None,
            )
            .await;
        let barrier = storage
            .start_remove_many(Vec::new(), Some(failed.clone()))
            .await;
        let following = storage
            .start_remove_many(vec![removal("remove_many_fail", b"c")], Some(failed))
            .await;
        assert!(matches!(following.await, Err(Error::BlobMissing(_, _))));
        assert!(matches!(barrier.await, Err(Error::BlobMissing(_, _))));
        let mut survivors = storage.scan("remove_many_fail").await.unwrap();
        survivors.sort();
        assert_eq!(survivors, vec![b"b".to_vec(), b"c".to_vec()]);

        // Removals outside a failed batch's lineage run, and so does a batch following a
        // successful one.
        storage
            .remove("remove_many_fail", Some(b"b"))
            .await
            .unwrap();
        let first = storage
            .start_remove_many(vec![removal("remove_many_fail", b"c")], None)
            .await;
        storage
            .start_remove_many(Vec::new(), Some(first))
            .await
            .await
            .unwrap();
        assert!(storage.scan("remove_many_fail").await.unwrap().is_empty());

        // A batch naming several partitions removes from each of them, and a later scan of any
        // of them observes it.
        for partition in ["remove_many_left", "remove_many_right"] {
            for name in [b"a", b"b"] {
                drop(storage.open(partition, name).await.unwrap());
            }
        }
        let batch = storage
            .start_remove_many(
                vec![
                    removal("remove_many_left", b"a"),
                    removal("remove_many_right", b"a"),
                    removal("remove_many_left", b"b"),
                ],
                None,
            )
            .await;
        assert_eq!(
            storage.scan("remove_many_right").await.unwrap(),
            vec![b"b".to_vec()]
        );
        assert!(storage.scan("remove_many_left").await.unwrap().is_empty());
        batch.await.unwrap();
    }

    /// Test opening a blob, writing to it, and reading back the data.
    async fn test_open_and_write<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, len) = storage.open("partition", b"test_blob").await.unwrap();
        assert_eq!(len, 0);

        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        let read = blob.read_at(0, 11, ReadOptions::default()).await.unwrap();

        assert_eq!(
            read.coalesce(),
            b"hello world",
            "Blob content does not match expected value"
        );
    }

    /// Test removing a blob from storage.
    async fn test_remove<S>(storage: &S)
    where
        S: Storage,
    {
        storage.open("partition", b"test_blob").await.unwrap();
        storage
            .remove("partition", Some(b"test_blob"))
            .await
            .unwrap();

        let blobs = storage.scan("partition").await.unwrap();
        assert!(blobs.is_empty(), "Blob was not removed as expected");

        // A blob that is not stored is missing, whether or not its partition exists.
        for partition in ["partition", "test_remove_missing"] {
            assert!(matches!(
                storage.remove(partition, Some(b"test_blob")).await,
                Err(crate::Error::BlobMissing(_, _))
            ));
        }

        // A partition that does not exist is missing.
        assert!(matches!(
            storage.remove("test_remove_missing", None).await,
            Err(crate::Error::PartitionMissing(_))
        ));
    }

    /// An already-open handle remains fully readable after the blob is removed by name.
    async fn test_read_after_remove_blob<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage.open("read_after_remove", b"by_name").await.unwrap();
        let data: Vec<u8> = (0u8..=255).collect();
        blob.write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        storage
            .remove("read_after_remove", Some(b"by_name"))
            .await
            .unwrap();

        // The name is gone but the open handle keeps reading the removed blob's bytes.
        let blobs = storage.scan("read_after_remove").await.unwrap();
        assert!(blobs.is_empty(), "Blob was not removed as expected");
        let read = blob
            .read_at(0, data.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(
            read.coalesce().as_ref(),
            data.as_slice(),
            "open handle must remain readable after blob removal"
        );
    }

    /// An already-open handle remains fully readable after its entire partition is removed.
    async fn test_read_after_remove_partition<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("read_after_remove_partition", b"victim")
            .await
            .unwrap();
        let data: Vec<u8> = (0u8..=255).rev().collect();
        blob.write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        storage
            .remove("read_after_remove_partition", None)
            .await
            .unwrap();

        let read = blob
            .read_at(0, data.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(
            read.coalesce().as_ref(),
            data.as_slice(),
            "open handle must remain readable after partition removal"
        );
    }

    /// Re-opening a removed blob's name creates an independent blob; the pre-removal handle keeps
    /// observing the removed blob's contents.
    async fn test_recreate_after_remove<S>(storage: &S)
    where
        S: Storage,
    {
        let (old, _) = storage
            .open("recreate_after_remove", b"name")
            .await
            .unwrap();
        old.write_at(0, b"old contents", WriteOptions::default())
            .await
            .unwrap();
        old.sync().await.unwrap();

        storage
            .remove("recreate_after_remove", Some(b"name"))
            .await
            .unwrap();

        // Re-creating the name yields a fresh, empty, independent blob.
        let (new, len) = storage
            .open("recreate_after_remove", b"name")
            .await
            .unwrap();
        assert_eq!(len, 0, "recreated blob must start empty");
        new.write_at(0, b"new contents", WriteOptions::default())
            .await
            .unwrap();
        new.sync().await.unwrap();

        let old_read = old.read_at(0, 12, ReadOptions::default()).await.unwrap();
        assert_eq!(
            old_read.coalesce().as_ref(),
            b"old contents",
            "pre-removal handle must keep observing the removed blob"
        );
        let new_read = new.read_at(0, 12, ReadOptions::default()).await.unwrap();
        assert_eq!(new_read.coalesce().as_ref(), b"new contents");
    }

    /// Bytes written but never synced remain readable through an open handle after removal.
    async fn test_read_after_remove_unsynced<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("read_after_remove_unsynced", b"name")
            .await
            .unwrap();
        let data: Vec<u8> = (0u8..=255).cycle().take(64 * 1024).collect();
        blob.write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();

        // Read through the handle before removal so the removal crosses an actively-used handle.
        let read = blob.read_at(0, 16, ReadOptions::default()).await.unwrap();
        assert_eq!(read.coalesce().as_ref(), &data[..16]);

        storage
            .remove("read_after_remove_unsynced", Some(b"name"))
            .await
            .unwrap();

        // Unsynced bytes are still served in full.
        let read = blob
            .read_at(0, data.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(
            read.coalesce().as_ref(),
            data.as_slice(),
            "unsynced bytes must remain readable after removal"
        );
        let read = blob
            .read_at(data.len() as u64 - 1, 1, ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(read.coalesce().as_ref(), &data[data.len() - 1..]);
    }

    /// A handle opened before the removal still takes writes and resizes, whether the blob was
    /// removed by name or with its partition, and reads through its shared owners observe them.
    /// A request for durability succeeds or reports the blob missing, and its bytes are visible
    /// either way.
    async fn test_write_after_remove<S>(storage: &S)
    where
        S: Storage,
    {
        for by_name in [true, false] {
            let partition = format!("write_after_remove_{by_name}");
            let (blob, _) = storage.open(&partition, b"name").await.unwrap();
            let blob = Arc::new(blob);
            let owner = blob.clone();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            storage
                .remove(&partition, by_name.then_some(b"name".as_slice()))
                .await
                .unwrap();

            // Write and resize as on a stored blob
            blob.write_at(5, b" world", WriteOptions::default())
                .await
                .unwrap();
            blob.resize(8).await.unwrap();
            let read = owner.read_at(0, 8, ReadOptions::default()).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), b"hello wo");
            let result = owner.read_at(0, 9, ReadOptions::default()).await;
            assert!(matches!(result, Err(crate::Error::BlobInsufficientLength)));

            // Ask for durability
            let missing_or_ok = |result: Result<(), crate::Error>| {
                assert!(
                    matches!(result, Ok(()) | Err(crate::Error::BlobMissing(_, _))),
                    "{result:?}"
                );
            };
            missing_or_ok(blob.sync().await);
            missing_or_ok(blob.start_sync().await.await);
            missing_or_ok(blob.write_at(8, b"!", WriteOptions::SYNC).await);
            let read = owner.read_at(0, 9, ReadOptions::default()).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), b"hello wo!");

            // The name stays removed
            drop((blob, owner));
            if by_name {
                assert!(storage.scan(&partition).await.unwrap().is_empty());
            } else {
                assert!(matches!(
                    storage.scan(&partition).await,
                    Err(crate::Error::PartitionMissing(_))
                ));
            }
        }
    }

    /// Shared owners keep reading after removal regardless of other owners' lifetimes,
    /// and out-of-bounds reads still fail.
    async fn test_read_after_remove_shared_owners<S>(storage: &S)
    where
        S: Storage,
    {
        let (first, _) = storage
            .open("read_after_remove_shared", b"name")
            .await
            .unwrap();
        let first = Arc::new(first);
        let data: Vec<u8> = (0u8..=255).collect();
        first
            .write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();
        first.sync().await.unwrap();
        let second = first.clone();

        storage
            .remove("read_after_remove_shared", Some(b"name"))
            .await
            .unwrap();

        // An owner retained after removal can outlive the original owner.
        let third = first.clone();
        drop(first);

        for handle in [&second, &third] {
            let read = handle
                .read_at(0, data.len(), ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(read.coalesce().as_ref(), data.as_slice());
            assert!(
                handle
                    .read_at(data.len() as u64, 1, ReadOptions::default())
                    .await
                    .is_err(),
                "out-of-bounds read must still fail after removal"
            );
        }
    }

    /// Every removed generation of a name stays readable through its own handle while the name
    /// is recreated and removed repeatedly.
    async fn test_recreate_generations<S>(storage: &S)
    where
        S: Storage,
    {
        let partition = "recreate_generations";

        // Hold a handle on each of three generations of the same name, each removed while open.
        let mut handles = Vec::new();
        for generation in 0u8..3 {
            let (blob, len) = storage.open(partition, b"name").await.unwrap();
            assert_eq!(len, 0, "each recreation must start empty");
            let data = vec![generation; 32];
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            storage.remove(partition, Some(b"name")).await.unwrap();
            handles.push((blob, data));
        }

        // Churn the name further with the removed generations still held.
        for _ in 0..5 {
            let (blob, _) = storage.open(partition, b"name").await.unwrap();
            blob.write_at(0, vec![0xFF; 8], WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            storage.remove(partition, Some(b"name")).await.unwrap();
        }

        for (blob, data) in &handles {
            let read = blob
                .read_at(0, data.len(), ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(
                read.coalesce().as_ref(),
                data.as_slice(),
                "each handle must keep observing its own generation"
            );
        }
    }

    /// Every handle into a removed partition stays readable, including a large blob at interior
    /// offsets, and recreating the partition yields independent blobs.
    async fn test_read_after_remove_partition_multi<S>(storage: &S)
    where
        S: Storage,
    {
        let partition = "read_after_remove_partition_multi";
        let (small_a, _) = storage.open(partition, b"a").await.unwrap();
        small_a
            .write_at(0, b"alpha", WriteOptions::default())
            .await
            .unwrap();
        small_a.sync().await.unwrap();
        // Deliberately never synced: partition removal must not lose unsynced bytes either.
        let (small_b, _) = storage.open(partition, b"b").await.unwrap();
        small_b
            .write_at(0, b"bravo", WriteOptions::default())
            .await
            .unwrap();

        const LARGE_LEN: usize = 1 << 20;
        let (large, _) = storage.open(partition, b"large").await.unwrap();
        let data: Vec<u8> = (0u8..=255).cycle().take(LARGE_LEN).collect();
        large
            .write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();
        large.sync().await.unwrap();

        storage.remove(partition, None).await.unwrap();

        let read = small_a.read_at(0, 5, ReadOptions::default()).await.unwrap();
        assert_eq!(read.coalesce().as_ref(), b"alpha");
        let read = small_b.read_at(0, 5, ReadOptions::default()).await.unwrap();
        assert_eq!(read.coalesce().as_ref(), b"bravo");

        // Start, unaligned interior, and final-byte reads of the large blob.
        for (offset, len) in [(0usize, 4096), (123_457, 8192), (LARGE_LEN - 1, 1)] {
            let read = large
                .read_at(offset as u64, len, ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(
                read.coalesce().as_ref(),
                &data[offset..offset + len],
                "offset={offset} len={len}"
            );
        }

        // Recreating the partition and a same-named blob yields an independent blob.
        let (fresh, len) = storage.open(partition, b"a").await.unwrap();
        assert_eq!(len, 0, "recreated blob must start empty");
        fresh
            .write_at(0, b"fresh", WriteOptions::default())
            .await
            .unwrap();
        fresh.sync().await.unwrap();
        let read = small_a.read_at(0, 5, ReadOptions::default()).await.unwrap();
        assert_eq!(
            read.coalesce().as_ref(),
            b"alpha",
            "pre-removal handle must keep observing the removed partition's blob"
        );
    }

    /// Test scanning a partition for blobs.
    async fn test_scan<S>(storage: &S)
    where
        S: Storage,
    {
        storage.open("partition", b"blob1").await.unwrap();
        storage.open("partition", b"blob2").await.unwrap();

        let blobs = storage.scan("partition").await.unwrap();
        assert_eq!(
            blobs.len(),
            2,
            "Scan did not return the expected number of blobs"
        );
        assert!(
            blobs.contains(&b"blob1".to_vec()),
            "Blob1 is missing from scan results"
        );
        assert!(
            blobs.contains(&b"blob2".to_vec()),
            "Blob2 is missing from scan results"
        );
    }

    /// Test concurrent access to the same blob.
    async fn test_concurrent_access<S>(context: impl Spawner, storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();
        let blob = Arc::new(blob);

        // Initialize blob with data of sufficient length first
        blob.write_at(0, b"concurrent write", WriteOptions::default())
            .await
            .unwrap();

        // Read and write concurrently
        let write_task = context.child("write").spawn({
            let blob = blob.clone();
            |_| async move {
                blob.write_at(0, IoBuf::from(b"concurrent write"), WriteOptions::default())
                    .await
                    .unwrap();
            }
        });

        let read_task = context.child("read").spawn(move |_| async move {
            blob.read_at(0, 16, ReadOptions::default()).await.unwrap()
        });

        write_task.await.unwrap();
        let buffer = read_task.await.unwrap();

        assert_eq!(
            buffer.coalesce(),
            b"concurrent write",
            "Concurrent access failed"
        );
    }

    /// Test handling of large data sizes.
    async fn test_large_data<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage.open("partition", b"large_blob").await.unwrap();

        let large_data = vec![42u8; 10 * 1024 * 1024]; // 10 MB
        blob.write_at(0, large_data.clone(), WriteOptions::default())
            .await
            .unwrap();

        let read = blob
            .read_at(0, 10 * 1024 * 1024, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();

        assert_eq!(read, large_data.as_slice(), "Large data read/write failed");
    }

    /// Test overwriting data in a blob.
    async fn test_overwrite_data<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_overwrite_data", b"test_blob")
            .await
            .unwrap();

        // Write initial data
        blob.write_at(0, b"initial data", WriteOptions::default())
            .await
            .unwrap();

        // Overwrite part of the data
        blob.write_at(8, b"overwrite", WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(0, 17, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();

        assert_eq!(
            read, b"initial overwrite",
            "Data was not overwritten correctly"
        );
    }

    /// Test that every read of a non-empty range ending beyond the written data fails with
    /// [crate::Error::BlobInsufficientLength], whether the range starts inside the blob or past
    /// its end.
    async fn test_read_beyond_bound<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_beyond_written_data", b"test_blob")
            .await
            .unwrap();

        // Write some data
        blob.write_at(0, b"hello", WriteOptions::default())
            .await
            .unwrap();

        let near_limit = i64::MAX as u64 - crate::DEFAULT_BLOB_LAYOUT.data_offset() - 10;
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            for offset in [0, 6, near_limit] {
                // Attempt to read beyond the written data
                let result = blob.read_at(offset, 10, options).await;
                assert!(
                    matches!(result, Err(crate::Error::BlobInsufficientLength)),
                    "read_at({offset}) {options:?}"
                );

                // Same check via read_at_buf
                let buf = IoBufMut::with_capacity(10);
                let result = blob.read_at_buf(offset, 10, buf, options).await;
                assert!(
                    matches!(result, Err(crate::Error::BlobInsufficientLength)),
                    "read_at_buf({offset}) {options:?}"
                );

                // Same check via the batched reads
                let result = blob
                    .read_many(&[(offset, 10)], options)
                    .try_collect::<Vec<_>>()
                    .await;
                assert!(
                    matches!(result, Err(crate::Error::BlobInsufficientLength)),
                    "read_many({offset}) {options:?}"
                );
                let result = blob.start_read_many(&[(offset, 10)], options).await.await;
                assert!(
                    matches!(result, Err(crate::Error::BlobInsufficientLength)),
                    "start_read_many({offset}) {options:?}"
                );
            }
        }
    }

    /// Test that a read of more bytes than a buffer can hold is rejected.
    async fn test_read_unrepresentable_length<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_unrepresentable_length", b"test_blob")
            .await
            .unwrap();

        for len in [isize::MAX as usize + 1, usize::MAX] {
            let result = blob.read_at(0, len, ReadOptions::default()).await;
            assert!(
                matches!(result, Err(crate::Error::OffsetOverflow)),
                "read_at({len})"
            );
            let result = blob
                .read_many(&[(0, len)], ReadOptions::default())
                .try_collect::<Vec<_>>()
                .await;
            assert!(
                matches!(result, Err(crate::Error::OffsetOverflow)),
                "read_many({len})"
            );
        }
    }

    /// Test writing data at a large offset.
    async fn test_write_at_large_offset<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_write_at_large_offset", b"test_blob")
            .await
            .unwrap();

        // Write data at a large offset
        blob.write_at(10_000, b"offset data", WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(10_000, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"offset data", "Data at large offset is incorrect");
    }

    /// Test that a write whose end is not an offset a blob can have is rejected.
    async fn test_write_at_unrepresentable_extent<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_write_at_unrepresentable_extent", b"test_blob")
            .await
            .unwrap();

        for offset in [i64::MAX as u64, u64::MAX] {
            let result = blob.write_at(offset, b"x", WriteOptions::default()).await;
            assert!(
                matches!(result, Err(crate::Error::OffsetOverflow)),
                "write_at({offset})"
            );
        }
    }

    /// Test that an empty write changes nothing, even past the end of the blob.
    async fn test_empty_write<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_empty_write", b"test_blob")
            .await
            .unwrap();
        blob.write_at(0, b"hello", WriteOptions::default())
            .await
            .unwrap();

        // Write nothing past the end of the blob
        for options in [WriteOptions::default(), WriteOptions::SYNC] {
            blob.write_at(8, Vec::<u8>::new(), options).await.unwrap();
        }

        // The blob still ends where it did
        let result = blob.read_at(0, 6, ReadOptions::default()).await;
        assert!(matches!(result, Err(crate::Error::BlobInsufficientLength)));
        blob.sync().await.unwrap();
        drop(blob);
        let (_, len) = storage
            .open("test_empty_write", b"test_blob")
            .await
            .unwrap();
        assert_eq!(len, 5);
    }

    /// Test that a write at an offset no blob can have is rejected even when it is empty, on a
    /// live or removed blob, with or without [WriteOptions::SYNC].
    async fn test_empty_write_at_unrepresentable_offset<S>(storage: &S)
    where
        S: Storage,
    {
        // New blobs take the default layout. Its header precedes the data in the file, and a file
        // ends at most at i64::MAX.
        let header = crate::DEFAULT_BLOB_LAYOUT.data_offset();
        let last = i64::MAX as u64 - header;

        // A live blob, one removed by name and one removed with its partition
        for (case, removal) in [None, Some(Some(b"blob".as_slice())), Some(None)]
            .into_iter()
            .enumerate()
        {
            let partition = format!("test_empty_write_at_unrepresentable_offset_{case}");
            let (blob, _) = storage.open(&partition, b"blob").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            if let Some(name) = removal {
                storage.remove(&partition, name).await.unwrap();
            }

            for options in [WriteOptions::default(), WriteOptions::SYNC] {
                // The largest offset takes an empty write. A removed blob may refuse durability.
                let result = blob.write_at(last, Vec::<u8>::new(), options).await;
                let missing = removal.is_some()
                    && options.contains(WriteOptions::SYNC)
                    && matches!(result, Err(crate::Error::BlobMissing(_, _)));
                assert!(
                    result.is_ok() || missing,
                    "case {case} write_at({last}) {options:?}: {result:?}"
                );

                // Every later offset is rejected, on both sides of the u64 limit
                for offset in [last + 1, u64::MAX - header, u64::MAX - header + 1, u64::MAX] {
                    let result = blob.write_at(offset, Vec::<u8>::new(), options).await;
                    assert!(
                        matches!(result, Err(crate::Error::OffsetOverflow)),
                        "case {case} write_at({offset}) {options:?}: {result:?}"
                    );
                }

                // So is a write that would end past the largest offset
                let result = blob.write_at(last, b"x", options).await;
                assert!(
                    matches!(result, Err(crate::Error::OffsetOverflow)),
                    "case {case} write_at({last}, x) {options:?}: {result:?}"
                );
            }

            // The blob still holds what it did
            let read = blob.read_at(0, 5, ReadOptions::default()).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), b"hello");
            let result = blob.read_at(0, 6, ReadOptions::default()).await;
            assert!(matches!(result, Err(crate::Error::BlobInsufficientLength)));
        }
    }

    /// Test writing and syncing data in one operation.
    async fn test_write_at_sync<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_write_at_sync", b"test_blob")
            .await
            .unwrap();

        // Empty writes should be accepted without extending the blob.
        blob.write_at(1024, Vec::<u8>::new(), WriteOptions::SYNC)
            .await
            .unwrap();
        drop(blob);

        let (blob, len) = storage
            .open("test_write_at_sync", b"test_blob")
            .await
            .unwrap();
        assert_eq!(len, 0);

        // Non-empty writes must be visible after reopen without a separate sync call.
        blob.write_at(0, b"hello", WriteOptions::SYNC)
            .await
            .unwrap();
        blob.write_at(
            5,
            vec![IoBuf::from(b" "), IoBuf::from(b"world")],
            WriteOptions::SYNC,
        )
        .await
        .unwrap();
        drop(blob);

        // Reopening a blob in the same process may still observe dirty kernel
        // page-cache state, so this doesn't really prove write durability.
        let (blob, len) = storage
            .open("test_write_at_sync", b"test_blob")
            .await
            .unwrap();
        assert_eq!(len, 11);
        let read = blob
            .read_at(0, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read.as_ref(), b"hello world");
    }

    /// Test that `start_sync` durably persists data, matching `sync`.
    async fn test_start_sync<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, len) = storage.open("test_start_sync", b"test_blob").await.unwrap();
        assert_eq!(len, 0);

        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();
        blob.start_sync().await.await.unwrap();
        drop(blob);

        // The bytes must survive a reopen, just as they would after `sync`.
        let (blob, len) = storage.open("test_start_sync", b"test_blob").await.unwrap();
        assert_eq!(len, 11);
        let read = blob
            .read_at(0, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read.as_ref(), b"hello world");
    }

    /// Test appending data to a blob.
    async fn test_append_data<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_append_data", b"test_blob")
            .await
            .unwrap();

        // Write initial data
        blob.write_at(0, b"first", WriteOptions::default())
            .await
            .unwrap();

        // Append data
        blob.write_at(5, b"second", WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(0, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"firstsecond", "Appended data is incorrect");
    }

    /// Test vectored writes at offset 0.
    async fn test_vectored_write_at<S>(storage: &S)
    where
        S: Storage,
    {
        let test = |partition, bufs: Vec<IoBuf>, options, context| async move {
            // Coalesce the input to test later when reading
            let expected = IoBufs::from(bufs.clone()).coalesce();
            let (blob, _) = storage.open(partition, b"test_blob").await.unwrap();

            // Write data
            blob.write_at(0, bufs, options).await.unwrap();

            // Read back the data
            let read = blob
                .read_at(0, expected.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), expected.as_ref(), "{context}");
        };

        test(
            "test_vectored_write_basic",
            vec![
                IoBuf::from(b"hello"),
                IoBuf::from(b" "),
                IoBuf::from(b"world"),
            ],
            WriteOptions::default(),
            "Vectored write content is incorrect",
        )
        .await;

        test(
            "test_vectored_write_empty_chunks",
            vec![
                IoBuf::default(),
                IoBuf::from(b"abc"),
                IoBuf::default(),
                IoBuf::from(b"def"),
                IoBuf::default(),
            ],
            WriteOptions::default(),
            "Vectored write with empties is incorrect",
        )
        .await;

        // Both filesystem backends cap one submission at 1,024 iovecs.
        let chunk_count = 1_025;
        let mut bufs = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            bufs.push(IoBuf::from(vec![i as u8]));
        }

        test(
            "test_vectored_write_many_chunks",
            bufs.clone(),
            WriteOptions::default(),
            "Vectored write over batch size is incorrect",
        )
        .await;
        test(
            "test_vectored_sync_write_many_chunks",
            bufs,
            WriteOptions::SYNC,
            "Synchronized vectored write over batch size is incorrect",
        )
        .await;
    }

    /// Test vectored writes at large offset with many chunks.
    async fn test_vectored_write_at_large_offset<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_vectored_write_at_large_offset", b"test_blob")
            .await
            .unwrap();

        let chunk_count = 128;
        let mut bufs = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            bufs.push(IoBuf::from(vec![i as u8; i]));
        }
        let expected = IoBufs::from(bufs.clone()).coalesce();

        // Write vectored data at a large offset
        blob.write_at(5_000, bufs, WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(5_000, expected.len(), ReadOptions::default())
            .await
            .unwrap()
            .coalesce();

        assert_eq!(
            read.as_ref(),
            expected.as_ref(),
            "Vectored write at offset content is incorrect"
        );

        // Prefix gap should be zero-filled.
        let prefix = blob
            .read_at(0, 5_000, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(prefix.as_ref(), [0u8; 5_000]);
    }

    /// Test reading and writing with interleaved offsets.
    async fn test_sequential_read_write<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage.open("partition", b"test_blob").await.unwrap();

        // Write data at different offsets
        blob.write_at(0, b"first", WriteOptions::default())
            .await
            .unwrap();
        blob.write_at(10, b"second", WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(0, 5, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"first", "Data at offset 0 is incorrect");

        let read = blob
            .read_at(10, 6, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"second", "Data at offset 10 is incorrect");
    }

    /// Test writing and reading large data in chunks.
    async fn test_sequential_chunk_read_write<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_large_data_in_chunks", b"large_blob")
            .await
            .unwrap();

        let chunk_size = 1024 * 1024; // 1 MB
        let num_chunks = 10;
        let data = vec![7u8; chunk_size];

        // Write data in chunks
        for i in 0..num_chunks {
            blob.write_at(
                (i * chunk_size) as u64,
                data.clone(),
                WriteOptions::default(),
            )
            .await
            .unwrap();
        }

        // Read back the data in chunks
        for i in 0..num_chunks {
            let read = blob
                .read_at((i * chunk_size) as u64, chunk_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read, data.as_slice(), "Chunk {i} is incorrect");
        }
    }

    /// Test reading from an empty blob.
    async fn test_read_empty_blob<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_empty_blob", b"empty_blob")
            .await
            .unwrap();

        let result = blob.read_at(0, 1, ReadOptions::default()).await;
        assert!(
            matches!(result, Err(crate::Error::BlobInsufficientLength)),
            "Reading from an empty blob should return an error"
        );

        // Same check via read_at_buf
        let buf = IoBufMut::with_capacity(1);
        let result = blob.read_at_buf(0, 1, buf, ReadOptions::default()).await;
        assert!(
            matches!(result, Err(crate::Error::BlobInsufficientLength)),
            "read_at_buf from an empty blob should return an error"
        );
    }

    /// Test writing and reading with overlapping writes.
    async fn test_overlapping_writes<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_overlapping_writes", b"test_blob")
            .await
            .unwrap();

        // Write overlapping data
        blob.write_at(0, b"overlap", WriteOptions::default())
            .await
            .unwrap();
        blob.write_at(4, b"map", WriteOptions::default())
            .await
            .unwrap();

        // Read back the data
        let read = blob
            .read_at(0, 7, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"overmap", "Overlapping writes are incorrect");
    }

    async fn test_resize_then_open<S>(storage: &S)
    where
        S: Storage,
    {
        {
            let (blob, _) = storage
                .open("test_resize_then_open", b"test_blob")
                .await
                .unwrap();

            // Write some data
            blob.write_at(0, b"hello world", WriteOptions::default())
                .await
                .unwrap();

            // Resize the blob
            blob.resize(5).await.unwrap();

            // Sync the blob
            blob.sync().await.unwrap();
        }

        // Reopen the blob
        let (blob, len) = storage
            .open("test_resize_then_open", b"test_blob")
            .await
            .unwrap();
        assert_eq!(len, 5, "Blob length after resize is incorrect");

        // Read back the data
        let read = blob
            .read_at(0, 5, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read, b"hello", "Resized data is incorrect");
    }

    /// Test that partition names are validated correctly.
    async fn test_partition_name_validation<S>(storage: &S)
    where
        S: Storage,
    {
        // Valid partition names should not return PartitionNameInvalid
        for valid in [
            "partition",
            "my_partition",
            "my-partition",
            "partition123",
            "A1",
        ] {
            assert!(
                !matches!(
                    storage.open(valid, b"blob").await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Valid partition name '{valid}' should be accepted by open"
            );
            assert!(
                !matches!(
                    storage.remove(valid, None).await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Valid partition name '{valid}' should be accepted by remove"
            );
            assert!(
                !matches!(
                    storage.scan(valid).await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Valid partition name '{valid}' should be accepted by scan"
            );
        }

        // Invalid partition names should return PartitionNameInvalid
        for invalid in [
            "my/partition",
            "my.partition",
            "my partition",
            "../escape",
            "",
        ] {
            assert!(
                matches!(
                    storage.open(invalid, b"blob").await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Invalid partition name '{invalid}' should be rejected by open"
            );
            assert!(
                matches!(
                    storage.remove(invalid, None).await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Invalid partition name '{invalid}' should be rejected by remove"
            );
            assert!(
                matches!(
                    storage.scan(invalid).await,
                    Err(crate::Error::PartitionNameInvalid(_))
                ),
                "Invalid partition name '{invalid}' should be rejected by scan"
            );
        }
    }

    /// Return whether `result` failed name validation.
    pub(crate) fn is_invalid_name<T>(result: &Result<T, crate::Error>) -> bool {
        matches!(
            result,
            Err(crate::Error::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput
        )
    }

    /// Test that an empty blob name is rejected without changing the namespace, and that
    /// binary names are accepted.
    async fn test_blob_name_validation<S>(storage: &S)
    where
        S: Storage,
    {
        const PARTITION: &str = "blob_name_validation";
        let default = crate::DEFAULT_BLOB_VERSION..=crate::DEFAULT_BLOB_VERSION;

        // A rejected empty name creates no partition.
        assert!(is_invalid_name(&storage.open(PARTITION, b"").await));
        assert!(is_invalid_name(
            &storage
                .open_versioned(PARTITION, b"", default.clone())
                .await
        ));
        assert!(is_invalid_name(&storage.remove(PARTITION, Some(b"")).await));
        assert!(matches!(
            storage.scan(PARTITION).await,
            Err(crate::Error::PartitionMissing(_))
        ));

        // An empty name resolves to neither the partition nor a blob in it.
        let (blob, _) = storage.open(PARTITION, b"blob").await.unwrap();
        drop(blob);
        assert!(is_invalid_name(
            &storage.open_versioned(PARTITION, b"", default).await
        ));
        assert!(is_invalid_name(&storage.remove(PARTITION, Some(b"")).await));
        assert_eq!(
            storage.scan(PARTITION).await.unwrap(),
            vec![b"blob".to_vec()]
        );

        // Arbitrary bytes, including path separators, are accepted.
        let name = vec![0, b'/', b'.', 0xff];
        let (blob, _) = storage.open(PARTITION, &name).await.unwrap();
        drop(blob);
        assert!(storage.scan(PARTITION).await.unwrap().contains(&name));
        storage.remove(PARTITION, Some(&name)).await.unwrap();
        assert!(!storage.scan(PARTITION).await.unwrap().contains(&name));
        storage.remove(PARTITION, None).await.unwrap();
    }

    /// Test that every namespace operation rejects a name beyond the portable limits without
    /// creating a partition, and accepts names at the limits.
    async fn test_name_limits<S>(storage: &S)
    where
        S: Storage,
    {
        const PARTITION: &str = "name_limits";
        let long_partition = "p".repeat(256);
        let long_name = [0xab; 128];

        // A partition name over 255 bytes or a blob name over 127 bytes fails validation.
        assert!(is_invalid_name(
            &storage.open(&long_partition, b"blob").await
        ));
        assert!(is_invalid_name(
            &storage.remove(&long_partition, None).await
        ));
        assert!(is_invalid_name(
            &storage.remove(&long_partition, Some(b"blob")).await
        ));
        assert!(is_invalid_name(&storage.scan(&long_partition).await));
        assert!(is_invalid_name(&storage.open(PARTITION, &long_name).await));
        assert!(is_invalid_name(
            &storage.remove(PARTITION, Some(&long_name)).await
        ));
        assert!(matches!(
            storage.scan(PARTITION).await,
            Err(crate::Error::PartitionMissing(_))
        ));

        // Names at the limits are accepted.
        let (partition, name) = (&long_partition[..255], &long_name[..127]);
        let (blob, _) = storage.open(partition, name).await.unwrap();
        drop(blob);
        assert_eq!(storage.scan(partition).await.unwrap(), [name]);
        storage.remove(partition, Some(name)).await.unwrap();
        storage.remove(partition, None).await.unwrap();
    }

    /// Test that opening a blob with an incompatible version range returns an error.
    async fn test_blob_version_mismatch<S>(storage: &S)
    where
        S: Storage,
    {
        // Create a blob with version 1
        let (blob, _, blob_version) = storage
            .open_versioned(
                "test_version_mismatch",
                b"blob",
                BlobVersion::new(1)..=BlobVersion::new(1),
            )
            .await
            .unwrap();
        assert_eq!(blob_version, BlobVersion::new(1));
        blob.sync().await.unwrap();
        drop(blob);

        // Reopen with a range that includes version 1
        let (_, _, blob_version) = storage
            .open_versioned(
                "test_version_mismatch",
                b"blob",
                BlobVersion::new(0)..=BlobVersion::new(2),
            )
            .await
            .unwrap();
        assert_eq!(blob_version, BlobVersion::new(1));

        // Try to open with version range that excludes version 1
        let result = storage
            .open_versioned(
                "test_version_mismatch",
                b"blob",
                BlobVersion::new(2)..=BlobVersion::new(3),
            )
            .await;
        assert!(
            matches!(
                result,
                Err(crate::Error::BlobVersionMismatch { expected, found })
                if expected == (BlobVersion::new(2)..=BlobVersion::new(3)) && found == BlobVersion::new(1)
            ),
            "Expected BlobVersionMismatch error"
        );
    }

    /// Test aligned-layout blob creation, reopen, and resize through logical offsets.
    async fn test_aligned_layout<S>(storage: &S)
    where
        S: Storage,
    {
        // Create an aligned blob and write/read through logical offsets.
        let (blob, size, _) = storage
            .open_versioned(
                "test_aligned_layout",
                b"blob",
                BlobVersion::new(0)..=BlobVersion::new(0),
            )
            .await
            .unwrap();
        assert_eq!(size, 0);
        blob.write_at(0, b"hello world".to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        let read = blob
            .read_at(0, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read.as_ref(), b"hello world");
        drop(blob);

        // Reopen honors the recorded layout and logical size.
        let (blob, size, _) = storage
            .open_versioned(
                "test_aligned_layout",
                b"blob",
                BlobVersion::new(0)..=BlobVersion::new(0),
            )
            .await
            .unwrap();
        assert_eq!(size, 11);
        let read = blob
            .read_at(6, 5, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read.as_ref(), b"world");

        // Resize preserves logical semantics.
        blob.resize(5).await.unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        let (blob, size, _) = storage
            .open_versioned(
                "test_aligned_layout",
                b"blob",
                BlobVersion::new(0)..=BlobVersion::new(0),
            )
            .await
            .unwrap();
        assert_eq!(size, 5);
        let read = blob
            .read_at(0, 5, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        assert_eq!(read.as_ref(), b"hello");
        drop(blob);
    }

    /// Test that read_at with zero length returns an empty buffer.
    async fn test_read_zero_length<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_at_zero_len", b"blob")
            .await
            .unwrap();

        blob.write_at(0, b"hello", WriteOptions::default())
            .await
            .unwrap();

        // A zero-length read succeeds at, inside, and past the end of the blob, through every
        // read entry point, and keeps the layout of the caller's buffers.
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            for offset in [0, 5, 6, i64::MAX as u64] {
                assert!(blob.read_at(offset, 0, options).await.unwrap().is_empty());
                let bufs = [IoBufMut::zeroed(2), IoBufMut::zeroed(3)];
                let output = blob.read_at_buf(offset, 0, bufs, options).await.unwrap();
                assert!(output.is_empty());
                assert!(!output.is_single());
                assert_eq!(output.capacity(), 5);
            }

            let ranges = [(6, 0), (1, 2)];
            let streamed = crate::collect_reads(blob.read_many(&ranges, options), ranges.len())
                .await
                .unwrap();
            let started = blob.start_read_many(&ranges, options).await.await.unwrap();
            for buffers in [streamed, started] {
                let [empty, data]: [_; 2] = buffers.try_into().unwrap();
                assert!(empty.is_empty());
                assert_eq!(data.coalesce(), b"el");
            }
        }
    }

    /// The start must fit even for an empty read. A nonempty read must also end at an offset
    /// a blob can have, whether it starts past that limit or only crosses it.
    async fn test_read_offset_overflow<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_offset_overflow", b"blob")
            .await
            .unwrap();
        let last = i64::MAX as u64;
        let mut unexpected = Vec::new();
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            for (offset, len) in [(u64::MAX, 0), (last, 1), (last - 8192, 8193), (last - 1, 1)] {
                let ranges = [(offset, len)];
                let results = [
                    (
                        "read_at",
                        blob.read_at(offset, len, options).await.map(drop),
                    ),
                    (
                        "read_at_buf",
                        blob.read_at_buf(offset, len, IoBufMut::with_capacity(len), options)
                            .await
                            .map(drop),
                    ),
                    (
                        "read_many",
                        crate::collect_reads(blob.read_many(&ranges, options), ranges.len())
                            .await
                            .map(drop),
                    ),
                    (
                        "start_read_many",
                        blob.start_read_many(&ranges, options).await.await.map(drop),
                    ),
                ];
                for (entry, result) in results {
                    if !matches!(result, Err(crate::Error::OffsetOverflow)) {
                        unexpected.push((entry, options, offset, len, result));
                    }
                }
            }
        }
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }

    /// Test that read_at_buf returns the same buffer that was passed in (contract verification).
    async fn test_read_at_buf_returns_same_buffer<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_at_contract", b"blob")
            .await
            .unwrap();

        // Write test data
        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        // The contract holds under either cache policy.
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            // Test with single buffer: verify same buffer is returned
            let input_buf = IoBufMut::zeroed(11);
            let input_ptr = input_buf.as_ref().as_ptr();
            let output = blob.read_at_buf(0, 11, input_buf, options).await.unwrap();
            assert!(
                output.is_single(),
                "Single input should return single output"
            );
            let output_ptr = output.chunk().as_ptr();
            assert_eq!(
                input_ptr, output_ptr,
                "read_at must return the same buffer that was passed in"
            );
            assert_eq!(output.chunk(), b"hello world");

            // Test with multi-chunk buffers: verify same buffers are returned with correct data
            let buf1 = IoBufMut::zeroed(5);
            let buf2 = IoBufMut::zeroed(6);
            let ptr1 = buf1.as_ref().as_ptr();
            let ptr2 = buf2.as_ref().as_ptr();
            let input_bufs = IoBufsMut::from(vec![buf1, buf2]);
            assert!(!input_bufs.is_single(), "Should be multi-chunk");

            let mut output = blob.read_at_buf(0, 11, input_bufs, options).await.unwrap();
            assert!(
                !output.is_single(),
                "Multi-chunk input should return multi-chunk output"
            );

            // Verify the buffers are the same and contain correct data.
            assert_eq!(
                output.chunk().as_ptr(),
                ptr1,
                "First chunk must be the same buffer"
            );
            assert_eq!(output.chunk(), b"hello");
            output.advance(5);
            assert_eq!(
                output.chunk().as_ptr(),
                ptr2,
                "Second chunk must be the same buffer"
            );
            assert_eq!(output.chunk(), b" world");
            output.advance(6);
            assert_eq!(output.remaining(), 0);

            // when requested len only fills the first chunk, read_at_buf
            // should still preserve caller-provided multi-chunk layout.
            let buf1 = IoBufMut::zeroed(2);
            let buf2 = IoBufMut::zeroed(2);
            let ptr1 = buf1.as_ref().as_ptr();
            let input_bufs = IoBufsMut::from(vec![buf1, buf2]);
            assert!(!input_bufs.is_single(), "Should be multi-chunk");

            let output = blob.read_at_buf(0, 2, input_bufs, options).await.unwrap();
            assert!(
                !output.is_single(),
                "Multi-chunk input should remain multi-chunk when len only uses first chunk"
            );
            assert_eq!(
                output.chunk().as_ptr(),
                ptr1,
                "First chunk must be the same buffer"
            );
            assert_eq!(output.chunk(), b"he");
        }
    }

    /// Test that read_at_buf panics when buffer capacity < len.
    async fn test_read_at_buf_insufficient_capacity<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_at_buf_capacity", b"blob")
            .await
            .unwrap();

        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        // The contract holds under either cache policy.
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            // Single buffer with capacity 5, request 11 bytes
            let buf = IoBufMut::with_capacity(5);
            let result = std::panic::AssertUnwindSafe(blob.read_at_buf(0, 11, buf, options))
                .catch_unwind()
                .await;
            assert!(
                result.is_err(),
                "Expected panic for insufficient single buffer capacity"
            );

            // Chunked buffers with total capacity 8, request 11 bytes
            let bufs =
                IoBufsMut::from(vec![IoBufMut::with_capacity(4), IoBufMut::with_capacity(4)]);
            let result = std::panic::AssertUnwindSafe(blob.read_at_buf(0, 11, bufs, options))
                .catch_unwind()
                .await;
            assert!(
                result.is_err(),
                "Expected panic for insufficient multi-chunk buffer capacity"
            );
        }
    }

    /// Test that read_at_buf works when buffer capacity exceeds len.
    async fn test_read_at_buf_larger_capacity<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage
            .open("test_read_at_buf_large_cap", b"blob")
            .await
            .unwrap();

        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        // The contract holds under either cache policy.
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            // Buffer with capacity 64, request only 11 bytes
            let buf = IoBufMut::with_capacity(64);
            assert_eq!(buf.len(), 0, "with_capacity should start at len 0");
            let output = blob.read_at_buf(0, 11, buf, options).await.unwrap();
            assert_eq!(output.len(), 11);
            assert_eq!(output.coalesce(), b"hello world");

            // Buffer with capacity 64, request only 5 bytes (partial read)
            let buf = IoBufMut::with_capacity(64);
            let output = blob.read_at_buf(0, 5, buf, options).await.unwrap();
            assert_eq!(output.len(), 5);
            assert_eq!(output.coalesce(), b"hello");
        }
    }

    /// Test that read options do not change functional read behavior.
    async fn test_read_options<S>(storage: &S)
    where
        S: Storage,
    {
        let (blob, _) = storage.open("test_read_options", b"blob").await.unwrap();
        blob.write_at(0, b"hello world", WriteOptions::default())
            .await
            .unwrap();

        // Exact reads must return the same bytes under either cache policy.
        let default = blob
            .read_at(0, 11, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        let uncached = blob
            .read_at(0, 11, ReadOptions::DONT_CACHE)
            .await
            .unwrap()
            .coalesce();
        assert_eq!(default.as_ref(), uncached.as_ref());

        // Zero-length and past-EOF behavior is policy-independent.
        let default = blob.read_at(0, 0, ReadOptions::default()).await.unwrap();
        let uncached = blob.read_at(0, 0, ReadOptions::DONT_CACHE).await.unwrap();
        assert_eq!(default.len(), 0);
        assert_eq!(uncached.len(), 0);

        assert!(blob.read_at(0, 12, ReadOptions::default()).await.is_err());
        assert!(blob.read_at(0, 12, ReadOptions::DONT_CACHE).await.is_err());

        // Vectored destinations preserve their shape and content under either policy.
        for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
            let bufs =
                IoBufsMut::from(vec![IoBufMut::with_capacity(5), IoBufMut::with_capacity(6)]);
            let output = blob.read_at_buf(0, 11, bufs, options).await.unwrap();
            assert!(!output.is_single());
            assert_eq!(output.coalesce(), b"hello world");
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_header_io_errors_preserve_code() {
        let dir =
            std::env::temp_dir().join(format!("commonware_header_io_err_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blob");
        std::fs::write(&path, b"payload").unwrap();

        let layouts = crate::DEFAULT_BLOB_LAYOUT..=crate::DEFAULT_BLOB_LAYOUT;
        let versions = crate::DEFAULT_BLOB_VERSION..=crate::DEFAULT_BLOB_VERSION;

        // Reading a header from a write-only descriptor preserves EBADF.
        let mut write_only = std::fs::File::options().write(true).open(&path).unwrap();
        let err =
            super::resolve_header(&mut write_only, 7, &layouts, &versions, "p", b"b").unwrap_err();
        assert!(
            matches!(&err, crate::Error::Io(io_err) if io_err.raw_os_error() == Some(libc::EBADF)),
            "expected Io(EBADF), got {err:?}"
        );

        // Creating a header on a read-only descriptor fails at set_len with BlobResizeFailed.
        let mut read_only = std::fs::File::options().read(true).open(&path).unwrap();
        let pending = Arc::new(super::Pending::default());
        let (generation, _, _) = pending.admit("p", b"b", false).unwrap();
        let err =
            super::create_header(&mut read_only, &layouts, &versions, &generation).unwrap_err();
        assert!(
            matches!(
                &err,
                crate::Error::BlobResizeFailed(_, _, io_err)
                    if io_err.raw_os_error() == Some(libc::EBADF)
                        || io_err.raw_os_error() == Some(libc::EINVAL)
            ),
            "expected BlobResizeFailed(EBADF/EINVAL), got {err:?}"
        );

        // Writing a header to a memfd sealed against growth passes set_len and preserves EPERM.
        #[cfg(target_os = "linux")]
        {
            let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
            // SAFETY: The name is a valid C string, and the call creates a new descriptor that
            // nothing else owns.
            let fd = unsafe { libc::memfd_create(c"commonware_header_io_err".as_ptr(), flags) };
            assert!(fd >= 0, "{}", std::io::Error::last_os_error());
            // SAFETY: `fd` is a new descriptor that nothing else owns.
            let mut sealed = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
            // SAFETY: `fd` is the open memfd that `sealed` owns, and it allows sealing.
            let seal = unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_GROW) };
            assert_eq!(seal, 0, "{}", std::io::Error::last_os_error());

            let err =
                super::create_header(&mut sealed, &layouts, &versions, &generation).unwrap_err();
            assert!(
                matches!(&err, crate::Error::Io(e) if e.raw_os_error() == Some(libc::EPERM)),
                "expected Io(EPERM), got {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
