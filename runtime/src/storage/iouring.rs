//! This module provides an io_uring-based implementation of the [crate::Storage] trait, offering
//! fast, high-throughput file operations on Linux systems.
//!
//! ## Architecture
//!
//! Reads, writes, syncs, and resizes register requests with the worker polling the operation,
//! except that a blocking worker has no ring and hands them to the runtime's blocking I/O worker. A
//! request stays on the worker whose ring performs it. That worker forwards completion through a
//! channel when the operation is polled on another thread, and the blocking I/O worker always does.
//! Storage and blob handles retain no ring identity and can move between workers. Moving a future
//! does not keep its original worker alive. A registered read first observed after its worker
//! finishes cleanup returns [crate::Error::Closed]. Empty reads and writes bypass the ring.
//!
//! The [storage pool](pool) runs synchronous filesystem calls. Opens, scans, and removals
//! take turns in submission order within each partition. The job owns the turn, so the
//! caller can stop polling without delaying later jobs. A reopen releases its turn before
//! waiting for the previous open's requests or flushing any writes they left unsynced.
//!
//! The kernel runs every resize on an io-wq thread. A later operation on the same open can
//! complete before a pending resize. On XFS, for example, a write issued while a truncation is
//! pending, or after its future was dropped, lands first and is then truncated.
//!
//! Registered requests retain the open they were issued through, with its file, directory hold, and
//! durability debt. Dropping a caller never releases them while the kernel can still access the
//! file. Registered writes, syncs, and resizes finish their logical work after caller cancellation,
//! including requests still queued for staging capacity or another durability operation on the same
//! open.
//!
//! Dropping the last reference records what the open left unflushed, and the next open of the
//! blob establishes that durability before it returns. The storage pool retains the directory
//! hold until the buffered descriptor and any direct descriptor have closed.
//!
//! ## Durable Writes
//!
//! A nonempty [crate::WriteOptions::SYNC] write issues plain writes until all of its bytes are
//! written, then one data sync of the whole file. A failure of either phase poisons the open, since
//! either may have consumed the kernel's writeback error. A filesystem syncs within a write on a
//! synchronous file or mount, so a failed write may be the only report of lost data. A failed write
//! reports the kernel's error as [crate::Error::Io], or [crate::Error::WriteFailed] when the kernel
//! gave none, and a failed sync reports [crate::Error::BlobSyncFailed]. Later durability requests
//! and opens report the retained kernel error of either phase as [crate::Error::BlobSyncFailed].
//! The sync also makes the writes completed before the request durable and the open credits them,
//! but callers must not rely on that coverage, since `SYNC` is not a barrier for earlier writes.
//!
//! ## Uncached Reads
//!
//! Reads with [crate::ReadOptions::DONT_CACHE] use direct I/O where they can, and other reads are
//! buffered. The first uncached read of a nonempty range asks the storage pool to open a second,
//! read-only `O_DIRECT` descriptor on the same file. Concurrent readers share the attempt. On
//! success, the open keeps the descriptor until it is dropped. The worker that resumes the read
//! registers it. A batch registers all of its reads together before [crate::Blob::read_many]
//! yields a result or [crate::Blob::start_read_many] returns its handle.
//!
//! A direct read covers its range's superset aligned to 4096 bytes in an exact-size aligned
//! buffer. [crate::Blob::read_at], [crate::Blob::read_many] and [crate::Blob::start_read_many]
//! hand out only the requested bytes of that buffer, so retaining them retains the whole buffer.
//! [crate::Blob::read_at_buf] copies the requested bytes into the caller's buffers.
//!
//! On filesystems that serve `O_DIRECT` natively, such as XFS and ext4, a direct read neither
//! uses nor evicts the OS page cache, so it reads cached data from the device again. It first
//! waits for dirty data in its superset to be written back, and the kernel may retry it on an
//! io-wq worker, for example while the range has dirty pages or a buffered write to the file is
//! in progress. Some filesystems accept `O_DIRECT` but serve these reads from memory or through
//! buffered I/O internally.
//!
//! An uncached read is buffered, with the `RWF_DONTCACHE` hint, when its superset is not
//! representable, when the kernel rejects its direct read, or when the direct read reads nothing or
//! ends short of the range at an unaligned length. Once the filesystem rejects `O_DIRECT` for an
//! open, every uncached read of that open is buffered. Other failures, such as a permission change
//! or the descriptor limit, let a later read retry the open. After storage shutdown, a blob without
//! a direct descriptor uses buffered reads on another runner.
//!
//! ## Memory Safety
//!
//! Buffers and file descriptors are owned by the active request state machine inside the io_uring
//! loop, ensuring that the memory location is valid for the duration of the operation.
//!
//! ## Linux Only
//!
//! This implementation is only available on Linux systems that support io_uring.
//! It requires Linux kernel 7.0 or newer. See [crate::iouring] for details.

use super::{
    Generation, Layout, Pending, Unlinked, create_header, hold::Hold, resolve_header, sync_dir,
};
use crate::{
    BlobVersion, Buf, Error, Handle, IoBufMut, IoBufs, IoBufsMut, ReadOptions, Removal,
    WriteOptions,
    iouring::{
        engine::request::{
            Cache, ReadAtRequest, Request, RequestOutput, ResizeRequest, SyncRequest,
            WriteAtRequest, WriteIntent,
        },
        operation::{self, Operation},
    },
};
use commonware_formatting::{from_hex, hex};
use commonware_utils::{NonZeroDuration, Widen, channel::oneshot};
use futures::{
    FutureExt as _, Stream, StreamExt as _,
    stream::{self, FuturesUnordered},
};
use open::{Files, Shared};
use pool::{Pool, Reclaim};
use std::{
    fs::{self, File},
    future::Future,
    io::{Error as IoError, ErrorKind},
    num::NonZeroU32,
    ops::RangeInclusive,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

pub(crate) mod open;
mod pool;

/// Small files usually take less time to close than to hand to another
/// worker. Use the length already observed when checking the link count.
const MIN_HANDOFF_BYTES: u64 = 1024 * 1024;

/// Configuration for a [Storage].
#[derive(Clone, Debug)]
pub struct Config {
    /// Where to store blobs.
    pub storage_directory: PathBuf,
    /// Blob layouts accepted by storage.
    pub blob_layouts: RangeInclusive<Layout>,
    /// Bound filesystem concurrency independently of user tasks.
    pub max_threads: NonZeroU32,
    /// Retire surplus workers after this long without work.
    pub keep_alive: NonZeroDuration,
}

/// Filesystem storage with one logical open per blob. Each ring request executes on the worker
/// that registers it, or on the blocking I/O worker when a blocking worker registers it.
///
/// Opens, scans, and removals submit on first poll. They run in submission order within
/// a partition and can run concurrently across partitions. A submitted removal runs
/// even if its caller drops the future before the job starts.
///
/// A batch reserves every partition it names before returning its [Removal].
/// No worker waits for a turn. Shutdown can abandon a pending dependency
/// with [Error::Closed], but drains batches waiting only for their turns.
/// Long batches can overlap large file closes with later directory syncs.
/// Each batch retains at most 16 unlinked files across all its workers.
///
/// A removal that keeps a file open across unlink releases its turn and reports the durable result
/// before closing that file. The same worker performs the close, outside the limit on queued
/// closes. Reclamation can therefore keep workers busy after callers return. The directory hold and
/// shutdown drain cover that work.
///
/// After delivering an open and releasing the directory turn, a worker can help drain a
/// backlog by closing one file. On descriptor exhaustion it can also run a queued close or
/// wait for an in-progress close during its turn. Retries are bounded because another
/// caller can take the released descriptor.
///
/// Errors from a durability barrier during content sync, or from the filesystem write of a
/// [crate::WriteOptions::SYNC] request, remain errors on later opens through this instance until
/// the blob is removed or recreated. Creation failures are retained only when the header is
/// complete.
#[derive(Clone)]
pub struct Storage {
    /// Thread pool for synchronous filesystem calls. Its workers can make progress
    /// even when every blocking task is waiting on storage. Open blobs retain the
    /// pool so it can close their files after the runner exits.
    pool: Arc<Pool>,
    /// Root directory containing blob partitions.
    storage_directory: Arc<PathBuf>,
    /// Accepted on-disk layouts and creation policy.
    blob_layouts: RangeInclusive<Layout>,
    /// Directory exclusion also retained by opened files and registered requests.
    hold: Arc<Hold>,
    /// The live open of each blob and the debt its dropped handles left behind.
    pending: Arc<Pending>,
}

/// Files to reclaim on the current worker once the next directory job can start.
#[derive(Default)]
struct Cleanup {
    /// Files retained across unlink, including when the directory sync fails.
    unlinked: Unlinked,
    /// A successful open can take one outstanding close from the pool.
    reclaim: Option<Reclaim<Files>>,
}

/// Retry a descriptor allocation on the current worker after making room
/// for it. The operation must be safe to repeat after partial progress and
/// report sync failures separately.
fn retry_on_fd_exhaustion<T>(
    pool: &Pool,
    mut operation: impl FnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    let mut remaining = usize::MAX;
    loop {
        match operation() {
            Err(Error::Io(error) | Error::BlobOpenFailed(_, _, error))
                if remaining != 0
                    && matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
            {
                // Each outstanding close allows one retry. New arrivals cannot
                // extend the budget. Retry once even if the last close finished
                // between the failed syscall and checking the queue.
                remaining = remaining.min(pool.close_one()).saturating_sub(1);
            }
            result => return result,
        }
    }
}

impl super::PartitionDirs for Pool {
    fn open_for_removal(
        &self,
        path: &Path,
        partition: &str,
        name: &[u8],
        unlinked: &Unlinked,
    ) -> Result<File, Error> {
        // Only look for a close elsewhere in the pool once this batch
        // has no descriptors of its own to give up.
        let open = || super::open_partition_dir(path, partition, name);
        if unlinked.is_empty() {
            retry_on_fd_exhaustion(self, open)
        } else {
            open()
        }
    }
}

impl Storage {
    /// Create storage and acquire its directory hold.
    pub(crate) fn new(cfg: Config) -> Self {
        let Config {
            storage_directory,
            blob_layouts,
            max_threads,
            keep_alive,
        } = cfg;

        // A previous runner may still own the directory. Start the resident
        // only after acquiring the hold.
        let hold = Hold::acquire(&storage_directory).unwrap_or_else(|e| {
            panic!(
                "failed to acquire storage directory hold ({}): {e}",
                storage_directory.display()
            )
        });

        Self {
            pool: Pool::start(max_threads.get() as usize, keep_alive.get()),
            storage_directory: Arc::new(storage_directory),
            blob_layouts,
            hold,
            pending: Arc::new(Pending::default()),
        }
    }

    /// Finish accepted filesystem work after the runner has drained its rings.
    pub(crate) fn shutdown(&self) {
        self.pool.shutdown();
    }

    /// Run a directory operation in submission order within its partition
    /// and return its result. Once admitted, the job finishes even if the
    /// caller cancels.
    async fn dispatch<T: Send + 'static>(
        &self,
        partition: &str,
        work: impl FnOnce(&Self, &str, &mut Cleanup) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let storage = self.clone();
        let (send, receive) = oneshot::channel();
        self.pool.submit_ordered(partition, move |turn| {
            let mut cleanup = Cleanup::default();
            let result = catch_unwind(AssertUnwindSafe(|| {
                work(&storage, turn.partition(), &mut cleanup)
            }));

            // Register the close before the next job can run out of
            // descriptors. Release the turn before waking the caller.
            if let Some(close) = storage.pool.track_close(cleanup.unlinked) {
                turn.release();
                let _ = send.send(result);

                #[cfg(test)]
                storage.pending.before_close();

                // The storage clone retains the directory hold through close.
                drop(close);
                return;
            }

            // Send before releasing the turn. If the caller cancelled, the
            // failed send drops the blob here so a retry can open the name.
            let _ = send.send(result);

            if let Some(close) = cleanup.reclaim {
                turn.release();
                drop(close);
            }
        })?;

        match receive.await.map_err(|_| Error::Closed)? {
            Ok(result) => result,
            Err(panic) => resume_unwind(panic),
        }
    }

    /// Reserve the batch's partitions and return its removal ticket.
    /// If `after` is still pending, the runner must also drive the returned
    /// future to submit the removals or propagate the dependency's error.
    pub(crate) fn dispatch_removals(
        &self,
        removals: Vec<(String, Vec<u8>)>,
        after: Option<Removal>,
    ) -> (
        Removal,
        Option<impl Future<Output = ()> + Send + 'static + use<>>,
    ) {
        if let Err(error) = super::validate_removals(&removals) {
            return (Removal::ready(Err(error)), None);
        }

        // An empty batch is a barrier for its dependency alone.
        if removals.is_empty() {
            return (after.unwrap_or_else(|| Removal::ready(Ok(()))), None);
        }

        // Reserve every partition before returning the ticket.
        let reservation = match self.pool.reserve_removals(&removals) {
            Ok(reservation) => reservation,
            Err(error) => return (Removal::ready(Err(error)), None),
        };

        let (send, receive) = oneshot::channel();
        let result = Removal::submitted(async move { receive.await.unwrap_or(Err(Error::Closed)) });
        let storage = self.clone();

        // A failed dependency releases even the positions still queued
        // behind other operations, without submitting a filesystem job.
        let submit = move |dependency| {
            if let Err(error) = dependency {
                drop(reservation);
                let _ = send.send(Err(error));
                return;
            }

            // The pool runs this job once every partition belongs to the batch.
            reservation.submit(move |reservation| {
                let mut unlinked = Unlinked::default();
                let outcome = storage.remove_batch(&mut unlinked, &removals);

                // Retained files cannot release descriptors until the batch
                // is done with all of its own directory opens.
                let close = storage.pool.track_close(unlinked);

                // Sending can wake a caller that needs one of these partitions.
                drop(reservation);
                let _ = send.send(outcome);

                #[cfg(test)]
                if close.is_some() {
                    storage.pending.before_close();
                }

                // Keep the storage hold until the retained files have closed.
                drop(close);
            });
        };

        // A finished dependency must not leave a ready batch waiting
        // for a runtime poll that shutdown can discard.
        match after {
            None => submit(Ok(())),
            Some(after) => match after.peek() {
                Some(outcome) => submit(outcome),
                None => return (result, Some(async move { submit(after.await) })),
            },
        }

        (result, None)
    }

    /// Remove blobs in order. In long batches, overlap large file
    /// closes with subsequent directory syncs.
    fn remove_batch(
        &self,
        unlinked: &mut Unlinked,
        removals: &[(String, Vec<u8>)],
    ) -> Result<(), Error> {
        let pool = self.pool.as_ref();

        // A batch just above the limit has little work to overlap with a
        // close. Keep it on one worker until there are two full windows.
        if removals.len() < 2 * Unlinked::LIMIT {
            return unlinked.remove_many(pool, &self.pending, &self.storage_directory, removals);
        }

        // Only this worker hands off files. Other workers can only reduce
        // the count, so the value read before each open is an upper bound.
        let outstanding = Arc::new(AtomicUsize::new(0));
        for (index, (partition, name)) in removals.iter().enumerate() {
            unlinked.make_room(outstanding.load(Ordering::Relaxed));
            unlinked.remove(
                pool,
                &self.pending,
                &self.storage_directory,
                partition,
                name,
            )?;

            if index + 1 < removals.len() {
                unlinked.handoff(MIN_HANDOFF_BYTES, |file| {
                    pool.try_close_unlinked(file, &self.hold, &outstanding)
                });
            }
        }

        Ok(())
    }

    /// Remove a blob or a partition and make the removal durable. The caller holds the
    /// directory turn. A removed blob is left open in `unlinked` on success and on a failed
    /// directory sync, so the caller decides where it is closed.
    fn remove_entry(
        &self,
        partition: &str,
        name: Option<&[u8]>,
        unlinked: &mut Unlinked,
    ) -> Result<(), Error> {
        if let Some(name) = name {
            return unlinked.remove(
                self.pool.as_ref(),
                &self.pending,
                &self.storage_directory,
                partition,
                name,
            );
        }

        let path = self.storage_directory.join(partition);

        // Opening the partition can exhaust descriptors before the first unlink.
        // If traversal later needs another descriptor, the turn still excludes
        // new entries, so a retry removes only the remaining contents.
        retry_on_fd_exhaustion(&self.pool, || {
            fs::remove_dir_all(&path).map_err(|error| match error.kind() {
                ErrorKind::NotFound => Error::PartitionMissing(partition.into()),
                _ => Error::Io(error.into()),
            })
        })?;

        // Retire the removed names before the directory sync makes the removal durable.
        self.pending.forget(partition, None);
        retry_on_fd_exhaustion(&self.pool, || sync_dir(&self.storage_directory))
    }
}

impl crate::Storage for Storage {
    type Blob = Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Blob, u64, BlobVersion), Error> {
        super::validate_names(partition, Some(name))?;

        // The job can outlive the borrowed arguments if the caller cancels.
        let name = name.to_vec();

        let (blob, mut logical_len, blob_version, wait, owed) = self
            .dispatch(partition, move |storage, partition, cleanup| {
                let name = name.as_slice();

                let path = storage.storage_directory.join(partition).join(hex(name));
                let parent = path
                    .parent()
                    .ok_or_else(|| Error::PartitionMissing(partition.into()))?;

                // Skip the directory check on the common successful path.
                let open = || {
                    fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(&path)
                };

                let mut file = retry_on_fd_exhaustion(&storage.pool, || {
                    match open() {
                        Err(error) => {
                            // A path error can originate in either the partition or
                            // the blob. Check the parent before classifying it, but
                            // only retry an open that could have missed the directory.
                            fs::create_dir_all(parent)
                                .map_err(|_| Error::PartitionCreationFailed(partition.into()))?;
                            if error.kind() == ErrorKind::NotFound {
                                open()
                            } else {
                                Err(error)
                            }
                        }
                        Ok(file) => Ok(file),
                    }
                    .map_err(|error| {
                        Error::BlobOpenFailed(partition.into(), hex(name), error.into())
                    })
                })?;

                let raw_len = file.metadata()?.len();

                // Handle the header. Existing blobs have their header read. New blobs and blobs left
                // torn by an interrupted creation get a fresh header written.
                let existing = resolve_header(
                    &mut file,
                    raw_len,
                    &storage.blob_layouts,
                    &versions,
                    partition,
                    name,
                )?;

                // Claim the name for this open. A fresh header starts a new incarnation.
                let (generation, wait, owed) =
                    storage.pending.admit(partition, name, existing.is_some())?;

                // Existing headers retain their layout. New headers become visible only after
                // their namespace entries are durable.
                let (mut logical_len, blob_version, data_offset) = match existing {
                    Some(resolved) => resolved,
                    None => {
                        // Sync the directories before writing the header so a parseable header
                        // always implies durable directory entries (an open that parses a header
                        // never re-runs these). The storage directory is synced unconditionally:
                        // the partition directory existing in the namespace does not imply its
                        // entry is durable.
                        retry_on_fd_exhaustion(&storage.pool, || sync_dir(parent))?;
                        retry_on_fd_exhaustion(&storage.pool, || {
                            sync_dir(&storage.storage_directory)
                        })?;

                        // Retain a creation failure until the blob is removed or recreated.
                        create_header(&mut file, &storage.blob_layouts, &versions, &generation)
                            .inspect_err(|error| storage.pending.fail(&generation, error.clone()))?
                    }
                };

                // With no predecessor work or debt, the captured file's length is final. Otherwise,
                // it is read below once outstanding work settles and any debt is flushed.
                if !owed {
                    logical_len = file
                        .metadata()?
                        .len()
                        .checked_sub(data_offset)
                        .ok_or(Error::BlobInsufficientLength)?;
                }

                // Leave any deferred close for dispatch to run after it
                // delivers the blob and releases the directory turn.
                let (shared, reclaim) = Shared::open(
                    file,
                    storage.hold.clone(),
                    &generation,
                    storage.pool.clone(),
                );
                cleanup.reclaim = reclaim;

                let blob = Blob {
                    shared,
                    generation,
                    data_offset,
                };
                Ok((blob, logical_len, blob_version, wait, owed))
            })
            .await?;

        // An outstanding request may need this worker to make progress.
        // Wait without holding a directory turn or a filesystem thread.
        if owed {
            Pending::wait(wait).await?;
            logical_len = blob.complete().await?;
        }

        Ok((blob, logical_len, blob_version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        super::validate_names(partition, name)?;

        let name = name.map(<[u8]>::to_vec);

        // Keep unlink and the directory sync in the same turn. Transfer any
        // retained descriptor to the worker even on a failed sync.
        self.dispatch(partition, move |storage, partition, cleanup| {
            storage.remove_entry(partition, name.as_deref(), &mut cleanup.unlinked)
        })
        .await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        super::validate_names(partition, None)?;

        // The directory iterator stays on the filesystem worker for the entire scan.
        self.dispatch(partition, |storage, partition, _| {
            let path = storage.storage_directory.join(partition);

            // Distinguish missing partitions from other filesystem failures.
            let entries = retry_on_fd_exhaustion(&storage.pool, || {
                fs::read_dir(&path).map_err(|error| match error.kind() {
                    ErrorKind::NotFound => Error::PartitionMissing(partition.into()),
                    _ => error.into(),
                })
            })?;

            let mut blobs = Vec::new();
            for entry in entries {
                let entry = entry?;
                let file_type = entry.file_type()?;

                if !file_type.is_file() {
                    return Err(Error::PartitionCorrupt(partition.into()));
                }

                if let Some(name) = entry.file_name().to_str() {
                    // The general decoder also accepts uppercase digits, prefixes
                    // and whitespace. Only the canonical spelling is a blob name.
                    let decoded =
                        from_hex(name).ok_or_else(|| Error::PartitionCorrupt(partition.into()))?;
                    if hex(&decoded) != name {
                        return Err(Error::PartitionCorrupt(partition.into()));
                    }

                    blobs.push(decoded);
                }
            }

            Ok(blobs)
        })
        .await
    }
}

/// An open blob whose file retains the storage directory hold.
pub struct Blob {
    /// File state retained by issued requests.
    shared: Arc<Shared>,
    /// The logical open's namespace identity.
    generation: Arc<Generation>,
    /// Physical offset where logical offset 0 begins (the size of the header region).
    data_offset: u64,
}

impl Drop for Blob {
    fn drop(&mut self) {
        // Register settlement before releasing the file and namespace identity.
        if let Some(sender) = self.generation.release() {
            self.shared.set_promise(sender);
        }
    }
}

impl Blob {
    /// Establish what the settled predecessor left unflushed, then read the captured file's
    /// length. A failed flush is retained until the name is removed or recreated.
    async fn complete(&self) -> Result<u64, Error> {
        // Keep the file and settlement alive if the caller disappears, but
        // allow another open to claim the name and await that settlement.
        let shared = self.shared.clone();
        let identity = Arc::downgrade(&self.generation);
        let offset = self.data_offset;

        // A predecessor can change the length. Only trust metadata from
        // the captured file after its outstanding mutations are durable.
        self.shared
            .pool()
            .submit_and_wait(move || {
                shared.settle_predecessor(&identity)?;

                shared
                    .metadata()?
                    .len()
                    .checked_sub(offset)
                    .ok_or(Error::BlobInsufficientLength)
            })
            .await
    }

    /// Build the ring barrier that covers this open's mutations, returning `None` when clean.
    /// An open with a retained failure rejects every later durability claim.
    fn barrier(&self) -> Result<Option<SyncRequest>, Error> {
        if !self.shared.needs_sync()? {
            return Ok(None);
        }

        Ok(Some(SyncRequest::new(self.shared.clone())))
    }

    /// Prepare a contiguous read destination, retaining chunked input for copy-back.
    ///
    /// Keep preparation synchronous so its moved-from buffer collection does not
    /// occupy space in the suspended read future. The caller must fill `len`
    /// bytes before exposing the destination's contents.
    fn read_buffers(mut bufs: IoBufsMut, len: usize) -> (IoBufMut, Option<IoBufsMut>) {
        // SAFETY: The read loop fills `len` bytes before returning the buffers.
        unsafe { bufs.set_len(len) };

        if bufs.is_single() {
            (bufs.coalesce(), None)
        } else {
            // Preserve the caller's chunk layout by reading into a temporary.
            let mut buf = IoBufMut::with_capacity(len);
            // SAFETY: The read loop fills `len` bytes before copying them back.
            unsafe { buf.set_len(len) };
            (buf, Some(bufs))
        }
    }

    /// Map the logical range of `len` bytes at `offset` to its physical offset.
    ///
    /// Fails with [Error::OffsetOverflow] when [super::read_offset] rejects the range. A
    /// representable end keeps every partial read below `u64::MAX`, so no read reaches the
    /// current-position sentinel.
    fn physical_offset(&self, offset: u64, len: usize) -> Result<u64, Error> {
        super::read_offset(self.data_offset, offset, len).ok_or(Error::OffsetOverflow)
    }

    /// Map the logical `ranges` of a batch to physical ranges.
    ///
    /// Fails if [Self::physical_offset] rejects any range.
    fn physical_ranges(&self, ranges: &[(u64, usize)]) -> Result<Vec<(u64, usize)>, Error> {
        ranges
            .iter()
            .map(|&(offset, len)| Ok((self.physical_offset(offset, len)?, len)))
            .collect()
    }

    /// Open the direct descriptor on first use for a nonempty uncached read.
    ///
    /// Returns whether this read can use the descriptor. Filesystem rejection or any other failure
    /// to open the descriptor selects buffered I/O for this read.
    async fn prepare_direct_read(&self, options: ReadOptions, reads_bytes: bool) -> bool {
        reads_bytes
            && options.contains(ReadOptions::DONT_CACHE)
            && self.shared.prepare_direct().await
    }

    /// Register a read of the `len` bytes at physical `offset` on the current worker.
    ///
    /// An empty range succeeds without a request, because a read of no bytes completes with 0 and a
    /// read reports 0 as the end of the blob. When `direct` is set, a range with a representable
    /// aligned superset uses the open's direct descriptor. Other ranges use a buffered read into a
    /// new buffer, with the `RWF_DONTCACHE` hint when uncached and while the open supports it.
    fn register(&self, direct: bool, offset: u64, len: usize, options: ReadOptions) -> RangeRead {
        if len == 0 {
            return RangeRead::Ready(Some(Ok(IoBufsMut::default())));
        }

        let request = direct
            .then(|| ReadAtRequest::direct(self.shared.clone(), offset, len))
            .flatten()
            .unwrap_or_else(|| {
                let (buf, _) = Self::read_buffers(IoBufMut::with_capacity(len).into(), len);
                let cache = if options.contains(ReadOptions::DONT_CACHE) {
                    Cache::Disabled
                } else {
                    Cache::Enabled
                };
                ReadAtRequest::new(self.shared.clone(), offset, buf, cache)
            });
        RangeRead::Pending(Operation::register(Request::ReadAt(request)))
    }

    /// Register a read of every physical range of a batch on the current worker, returning the
    /// reads in range order.
    ///
    /// Every read is registered before this returns, so none waits for its handle to be polled.
    async fn register_all(&self, ranges: &[(u64, usize)], options: ReadOptions) -> Vec<RangeRead> {
        // An uncached batch opens the direct descriptor at most once, and only when it has a
        // range to read.
        let direct = self
            .prepare_direct_read(options, ranges.iter().any(|&(_, len)| len > 0))
            .await;
        ranges
            .iter()
            .map(|&(offset, len)| self.register(direct, offset, len, options))
            .collect()
    }
}

/// The read of one range, either registered or resolved without a request.
enum RangeRead {
    /// A result known at registration, taken by the first poll.
    Ready(Option<Result<IoBufsMut, Error>>),
    /// A registered read.
    Pending(Operation),
}

impl Future for RangeRead {
    type Output = Result<IoBufsMut, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Ready(result) => {
                Poll::Ready(result.take().expect("a completed read must not be polled"))
            }
            Self::Pending(operation) => operation.poll_unpin(cx).map(|output| {
                let RequestOutput::ReadAt(result) = output? else {
                    unreachable!("read request returned another output kind");
                };
                result.map(Into::into).map_err(|(_, error)| error)
            }),
        }
    }
}

impl crate::Blob for Blob {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        // The registered read's own buffer is returned, so an uncached direct read hands out its
        // aligned buffer narrowed to the range without a copy.
        let offset = self.physical_offset(offset, len)?;
        let direct = self.prepare_direct_read(options, len > 0).await;
        self.register(direct, offset, len, options).await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let mut bufs = bufs.into();
        // SAFETY: The buffers are returned only once the read, or a copy of its result, has
        // filled all `len` bytes.
        unsafe { bufs.set_len(len) };

        let offset = self.physical_offset(offset, len)?;

        // Zero-length reads succeed trivially without submitting to the ring.
        if len == 0 {
            return Ok(bufs);
        }

        // An uncached read reads its aligned superset directly when it can and copies the range
        // into the caller's buffers. Any other read fills the caller's buffers through the open's
        // file, with the RWF_DONTCACHE hint when uncached.
        let direct = self
            .prepare_direct_read(options, true)
            .await
            .then(|| ReadAtRequest::direct(self.shared.clone(), offset, len))
            .flatten();
        let (request, original_bufs) = match direct {
            Some(request) => (request, Some(bufs)),
            None => {
                let (io_buf, original_bufs) = Self::read_buffers(bufs, len);
                let cache = if options.contains(ReadOptions::DONT_CACHE) {
                    Cache::Disabled
                } else {
                    Cache::Enabled
                };
                let request = ReadAtRequest::new(self.shared.clone(), offset, io_buf, cache);
                (request, original_bufs)
            }
        };

        let output = Operation::register(Request::ReadAt(request)).await?;
        let RequestOutput::ReadAt(result) = output else {
            unreachable!("read request returned another output kind");
        };
        let io_buf = result.map_err(|(_, error)| error)?;

        match original_bufs {
            None => Ok(io_buf.into()),
            Some(mut bufs) => {
                bufs.copy_from_slice(io_buf.as_ref());
                Ok(bufs)
            }
        }
    }

    fn read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> impl Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
        // Every range is checked before any read is registered, so a bad range leaves none
        // behind and the stream yields only its error.
        let ranges = self.physical_ranges(ranges);

        // Constructing the stream needs no worker. Register all ranges on the
        // worker that observes the descriptor decision.
        stream::once(async move {
            match ranges {
                Ok(ranges) => self.register_all(&ranges, options).await,
                Err(error) => vec![RangeRead::Ready(Some(Err(error)))],
            }
            .into_iter()
            .enumerate()
            .map(|(index, read)| read.map(move |result| result.map(|bufs| (index, bufs))))
            .collect::<FuturesUnordered<_>>()
        })
        .flatten()
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        // Every range is checked before any read is registered, so a bad range leaves none
        // behind.
        let ranges = match self.physical_ranges(ranges) {
            Ok(ranges) => ranges,
            Err(error) => return Handle::ready(Err(error)),
        };

        // Every read is registered before the handle is returned.
        crate::join_reads(self.register_all(&ranges, options).await)
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        let bufs = bufs.into();

        // Reject a start a file cannot represent, even for an empty write.
        let offset = offset
            .checked_add(self.data_offset)
            .filter(|start| *start <= i64::MAX as u64)
            .ok_or(Error::OffsetOverflow)?;

        if !bufs.has_remaining() {
            return Ok(());
        }

        // Validate the signed file extent before mutation accounting or ring registration.
        // Each submission after partial progress then avoids the current-position sentinel.
        offset
            .checked_add(Widen::widen(bufs.len()))
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or(Error::OffsetOverflow)?;

        let cache = if options.contains(WriteOptions::DONT_CACHE) {
            Cache::Disabled
        } else {
            Cache::Enabled
        };

        let sync = options.contains(WriteOptions::SYNC);
        if sync && let Some(error) = self.shared.retained_failure() {
            return Err(error);
        }
        let intent = if sync {
            WriteIntent::Durable
        } else {
            WriteIntent::Plain
        };

        // A plain write records its mutation before submission. The ring settles the debt at
        // completion, and credits a successful sync while the request holds the open's durability
        // permit, so a caller that stops waiting changes nothing.
        if !sync {
            self.shared.record_mutation();
        }
        match Operation::register(Request::WriteAt(WriteAtRequest::new(
            self.shared.clone(),
            offset,
            bufs.into(),
            intent,
            cache,
        )))
        .await
        {
            Ok(RequestOutput::WriteAt(result)) => result,
            Ok(_) => unreachable!("write request returned another output kind"),
            Err(_) => Err(Error::WriteFailed),
        }
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        // Validate the signed file length before mutation accounting or ring registration.
        let len = len
            .checked_add(self.data_offset)
            .filter(|len| *len <= i64::MAX as u64)
            .ok_or(Error::OffsetOverflow)?;

        // Record the mutation before submission. The ring settles it at completion, including
        // when this future is dropped, so a caller that stops waiting changes nothing.
        self.shared.record_mutation();
        let result = Operation::register(Request::Resize(ResizeRequest::new(
            self.shared.clone(),
            len,
        )))
        .await
        .and_then(|output| {
            let RequestOutput::Resize(result) = output else {
                unreachable!("resize request returned another output kind");
            };
            result
        });

        // A worker that closed before accepting the request leaves the mutation uncovered. One
        // that accepted it settles the mutation at the CQE during shutdown. Report every failure
        // as `BlobResizeFailed`, keeping the kernel's errno when there is one.
        result.map_err(|error| {
            let (partition, name) = self.shared.key();
            let error = match error {
                Error::Io(error) => error,
                error => IoError::other(error).into(),
            };
            Error::BlobResizeFailed(partition.clone(), hex(name), error)
        })
    }

    async fn sync(&self) -> Result<(), Error> {
        let Some(request) = self.barrier()? else {
            return Ok(());
        };
        let (partition, name) = self.shared.key();
        let output = Operation::register(Request::Sync(request))
            .await
            .map_err(|error| {
                Error::BlobSyncFailed(partition.clone(), hex(name), IoError::other(error).into())
            })?;
        let RequestOutput::Sync(result) = output else {
            unreachable!("sync request returned another output kind");
        };
        result
    }

    async fn start_sync(&self) -> Handle<()> {
        let request = match self.barrier() {
            Ok(Some(request)) => request,
            Ok(None) => return Handle::ready(Ok(())),
            Err(error) => return Handle::ready(Err(error)),
        };
        Handle::from_receiver(operation::start_sync(request))
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::{
        BLOB_PAGE_SIZE, Blob as _, Clock as _, IoBuf, IoBufMut, Runner as _, Spawner as _,
        Storage as _, Supervisor as _,
        buffer::paged::{CHECKSUM_SIZE, CacheRef, Writer},
        iouring::{
            self,
            engine::request::IOVEC_BATCH_SIZE,
            operation::tests::{admitted, admitting_waker, close_current_worker},
        },
        storage::{Header, Layout, shared, tests::run_storage_tests},
    };
    use commonware_utils::{NZDuration, NZU16, NZU32, NZUsize, sync::Mutex};
    use futures::TryStreamExt as _;
    use std::{
        collections::VecDeque,
        env,
        ffi::OsString,
        io::IoSlice,
        os::{
            fd::{AsRawFd as _, OwnedFd},
            unix::{
                ffi::OsStringExt,
                fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _},
                net::UnixStream,
            },
        },
        pin::pin,
        sync::{
            atomic::{AtomicU64, Ordering},
            mpsc,
        },
        task::{Wake, Waker},
        thread,
        time::Duration,
    };

    /// Distinguish temporary directories created within one test process.
    static NEXT_STORAGE_TEST_DIR: AtomicU64 = AtomicU64::new(0);

    /// A single file worker lets a test pause the entire queue.
    fn single_threaded_storage() -> (Storage, PathBuf) {
        test_storage(NZU32!(1))
    }

    /// Use the runner's default filesystem concurrency.
    pub(super) fn create_test_storage() -> (Storage, PathBuf) {
        test_storage(NZU32!(32))
    }

    /// Build storage where surplus workers stay alive throughout the test.
    fn test_storage(max_threads: NonZeroU32) -> (Storage, PathBuf) {
        let storage_directory = create_test_directory();
        let storage = Storage::new(Config {
            storage_directory: storage_directory.clone(),
            blob_layouts: Layout::ALL,
            max_threads,
            keep_alive: NZDuration!(Duration::from_secs(60)),
        });

        (storage, storage_directory)
    }

    /// Build a fresh temporary directory without constructing storage.
    pub(super) fn create_test_directory() -> PathBuf {
        let storage_directory = env::temp_dir().join(format!(
            "commonware_iouring_storage_{}_{}",
            std::process::id(),
            NEXT_STORAGE_TEST_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&storage_directory);
        std::fs::create_dir_all(&storage_directory).unwrap();
        storage_directory
    }

    /// Hold the remaining descriptors until the test drops the returned files.
    fn exhaust_descriptors() -> Vec<File> {
        let mut files = Vec::new();
        loop {
            match File::open("/dev/null") {
                Ok(file) => files.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    return files;
                }
            }

            assert!(files.len() < 64);
        }
    }

    /// Count this process's descriptors on the removed file at `path`.
    fn removed_descriptors(path: &std::path::Path) -> usize {
        let removed = format!("{} (deleted)", path.display());
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.to_string_lossy() == removed)
            .count()
    }

    /// Return the bytes of each range of `data`.
    fn expected(data: &[u8], ranges: &[(u64, usize)]) -> Vec<Vec<u8>> {
        ranges
            .iter()
            .map(|&(offset, len)| {
                let offset = usize::try_from(offset).unwrap();
                data[offset..offset + len].to_vec()
            })
            .collect()
    }

    /// Read `ranges` through [crate::Blob::read_many], checking that every index is yielded once,
    /// and return the bytes in range order.
    async fn collect_many(
        blob: &impl crate::Blob,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut bufs: Vec<(usize, IoBufsMut)> =
            blob.read_many(ranges, options).try_collect().await?;
        bufs.sort_by_key(|(index, _)| *index);
        assert!(bufs.iter().map(|(index, _)| *index).eq(0..ranges.len()));
        Ok(bufs
            .into_iter()
            .map(|(_, bufs)| bufs.coalesce().as_ref().to_vec())
            .collect())
    }

    /// Read `ranges` through [crate::Blob::start_read_many] and return the bytes in range order.
    async fn collect_started(
        blob: &impl crate::Blob,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let bufs = blob.start_read_many(ranges, options).await.await?;
        assert_eq!(bufs.len(), ranges.len());
        Ok(bufs
            .into_iter()
            .map(|bufs| bufs.coalesce().as_ref().to_vec())
            .collect())
    }

    /// Check that `bufs` hold `ranges` of `data`, in range order.
    fn check(data: &[u8], ranges: &[(u64, usize)], bufs: Vec<IoBufsMut>) {
        let bufs: Vec<Vec<u8>> = bufs
            .into_iter()
            .map(|bufs| bufs.coalesce().as_ref().to_vec())
            .collect();
        assert_eq!(bufs, expected(data, ranges));
    }

    /// Check that a read_many stream yields `ranges` of `data`, each once.
    fn check_indexed(data: &[u8], ranges: &[(u64, usize)], mut bufs: Vec<(usize, IoBufsMut)>) {
        bufs.sort_by_key(|(index, _)| *index);
        assert!(bufs.iter().map(|(index, _)| *index).eq(0..ranges.len()));
        check(
            data,
            ranges,
            bufs.into_iter().map(|(_, bufs)| bufs).collect(),
        );
    }

    /// Ranges of the lifecycle tests, over a blob of three blocks.
    static LIFECYCLE_RANGES: [(u64, usize); 4] = [(0, 4096), (100, 5000), (4096, 0), (8000, 4288)];

    /// Open `name` holding three blocks of patterned bytes, returning the blob and its bytes.
    async fn lifecycle_blob(storage: &Storage, name: &[u8]) -> (Blob, Vec<u8>) {
        let (blob, _) = storage.open("partition", name).await.unwrap();
        let data: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
        blob.write_at(0, data.clone(), WriteOptions::default())
            .await
            .unwrap();
        (blob, data)
    }

    /// Build a blob over a test descriptor with its own storage pool.
    fn test_blob(
        file: File,
        hold: Arc<Hold>,
        data_offset: u64,
        generation: Arc<Generation>,
    ) -> Blob {
        let (shared, reclaim) = Shared::open(file, hold, &generation, Pool::new());
        assert!(reclaim.is_none());

        Blob {
            shared,
            generation,
            data_offset,
        }
    }

    /// A blob over a regular file opened read-only, whose truncation the kernel rejects with
    /// `EINVAL` while its data syncs succeed.
    fn read_only_blob(directory: &std::path::Path, pending: &Arc<Pending>) -> Blob {
        let path = directory.join("read_only");
        fs::write(&path, [0; 16]).unwrap();
        test_blob(
            File::open(path).unwrap(),
            Hold::acquire(directory).unwrap(),
            Layout::V0.data_offset(),
            pending.admit("partition", b"blob", false).unwrap().0,
        )
    }

    /// A blob that holds back the results of its first batch read until a gate opens, after that
    /// read's first poll has registered its reads. Later batch reads pass through, and every
    /// batch read's range count is recorded.
    struct GatedBatchBlob {
        inner: Blob,
        gate: Mutex<Option<oneshot::Receiver<()>>>,
        batches: Mutex<Vec<usize>>,
    }

    impl crate::Blob for GatedBatchBlob {
        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at(offset, len, options).await
        }

        fn read_many(
            &self,
            ranges: &[(u64, usize)],
            options: ReadOptions,
        ) -> impl Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
            // Record the batch. Only the first batch read takes the gate, so later ones pass
            // through.
            self.batches.lock().push(ranges.len());
            let count = ranges.len();
            let mut reads = Box::pin(self.inner.read_many(ranges, options));
            let mut gate = self.gate.lock().take();
            let mut held = VecDeque::new();
            let mut started = false;
            stream::poll_fn(move |cx| {
                // Gate only a batch whose requests have reached the driver.
                if !started {
                    started = true;
                    let before = admitted();
                    while let Poll::Ready(Some(read)) = reads.as_mut().poll_next(cx) {
                        held.push_back(read);
                    }
                    if gate.is_some() {
                        assert_eq!(admitted() - before + held.len(), count);
                    }
                }

                // Nothing is delivered until the gate opens. Held results go out first.
                if let Some(open) = gate.as_mut() {
                    let _ = std::task::ready!(open.poll_unpin(cx));
                    gate = None;
                }
                held.pop_front().map_or_else(
                    || reads.as_mut().poll_next(cx),
                    |read| Poll::Ready(Some(read)),
                )
            })
        }

        async fn start_read_many(
            &self,
            ranges: &[(u64, usize)],
            options: ReadOptions,
        ) -> Handle<Vec<IoBufsMut>> {
            self.inner.start_read_many(ranges, options).await
        }

        async fn write_at(
            &self,
            offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            self.inner.write_at(offset, bufs, options).await
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            self.inner.start_sync().await
        }
    }

    /// Dropping an open after delivery must release the blob even if the
    /// caller never polled the result.
    #[test]
    fn test_drop_unobserved_open_releases_name() {
        let (storage, directory) = single_threaded_storage();
        futures::executor::block_on(async {
            // Queue the open without letting its first poll take the result.
            let release = storage.pool.pause().await;
            let mut open = Box::pin(storage.open("p", b"x"));
            assert!(futures::poll!(&mut open).is_pending());
            release.send(()).unwrap();

            // The channel holds the first blob until the caller drops its receiver.
            assert!(matches!(
                storage.open("p", b"x").await,
                Err(Error::BlobAlreadyOpen(..))
            ));

            drop(open);
            storage.open("p", b"x").await.unwrap();
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A stalled partition cannot tie up a worker for each waiter. A
    /// dropped removal, an unpolled scan and a dropped open still run in
    /// submission order when the partition becomes available.
    #[test]
    fn test_partition_progress_and_submission_order() {
        let (storage, directory) = test_storage(NZU32!(2));
        iouring::Runner::default().start(|_| async {
            drop(storage.open("a", b"old").await.unwrap());
            let (release, gate) = mpsc::channel();
            storage
                .pool
                .submit_ordered("a", move |_turn| {
                    gate.recv_timeout(Duration::from_secs(10)).unwrap();
                })
                .unwrap();

            // Reserve three positions behind the gate. Nobody polls
            // these operations while the queue drains.
            assert!(storage.remove("a", None).now_or_never().is_none());
            let mut scan = pin!(storage.scan("a"));
            assert!(futures::poll!(&mut scan).is_pending());
            assert!(storage.open("a", b"new").now_or_never().is_none());

            // The second worker can still service every operation on b.
            drop(storage.open("b", b"other").await.unwrap());
            assert_eq!(storage.scan("b").await.unwrap(), [b"other".to_vec()]);
            storage.remove("b", None).await.unwrap();
            assert!(directory.join("a").join(hex(b"old")).exists());
            assert!(!directory.join("a").join(hex(b"new")).exists());
            release.send(()).unwrap();

            // The first scan saw the gap between removal and recreation.
            // The abandoned open released its claim before the retry.
            assert_eq!(storage.scan("a").await.unwrap(), [b"new".to_vec()]);
            assert!(matches!(scan.await, Err(Error::PartitionMissing(_))));
            drop(storage.open("a", b"new").await.unwrap());
        });
        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// Rejecting a job must drop its captures outside the pool lock. An
    /// escaped blob retires its identity and reenters the pool to close.
    #[test]
    fn test_rejected_directory_job_releases_open() {
        let (storage, directory) = single_threaded_storage();
        let (blob, _) = futures::executor::block_on(storage.open("p", b"x")).unwrap();
        let identity = Arc::downgrade(&blob.generation);
        storage.shutdown();

        let pool = storage.pool.clone();
        let (send, receive) = mpsc::channel();
        let submitter = thread::spawn(move || {
            let result = pool.submit_ordered("p", move |_| drop(blob));
            send.send(result).unwrap();
        });

        assert!(matches!(
            receive.recv_timeout(Duration::from_secs(10)).unwrap(),
            Err(Error::Closed)
        ));
        submitter.join().unwrap();
        assert!(identity.upgrade().is_none());
        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A cancelled creation must finish the header and release the logical
    /// open before another operation can claim the name. A second operation
    /// that stops polling cannot delay the scan behind it.
    #[test]
    fn test_directory_jobs_outlive_their_callers() {
        let (storage, directory) = create_test_storage();
        let cfg = iouring::Config::default().with_worker_threads(NZUsize!(1));
        iouring::Runner::new(cfg).start(|_| async {
            let (entered, entering) = oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            *storage.pending.test.before_admit.lock() = Some((entered, gate));

            // The file now exists, but creation has not written the header.
            let version = BlobVersion::new(7);
            let mut first = Box::pin(storage.open_versioned("p", b"x", version..=version));
            commonware_macros::select! {
                entered = entering => entered.unwrap(),
                _ = &mut first => panic!("open missed the gate"),
            }

            drop(first);

            // Reserve the retry and a removal in order, then poll neither.
            let mut retry =
                Box::pin(storage.open_versioned("p", b"x", version..=BlobVersion::new(8)));
            assert!(futures::poll!(&mut retry).is_pending());
            let mut remove = Box::pin(storage.remove("p", Some(b"x")));
            assert!(futures::poll!(&mut remove).is_pending());
            drop(remove);

            // The scan runs after both abandoned operations.
            release.send(()).unwrap();

            assert!(storage.scan("p").await.unwrap().is_empty());

            // A torn header would make the retry create version 8.
            let (_, len, reopened) = retry.await.unwrap();
            assert_eq!(len, 0);
            assert_eq!(reopened, version);
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A removal cancelled while its job runs still finishes durably. It
    /// wakes another worker for the queued scan and keeps the directory hold
    /// until it has closed the removed file. Shutdown waits for that close.
    #[test]
    fn test_cancelled_remove_retains_hold_until_close() {
        // Keep the idle timeout longer than the deadline for waking the scan.
        let (storage, directory) = test_storage(NZU32!(4));
        let pool = storage.pool.clone();
        let path = directory.join("p").join(hex(b"file"));
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();
        let cfg = iouring::Config::default().with_worker_threads(NZUsize!(1));
        let removed = path.clone();
        let release = iouring::Runner::new(cfg).start(|context| async move {
            drop(storage.open("p", b"file").await.unwrap());

            // Hold the removal job inside its turn.
            let (started, start) = oneshot::channel();
            let (resume, gate) = mpsc::channel::<()>();
            let mut remove = Box::pin(storage.dispatch("p", move |storage, partition, cleanup| {
                started.send(()).unwrap();
                let _ = gate.recv_timeout(Duration::from_secs(10));
                storage.remove_entry(partition, Some(b"file"), &mut cleanup.unlinked)
            }));
            assert!(futures::poll!(&mut remove).is_pending());
            start.await.unwrap();

            // Queue a scan behind it, then cancel the removal.
            let mut scan = Box::pin(storage.scan("p"));
            assert!(futures::poll!(&mut scan).is_pending());
            drop(remove);

            // Let the removal finish, but keep its descriptor open.
            let (entered, release) = storage.pending.pause_close();
            drop(resume);
            commonware_macros::select! {
                result = entered => result.unwrap(),
                _ = context.sleep(Duration::from_secs(10)) => panic!("removal never reached close"),
            }

            // The removal is durable, and the scan completes while the close is paused.
            assert!(!removed.exists());
            assert!(removed_descriptors(&removed) >= 1);
            commonware_macros::select! {
                names = scan => assert!(names.unwrap().is_empty()),
                _ = context.sleep(Duration::from_secs(10)) => panic!("scan waited for the close"),
            }
            drop(storage);
            release
        });

        // The paused close still holds the storage directory.
        assert!(matches!(
            contender.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));

        // Shutdown must stop accepting work but wait for the paused close.
        let stopping = pool.clone();
        let shutdown = thread::spawn(move || stopping.shutdown());
        pool.wait_for_shutdown();
        assert!(!shutdown.is_finished());

        release.send(()).unwrap();
        shutdown.join().unwrap();
        assert_eq!(removed_descriptors(&path), 0);
        contender.try_lock().unwrap();
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
    }

    /// An opener can scan the directory while its storage worker is still
    /// reclaiming a file from the close queue.
    #[test]
    fn test_scan_progress_during_open_reclamation() {
        let (storage, directory) = test_storage(NZU32!(4));
        let mut releases = Vec::new();

        // Occupy both background closers and queue a third file for the open.
        for _ in 0..2 {
            let (started, release) = storage.pool.pause_close();
            releases.push(release);
            started.recv_timeout(Duration::from_secs(5)).unwrap();
        }

        let (started, release) = storage.pool.pause_close();
        releases.push(release);

        // The opener needs its result and a free directory turn. A fourth
        // worker can run the scan while the other three are closing files.
        let (send, result) = mpsc::channel();
        let other = storage.clone();
        let caller = thread::spawn(move || {
            let names = futures::executor::block_on(async {
                let (_blob, _) = other.open("p", b"x").await?;
                other.scan("p").await
            });
            let _ = send.send(names);
        });

        // Hold all three closes until the scan finishes or times out.
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let names = result.recv_timeout(Duration::from_secs(3));
        drop(releases);
        caller.join().unwrap();
        assert_eq!(names.unwrap().unwrap(), [b"x".to_vec()]);

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// Under descriptor pressure, a partition removal can run a queued close,
    /// and a batch can give up its own unlinked files. Neither needs to wait
    /// for the background closer. Lower the limit only in a child process.
    #[test]
    fn test_removals_reclaim_descriptors() {
        const CHILD: &str = "COMMONWARE_TEST_PARTITION_DESCRIPTOR_LIMIT";
        if env::var_os(CHILD).is_none() {
            let (_, module) = module_path!().split_once("::").unwrap();
            let test = format!("{module}::test_removals_reclaim_descriptors");
            let output = std::process::Command::new("sh")
                .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
                .arg(env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}{stderr}");
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let (storage, directory) = test_storage(NZU32!(2));
        let (blob, _) = futures::executor::block_on(storage.open("p", b"x")).unwrap();

        // Hold the only background closer for both cases.
        let (started, release) = storage.pool.pause_close();
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(blob);

        // The partition removal needs the queued blob's descriptor.
        let held = exhaust_descriptors();
        let result = futures::executor::block_on(storage.remove("p", None));
        drop(held);
        result.unwrap();
        assert!(!directory.join("p").exists());

        // Now the queue is empty. Keep the first unlink's descriptor
        // open until the second directory open runs out of descriptors.
        let partition = directory.join("batch");
        fs::create_dir(&partition).unwrap();
        for name in [b"a", b"b"] {
            fs::write(partition.join(hex(name)), []).unwrap();
        }

        let (send, receive) = mpsc::channel();
        let worker = storage.clone();
        storage
            .pool
            .submit_ordered("batch", move |turn| {
                let mut files = Unlinked::default();
                let root = &worker.storage_directory;
                let pool = worker.pool.as_ref();
                files
                    .remove(pool, &worker.pending, root, turn.partition(), b"a")
                    .unwrap();

                assert!(!files.is_empty());
                let held = exhaust_descriptors();
                let result = files.remove(pool, &worker.pending, root, turn.partition(), b"b");
                drop(held);
                let _ = send.send(result);
            })
            .unwrap();

        // The second unlink must finish before the background close can.
        let result = receive.recv_timeout(Duration::from_secs(3));
        release.send(()).unwrap();
        storage.shutdown();

        result.unwrap().unwrap();
        assert_eq!(fs::read_dir(&partition).unwrap().count(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Repeated opens must not accumulate descriptors while the ordinary
    /// close worker is busy reclaiming an earlier file.
    #[test]
    fn test_open_bounds_queued_descriptors() {
        let (storage, directory) = test_storage(NZU32!(2));
        iouring::Runner::default().start(|_| async {
            // Occupy the only background close slot.
            let (started, release) = storage.pool.pause_close();
            started.recv_timeout(Duration::from_secs(10)).unwrap();

            // Every open after the first can retire its predecessor.
            for _ in 0..64 {
                drop(storage.open("p", b"x").await.unwrap());
            }
            storage.scan("p").await.unwrap();

            // The last handle has no successor to reclaim its descriptor.
            let path = directory.join("p").join(hex(b"x"));
            let files = fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
                .filter(|target| target == &path)
                .count();
            release.send(()).unwrap();
            assert_eq!(files, 1);
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// The successor must observe a failed flush. If the cancelled reopen
    /// succeeds after losing the name, the successor repeats the barrier.
    #[rstest::rstest]
    fn test_cancelled_reopen_settles_flush(#[values(false, true)] fail: bool) {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            let (blob, _) = storage.open("p", b"x").await.unwrap();
            blob.write_at(0, b"dirty", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);

            let (entered, entering) = oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            *storage.pending.test.before_complete.lock() = Some((entered, gate));

            // Drop the observer while the worker owns the captured file.
            let mut reopen = Box::pin(storage.open("p", b"x"));
            commonware_macros::select! {
                entered = entering => entered.unwrap(),
                _ = &mut reopen => panic!("reopen missed the flush"),
            }

            drop(reopen);

            // The scan fences admission of the successor. Neither its wait
            // nor the blocked flush may occupy the directory turn.
            let mut next = Box::pin(storage.open("p", b"x"));
            assert!(futures::poll!(&mut next).is_pending());
            storage.scan("p").await.unwrap();
            assert!(futures::poll!(&mut next).is_pending());

            if fail {
                *storage.pending.test.fail_flush.lock() = Some(Error::WriteFailed);
            }

            release.send(()).unwrap();

            // A failed flush poisons the name. Success after cancellation
            // leaves the successor responsible for its own barrier.
            if fail {
                assert!(matches!(next.await, Err(Error::WriteFailed)));
                assert!(matches!(
                    storage.open("p", b"x").await,
                    Err(Error::WriteFailed)
                ));
                assert_eq!(storage.pending.completions(), 0);
            } else {
                let (blob, len) = next.await.unwrap();
                assert_eq!(len, 5);
                assert_eq!(storage.pending.completions(), 2);

                // The inherited flush covers none of the successor's writes.
                blob.write_at(5, b"new", WriteOptions::default())
                    .await
                    .unwrap();
                drop(blob);
                let (_, len) = storage.open("p", b"x").await.unwrap();
                assert_eq!(len, 8);
                assert_eq!(storage.pending.completions(), 3);
            }
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A blocked user task can synchronously wait on storage even when
    /// it occupies the only blocking slot.
    #[test]
    fn test_one_blocking_thread_can_wait_on_storage() {
        let cfg = iouring::Config::default()
            .with_worker_threads(NZUsize!(1))
            .with_max_blocking_threads(NZU32!(1));
        let directory = cfg.storage_directory().clone();
        iouring::Runner::new(cfg).start(|ctx| async move {
            // Hold the only blocking thread through ordinary directory calls
            // and a removal batch that needs a dependency waiter.
            let caller = ctx.child("caller").shared(true).spawn(|caller| async move {
                futures::executor::block_on(async {
                    drop(caller.open("p", b"x").await.unwrap());
                    assert_eq!(caller.scan("p").await.unwrap(), [b"x".to_vec()]);

                    // Submission must return before we resolve the dependency.
                    let (send, receive) = oneshot::channel();
                    let after = Removal::submitted(async move { receive.await.unwrap() });
                    let batch = caller
                        .start_remove_many(vec![("p".into(), b"x".to_vec())], Some(after))
                        .await;

                    assert!(batch.peek().is_none());
                    send.send(Ok(())).unwrap();
                    batch.await.unwrap();
                    assert!(caller.scan("p").await.unwrap().is_empty());
                });
            });

            commonware_macros::select! {
                result = caller => result.unwrap(),
                _ = ctx.sleep(Duration::from_secs(10)) => panic!("storage stalled"),
            }
        });

        fs::remove_dir_all(directory).unwrap();
    }

    /// Closing admission drains the runner's work without waiting for an
    /// escaped blob. A foreign final drop still releases its directory.
    #[test]
    fn test_blob_outlives_storage_shutdown() {
        let cfg = iouring::Config::default();
        let directory = cfg.storage_directory().clone();

        // Keep both descriptors alive across unlink and runner shutdown.
        let (caller, blob) = iouring::Runner::new(cfg).start(|ctx| async move {
            let (blob, _) = ctx.open("p", b"x").await.unwrap();
            blob.write_at(0, vec![5; 4096], WriteOptions::SYNC)
                .await
                .unwrap();
            blob.read_at(0, 4096, ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            ctx.remove("p", Some(b"x")).await.unwrap();
            (ctx, blob)
        });

        // The escaped context cannot admit new directory work.
        assert!(matches!(
            futures::executor::block_on(caller.scan("p")),
            Err(Error::Closed)
        ));
        drop(caller);

        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));

        thread::spawn(move || drop(blob)).join().unwrap();

        // The last owner was the escaped file. Wait on its actual lifetime
        // boundary before checking that both descriptors disappeared.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match contender.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "close stranded after shutdown"
                    );
                    thread::yield_now();
                }
                Err(error) => panic!("failed to acquire hold: {error}"),
            }
        }
        assert_eq!(removed_descriptors(&directory.join("p").join(hex(b"x"))), 0);
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Concurrent cold reads need only one open job. The reader that
    /// started it can disappear before the descriptor becomes available.
    #[test]
    fn test_first_direct_reader_can_cancel() {
        let (storage, directory) = single_threaded_storage();
        iouring::Runner::default().start(|_| async {
            let (blob, data) = lifecycle_blob(&storage, b"x").await;
            let release = storage.pool.pause().await;

            // Every reader must join the same pending descriptor job.
            let mut reads: Vec<_> = (0..8)
                .map(|_| Box::pin(blob.read_at(0, 4096, ReadOptions::DONT_CACHE)))
                .collect();
            let idle = admitted();
            for read in &mut reads {
                assert!(futures::poll!(read.as_mut()).is_pending());
            }
            assert_eq!(admitted(), idle);
            assert_eq!(Arc::strong_count(&blob.shared), 2);

            // Cancelling the initiating reader leaves the other seven live.
            drop(reads.remove(0));

            release.send(()).unwrap();
            for read in reads {
                assert_eq!(read.await.unwrap().coalesce().as_ref(), &data[..4096]);
            }
            assert!(blob.shared.direct_file().is_some());
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// Cloning an observer can synchronously cancel another reader. Neither
    /// the opening slot nor the shared attempt may be locked at that point.
    #[test]
    fn test_direct_reader_cancels_sibling_on_waker_clone() {
        let (storage, directory) = single_threaded_storage();
        iouring::Runner::default().start(|_| async {
            let (blob, data) = lifecycle_blob(&storage, b"x").await;
            let blob = Arc::new(blob);
            let release = storage.pool.pause().await;

            // Leave a sibling registered on the cold descriptor attempt.
            let first = blob.clone();
            let mut sibling =
                Box::pin(async move { first.read_at(0, 1, ReadOptions::DONT_CACHE).await });
            assert!(futures::poll!(&mut sibling).is_pending());

            // The clone callback deregisters that sibling synchronously.
            let waker = admitting_waker(move || drop(sibling));
            let mut read = pin!(blob.read_at(0, 1, ReadOptions::DONT_CACHE));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );

            release.send(()).unwrap();
            assert_eq!(read.await.unwrap().coalesce().as_ref(), &data[..1]);
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// The original worker can exit while the storage pool is preparing
    /// the descriptor. Registration belongs to the worker that resumes.
    #[test]
    fn test_cold_batch_moves_before_registration() {
        let (storage, directory) = single_threaded_storage();
        let (blob, data) = iouring::Runner::default().start(|_| lifecycle_blob(&storage, b"x"));
        let mut batch = Box::pin(blob.read_many(&LIFECYCLE_RANGES, ReadOptions::DONT_CACHE));

        // Stop the original worker before the descriptor can become ready.
        let release = iouring::Runner::default().start(|_| async {
            let release = storage.pool.pause().await;
            let before = admitted();
            assert!(futures::poll!(batch.next()).is_pending());
            assert_eq!(admitted(), before);
            release
        });

        let result = iouring::Runner::default().start(|_| async {
            release.send(()).unwrap();
            batch.try_collect().await.unwrap()
        });
        check_indexed(&data, &LIFECYCLE_RANGES, result);
        assert!(blob.shared.direct_file().is_some());
        drop(blob);
        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A cold descriptor cannot be opened on a stopped pool. A later
    /// runner can still read from the file through its buffered descriptor.
    #[test]
    fn test_cold_read_after_storage_shutdown() {
        let (storage, directory) = create_test_storage();
        let (blob, data) = iouring::Runner::default().start(|_| lifecycle_blob(&storage, b"x"));
        storage.shutdown();
        iouring::Runner::default().start(|_| async {
            let read = blob
                .read_at(0, data.len(), ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            assert_eq!(read.coalesce().as_ref(), data);
            assert!(blob.shared.direct_slot_empty());
        });
        drop(blob);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Losing permission to reopen the inode is transient. It must not
    /// permanently disable direct I/O for the existing file handle.
    #[test]
    fn test_direct_open_retries_after_permission_failure() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            let (blob, data) = lifecycle_blob(&storage, b"x").await;
            let path = directory.join("partition").join(hex(b"x"));
            let original = fs::metadata(&path).unwrap().permissions();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

            // Privileged test runners can still open a mode-zero file.
            if File::open(&path).is_err_and(|e| e.kind() == ErrorKind::PermissionDenied) {
                let read = blob.read_at(0, 1, ReadOptions::DONT_CACHE).await.unwrap();
                assert_eq!(read.coalesce().as_ref(), &data[..1]);
                assert!(blob.shared.direct_slot_empty());
            }

            fs::set_permissions(&path, original).unwrap();
            let read = blob.read_at(0, 1, ReadOptions::DONT_CACHE).await.unwrap();
            assert_eq!(read.coalesce().as_ref(), &data[..1]);
            assert!(blob.shared.direct_file().is_some());
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_large_contiguous_write_returns_kernel_error() {
        let directory = create_test_directory();
        let hold = Hold::acquire(&directory).unwrap();
        let blob = test_blob(
            File::options().write(true).open("/dev/full").unwrap(),
            hold,
            0,
            Arc::new(Pending::default())
                .admit("partition", b"large", false)
                .unwrap()
                .0,
        );

        // Zeroed allocation stays demand-paged on Linux. The erroring device
        // exercises real submission without copying or storing gigabytes.
        let buf = IoBuf::from(vec![0; u32::MAX as usize + 1]);

        iouring::Runner::default().start(|_| async move {
            assert!(matches!(
                blob.write_at(0, buf, WriteOptions::default()).await,
                Err(Error::Io(error)) if error.raw_os_error() == Some(libc::ENOSPC)
            ));
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_kernel_errors_keep_their_code() {
        let directory = create_test_directory();
        let hold = Hold::acquire(&directory).unwrap();
        let pending = Arc::new(Pending::default());
        let open = |file, name: &[u8]| {
            test_blob(
                file,
                hold.clone(),
                0,
                pending.admit("partition", name, false).unwrap().0,
            )
        };
        let path = directory.join("file");
        iouring::Runner::default().start(|_| async {
            shared::check_kernel_errors(&path, IOVEC_BATCH_SIZE, open, |blob| {
                (blob.shared.is_dirty(), blob.shared.retained_failure())
            })
            .await;
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_dropped_durable_write_retains_hold_through_shutdown() {
        let (storage, directory) = create_test_storage();
        let pool = storage.pool.clone();
        let (blob, _) =
            futures::executor::block_on(storage.open("partition", b"retained")).unwrap();
        let data_offset = blob.data_offset as usize;
        drop(storage);
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();

        // The blob belongs to another storage instance. Its request must carry
        // that instance's directory hold into this worker and through shutdown.
        iouring::Runner::default().start(|_| async {
            let write = blob.write_at(0, b"durable", WriteOptions::SYNC);
            assert!(futures::FutureExt::now_or_never(write).is_none());
            drop(blob);
            assert!(matches!(
                contender.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
        });

        // The standalone storage instance owns its own close queue.
        pool.shutdown();

        // Returning from the runner proves that the orphaned write and its
        // durability sequence retired before the original directory unlocked.
        contender
            .try_lock()
            .expect("retired request must release its hold");
        let bytes = fs::read(directory.join("partition").join(hex(b"retained"))).unwrap();
        assert_eq!(&bytes[data_offset..], b"durable");
        drop(contender);
        let _ = fs::remove_dir_all(directory);
    }

    /// Dropping the last handle with unsynced writes leaves debt the next
    /// open establishes with a single flush. Settled opens release the directory hold.
    #[test]
    fn test_dirty_drop_leaves_its_flush_to_the_next_open() {
        let (storage, directory) = create_test_storage();
        let pool = storage.pool.clone();
        let pending = storage.pending.clone();
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();

        iouring::Runner::default().start(|_| async {
            let (blob, _) = storage.open("partition", b"retained").await.unwrap();
            blob.write_at(0, b"retained", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);
            settle(&pending).await;
            assert!(pending.owes("partition", b"retained"));
            assert_eq!(pending.completions(), 0);

            let (blob, len) = storage.open("partition", b"retained").await.unwrap();
            assert_eq!(len, 8);
            assert_eq!(pending.completions(), 1);
            assert!(!pending.owes("partition", b"retained"));
            assert_eq!(
                blob.read_at(0, 8, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                b"retained"
            );
            drop(blob);
            drop(storage);
        });

        // The standalone storage instance owns its own close queue.
        pool.shutdown();

        contender
            .try_lock()
            .expect("a settled open must release its directory hold");
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
    }

    /// The direct descriptor reaches the held inode after its name is removed and recreated, and
    /// closes with the open.
    #[test]
    fn test_direct_descriptor_reads_the_held_inode() {
        let (storage, directory) = create_test_storage();
        let (link, removed) = iouring::Runner::default().start(|_| async {
            // Write a page, then replace the name with a successor holding different bytes.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let data = vec![0x5A; BLOB_PAGE_SIZE as usize];
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();
            storage.remove("partition", Some(b"blob")).await.unwrap();
            let (successor, _) = storage.open("partition", b"blob").await.unwrap();
            successor
                .write_at(
                    0,
                    vec![0xA5; BLOB_PAGE_SIZE as usize],
                    WriteOptions::default(),
                )
                .await
                .unwrap();

            // The open's direct descriptor still reads the original inode's page.
            assert!(blob.shared.prepare_direct().await);
            let direct = blob
                .shared
                .direct_file()
                .expect("temporary directory must support O_DIRECT");
            let fd = direct.as_raw_fd();
            let mut buf = IoBufMut::zeroed_with_alignment(
                BLOB_PAGE_SIZE as usize,
                std::num::NonZeroUsize::new(BLOB_PAGE_SIZE as usize).unwrap(),
            );
            direct
                .read_exact_at(buf.as_mut(), blob.data_offset)
                .unwrap();
            assert_eq!(buf.as_ref(), data.as_slice());

            // The descriptor is on the removed inode, and dropping the open closes it.
            let link = format!("/proc/self/fd/{fd}");
            let removed = format!(
                "{} (deleted)",
                directory.join("partition").join(hex(b"blob")).display()
            );
            assert_eq!(fs::read_link(&link).unwrap().to_string_lossy(), removed);
            drop(blob);
            drop(successor);
            (link, removed)
        });

        storage.shutdown();
        assert!(fs::read_link(&link).map_or(true, |target| target.to_string_lossy() != removed));

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_hold_retained_by_open_blob() {
        let (storage, storage_directory) = single_threaded_storage();
        let pool = storage.pool.clone();

        let contender = iouring::Runner::default().start(|_| async {
            // The blob alone retains directory exclusion after its storage is gone.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            drop(storage);
            let release = pool.pause().await;
            let contender = std::fs::File::options()
                .write(true)
                .open(storage_directory.join(".hold"))
                .unwrap();
            assert!(matches!(
                contender.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));

            // The queued close now owns the last reference to the hold.
            drop(blob);
            assert!(matches!(
                contender.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            release.send(()).unwrap();
            contender
        });

        pool.shutdown();
        contender.try_lock().expect("close must release the hold");
        drop(contender);
        fs::remove_dir_all(storage_directory).unwrap();
    }

    #[test]
    #[allow(clippy::async_yields_async)]
    fn test_unpolled_sync_completion_releases_hold() {
        let (storage, directory) = create_test_storage();
        let pool = storage.pool.clone();
        let pending = storage.pending.clone();
        let completion = iouring::Runner::default().start(|_| async move {
            let (blob, _) = storage.open("partition", b"retained").await.unwrap();
            blob.write_at(0, b"durable", WriteOptions::default())
                .await
                .unwrap();
            let completion = blob.start_sync().await;
            drop(blob);
            drop(storage);
            completion
        });

        // The standalone storage instance owns its own close queue.
        pool.shutdown();

        // Runner shutdown retires the request even while its completion is unobserved.
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();
        let released = contender.try_lock().is_ok();
        if released {
            contender.unlock().unwrap();
        }
        futures::executor::block_on(completion).unwrap();
        contender
            .try_lock()
            .expect("observed completion must release its hold");
        assert!(
            !pending.owes("partition", b"retained"),
            "completed explicit sync must cover the mutation"
        );
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
        assert!(released, "unpolled completion retained the directory hold");
    }

    /// Verify the end-to-end blob-page alignment invariant on the io_uring backend: paged data
    /// written to a V1 blob with a 4096-byte physical page size occupies exactly one aligned
    /// 4096-byte disk page per physical page (header page included), so page reads never straddle a
    /// page boundary.
    #[test]
    fn test_v1_paged_alignment() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            // A logical page size whose physical page is exactly one blob page.
            let logical = crate::buffer::paged::page_size(BLOB_PAGE_SIZE);
            let cache = crate::buffer::paged::CacheRef::new(
                logical,
                std::num::NonZeroUsize::new(16).unwrap(),
            );

            // Write several pages of patterned data through the paged writer (V1 blob via open()).
            let (blob, size) = storage.open("partition", b"aligned").await.unwrap();
            let mut writer = crate::buffer::paged::Writer::new(blob, size, 1024, cache)
                .await
                .unwrap();
            let item: Vec<u8> = (0..1000u32).flat_map(|i| i.to_be_bytes()).collect();
            for _ in 0..12 {
                (writer, _) = writer.append(&item).await.unwrap();
            }
            let logical_size = writer.size();
            writer.sync().await.unwrap();

            // The raw file is a whole number of 4096-byte pages: one header page plus one page per
            // physical page of data (the partial tail page is zero-padded to a full physical page).
            let file_path = storage_directory.join("partition").join(hex(b"aligned"));
            let raw = std::fs::read(&file_path).unwrap();
            let raw_len: u64 = Widen::widen(raw.len());
            let pages = logical_size.div_ceil(logical.widen());
            assert_eq!(raw_len % u64::from(BLOB_PAGE_SIZE), 0);
            assert_eq!(
                raw_len,
                Layout::V1.data_offset() + pages * u64::from(BLOB_PAGE_SIZE)
            );

            // Every physical page sits exactly within one aligned 4096-byte disk page, with a valid
            // CRC record in its final 12 bytes.
            let data = &raw[usize::try_from(Layout::V1.data_offset()).unwrap()..];
            for (page, physical) in data.chunks_exact(Widen::widen(BLOB_PAGE_SIZE)).enumerate() {
                assert!(
                    crate::buffer::paged::validate_page_for_tests(physical),
                    "page {page} failed CRC validation at aligned boundary"
                );
            }

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// Submit opposite partition orders behind one blocked partition.
    /// Both batches must reserve the free one before either can run.
    #[test]
    fn test_batch_reserves_overlapping_partitions() {
        let cfg = iouring::Config::default().with_worker_threads(NZUsize!(1));
        let dir = cfg.storage_directory().clone();
        let storage_dir = dir.clone();

        iouring::Runner::new(cfg).start(|ctx| async move {
            for p in ["left", "right"] {
                for name in [b"a", b"b"] {
                    drop(ctx.open(p, name).await.unwrap());
                }
            }

            // Hold only left. A batch waiting for it must already own right.
            let (release, gate) = mpsc::channel();
            ctx.storage()
                .pool
                .submit_ordered("left", move |_turn| {
                    gate.recv_timeout(Duration::from_secs(10)).unwrap();
                })
                .unwrap();

            let item = |p: &str, name: &[u8]| (p.to_owned(), name.to_vec());
            let first = ctx
                .start_remove_many(vec![item("left", b"a"), item("right", b"a")], None)
                .await;

            let second = ctx
                .start_remove_many(vec![item("right", b"b"), item("left", b"b")], None)
                .await;

            // The scan must queue behind both batches, even on the free side.
            let mut scan = pin!(ctx.scan("right"));
            assert!(futures::poll!(&mut scan).is_pending());

            // Dropping the first ticket leaves both positions intact.
            // An unrelated open can still finish while left is blocked.
            drop(first);
            drop(ctx.open("other", b"x").await.unwrap());
            assert!(second.peek().is_none());

            for name in [b"a", b"b"] {
                assert!(storage_dir.join("right").join(hex(name)).exists());
            }

            release.send(()).unwrap();
            assert!(scan.await.unwrap().is_empty());
            second.await.unwrap();
            assert!(ctx.scan("left").await.unwrap().is_empty());
        });

        fs::remove_dir_all(dir).unwrap();
    }

    /// A completion waker can immediately need the batch's partitions.
    /// Check the turns from inside the callback, before the sender returns.
    #[test]
    fn test_batch_releases_turns_before_wake() {
        struct CheckTurns {
            pool: Arc<Pool>,
            observed: mpsc::Sender<bool>,
        }

        impl Wake for CheckTurns {
            fn wake(self: Arc<Self>) {
                let released = !self.pool.has_turn("a") && !self.pool.has_turn("b");
                self.observed.send(released).unwrap();
            }
        }

        let (storage, dir) = single_threaded_storage();
        for partition in ["a", "b"] {
            fs::create_dir(dir.join(partition)).unwrap();
            fs::write(dir.join(partition).join(hex(b"x")), []).unwrap();
        }

        // Fail the dependency first so the second batch can remove both files.
        for dependency in [Err(Error::WriteFailed), Ok(())] {
            let items = ["a", "b"].map(|p| (p.to_owned(), b"x".to_vec()));
            let (send, receive) = oneshot::channel();
            let after = Removal::submitted(async move { receive.await.unwrap() });
            let (mut batch, wait) = storage.dispatch_removals(items.into(), Some(after));

            // Cloning the first waker can reenter the same completion.
            let sibling = batch.clone();
            let waker = admitting_waker(move || assert!(sibling.peek().is_none()));
            assert!(
                batch
                    .poll_unpin(&mut Context::from_waker(&waker))
                    .is_pending()
            );

            // Replace it while the batch owns both turns.
            let (observed, released) = mpsc::channel();
            let waker = Waker::from(Arc::new(CheckTurns {
                pool: storage.pool.clone(),
                observed,
            }));
            assert!(
                batch
                    .poll_unpin(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(storage.pool.has_turn("a") && storage.pool.has_turn("b"));

            let success = dependency.is_ok();
            send.send(dependency).unwrap();
            assert!(wait.unwrap().now_or_never().is_some());

            assert!(released.recv_timeout(Duration::from_secs(10)).unwrap());
            assert_eq!(batch.now_or_never().unwrap().is_ok(), success);
        }

        storage.shutdown();
        fs::remove_dir_all(dir).unwrap();
    }

    /// A failed dependency frees granted turns and cancels queued ones,
    /// whether it fails before submission or after a partial grant.
    #[test]
    fn test_failed_batch_releases_reservations() {
        let (storage, dir) = single_threaded_storage();
        let items = [("a".to_owned(), vec![1]), ("b".to_owned(), vec![2])];
        let b = storage.pool.reserve_removals(&items[1..]).unwrap();

        // A known failure releases a immediately, without waiting for b
        // or asking the runtime to poll a task.
        let after = Removal::ready(Err(Error::WriteFailed));
        let (batch, wait) = storage.dispatch_removals(items.to_vec(), Some(after));
        assert!(wait.is_none());
        assert!(matches!(batch.peek(), Some(Err(Error::WriteFailed))));
        assert!(!storage.pool.has_turn("a"));

        // This time both partitions start busy. Grant only a before
        // failing the dependency. The original owner must keep b.
        let a = storage.pool.reserve_removals(&items[..1]).unwrap();
        let (send, receive) = oneshot::channel();
        let after = Removal::submitted(async move { receive.await.unwrap() });
        let (batch, wait) = storage.dispatch_removals(items.into(), Some(after));
        drop(a);
        assert!(storage.pool.has_turn("a"));

        send.send(Err(Error::WriteFailed)).unwrap();
        assert!(wait.unwrap().now_or_never().is_some());
        assert!(matches!(batch.peek(), Some(Err(Error::WriteFailed))));
        assert!(!storage.pool.has_turn("a"));
        assert!(storage.pool.has_turn("b"));

        drop(b);
        assert!(!storage.pool.has_turn("b"));
        storage.shutdown();
        fs::remove_dir_all(dir).unwrap();
    }

    /// An external dependency never takes a storage worker. Its exact
    /// error propagates across partition boundaries.
    #[test]
    fn test_dropped_batch_preserves_lineage() {
        let cfg = iouring::Config::default()
            .with_worker_threads(NZUsize!(1))
            .with_max_storage_threads(NZU32!(1));
        let dir = cfg.storage_directory().clone();

        iouring::Runner::new(cfg).start(|ctx| async move {
            for p in ["first", "second", "free"] {
                drop(ctx.open(p, b"a").await.unwrap());
            }

            let item = |p: &str| vec![(p.to_owned(), b"a".to_vec())];

            // Run the failure first so both blobs remain for the success case.
            for failed in [true, false] {
                let (send, gate) = oneshot::channel();
                let after = Removal::submitted(async move { gate.await.unwrap() });
                let first = ctx.start_remove_many(item("first"), Some(after)).await;
                let second = ctx.start_remove_many(item("second"), Some(first)).await;

                // Only the two partitions in the chain should be blocked.
                let mut scan = pin!(ctx.scan("second"));
                assert!(futures::poll!(&mut scan).is_pending());
                assert_eq!(ctx.scan("free").await.unwrap(), [b"a".to_vec()]);
                assert!(second.peek().is_none());

                if failed {
                    send.send(Err(Error::WriteFailed)).unwrap();
                    assert!(matches!(second.await, Err(Error::WriteFailed)));
                } else {
                    // No ticket remains to drive the successful chain.
                    drop(second);
                    send.send(Ok(())).unwrap();
                }

                assert_eq!(scan.await.unwrap().is_empty(), !failed);
                assert_eq!(ctx.scan("first").await.unwrap().is_empty(), !failed);
            }
        });

        fs::remove_dir_all(dir).unwrap();
    }

    /// A partial failure stops the batch. Later operations and the caller
    /// can observe that prefix before the retained file has closed.
    #[test]
    fn test_batch_failure_before_close() {
        let cfg = iouring::Config::default();
        let dir = cfg.storage_directory().clone();

        iouring::Runner::new(cfg).start(|ctx| async move {
            for name in [b"a", b"c"] {
                drop(ctx.open("p", name).await.unwrap());
            }

            // The missing middle name must stop the batch after removing a.
            let (closing, finish) = ctx.storage().pending.pause_close();
            let batch = ctx
                .start_remove_many(
                    [b"a", b"b", b"c"]
                        .map(|name| ("p".to_owned(), name.to_vec()))
                        .into(),
                    None,
                )
                .await;

            closing.await.unwrap();

            assert!(
                matches!(batch.peek(), Some(Err(Error::BlobMissing(p, name)))
                if p == "p" && name == hex(b"b"))
            );

            assert_eq!(ctx.scan("p").await.unwrap(), [b"c".to_vec()]);
            finish.send(()).unwrap();
        });

        fs::remove_dir_all(dir).unwrap();
    }

    /// Stop the runner between the first unlink and its directory sync.
    /// Shutdown must drain both this batch and a queued successor
    /// whose dependency was already complete at submission.
    #[test]
    fn test_shutdown_drains_batch_in_progress() {
        let cfg = iouring::Config::default().with_worker_threads(NZUsize!(1));
        let dir = cfg.storage_directory().clone();
        let partition = dir.join("p");
        fs::create_dir_all(&partition).unwrap();
        for name in [b"a", b"b", b"c", b"d"] {
            fs::write(partition.join(hex(name)), []).unwrap();
        }

        // Hold submission until the test owns the registry lock.
        let (send, ready) = mpsc::channel();
        let (start, gate) = oneshot::channel();
        let runner = thread::spawn(move || {
            iouring::Runner::new(cfg).start(|ctx| async move {
                let item = |name: &[u8]| ("p".to_owned(), name.to_vec());
                let mut ready = ctx.start_remove_many(vec![item(b"d")], None).await;
                (&mut ready).await.unwrap();

                let storage = ctx.storage();
                send.send((storage.pending.clone(), storage.pool.clone()))
                    .unwrap();

                gate.await.unwrap();

                let first = ctx
                    .start_remove_many(vec![item(b"a"), item(b"b")], None)
                    .await;

                // The sole runtime worker cannot poll a new dependency
                // waiter before root exit. Submit directly to storage.
                let second = ctx.start_remove_many(vec![item(b"c")], Some(ready)).await;
                (first, second)
            })
        });

        // Forget takes this lock after unlink and before fsync. No worker
        // needs the registry to accept the batch or close admission.
        let (pending, pool) = ready.recv_timeout(Duration::from_secs(10)).unwrap();
        let entries = pending.entries.lock();
        start.send(()).unwrap();
        pool.wait_for_shutdown();

        // The first unlink can finish. Its sync and all later unlinks
        // must still be blocked, including the second batch's removal.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while partition.join(hex(b"a")).try_exists().unwrap() {
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }

        assert!(partition.join(hex(b"b")).exists());
        assert!(partition.join(hex(b"c")).exists());
        assert!(!runner.is_finished());

        // Both accepted batches must drain before the runner returns.
        drop(entries);
        let (first, second) = runner.join().unwrap();
        assert!(matches!(first.peek(), Some(Ok(()))));
        assert!(matches!(second.peek(), Some(Ok(()))));
        assert!(!partition.join(hex(b"b")).exists());
        assert!(!partition.join(hex(b"c")).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// With one worker a batch must finish even when no close can run.
    /// Only queued closes can keep the directory locked after the job exits.
    #[rstest::rstest]
    #[case::small(40, false)]
    #[case::large(0, false)]
    #[case::mixed(Unlinked::LIMIT, false)]
    #[case::partial(0, true)]
    fn test_batch_handoff_with_one_worker(#[case] first_large: usize, #[case] fail: bool) {
        let (storage, dir) = single_threaded_storage();
        let pool = storage.pool.clone();
        let partition = dir.join("p");
        fs::create_dir(&partition).unwrap();
        let paths: Vec<_> = (0..40u8).map(|i| partition.join(hex(&[i]))).collect();
        for (i, path) in paths.iter().enumerate() {
            let size = if i < first_large {
                4096
            } else {
                MIN_HANDOFF_BYTES
            };
            File::create(path).unwrap().set_len(size).unwrap();
        }
        let contender = File::options().write(true).open(dir.join(".hold")).unwrap();

        // Queue the batch and a foreground job while the worker is
        // paused. Seal the pool before the batch starts handing off files.
        let resume = futures::executor::block_on(pool.pause());
        let mut items: Vec<_> = (0..40u8).map(|i| ("p".to_owned(), vec![i])).collect();
        if fail {
            items.insert(25, ("p".to_owned(), b"missing".to_vec()));
        }
        let (batch, wait) = storage.dispatch_removals(items, None);
        assert!(wait.is_none());
        drop(storage);

        let (send, entered) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        pool.submit(move || {
            send.send(()).unwrap();
            gate.recv_timeout(Duration::from_secs(10)).unwrap();
        })
        .unwrap();
        let stopping = pool.clone();
        let stopped = thread::spawn(move || stopping.shutdown());
        pool.wait_for_shutdown();
        resume.send(()).unwrap();

        // The queues alternate. At most one deferred close has run
        // before the foreground job. Overflow closed inside the batch.
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        if fail {
            assert!(matches!(batch.peek(), Some(Err(Error::BlobMissing(_, _)))));
            assert!(!paths[24].exists());
            assert!(paths[25].exists());
        } else {
            assert!(matches!(batch.peek(), Some(Ok(()))));
        }

        let held: Vec<_> = paths.iter().map(|p| removed_descriptors(p)).collect();
        assert!(held.iter().sum::<usize>() <= Unlinked::LIMIT);
        if first_large < paths.len() {
            assert!(held[..first_large].iter().all(|&n| n == 0));
            assert_eq!(held[first_large + 1], 1);
            assert_eq!(held[first_large + 20], 0);
            assert!(matches!(
                contender.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
        } else {
            assert_eq!(held.iter().sum::<usize>(), 0);
        }

        release.send(()).unwrap();
        stopped.join().unwrap();
        assert!(paths.iter().all(|p| removed_descriptors(p) == 0));
        contender.try_lock().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// Both a large last file and a full close queue leave the usual
    /// tail of descriptors with the worker until after it reports success.
    #[rstest::rstest]
    #[case::large_last(false)]
    #[case::full_queue(true)]
    fn test_batch_retains_files_without_overlap(#[case] full: bool) {
        let (storage, dir) = test_storage(NZU32!(2));
        let partition = dir.join("p");
        fs::create_dir(&partition).unwrap();
        let items: Vec<_> = (0..40u8).map(|i| ("p".to_owned(), vec![i])).collect();
        let paths: Vec<_> = items
            .iter()
            .map(|(_, name)| partition.join(hex(name)))
            .collect();
        for (i, path) in paths.iter().enumerate() {
            let size = if full || i + 1 == paths.len() {
                MIN_HANDOFF_BYTES
            } else {
                4096
            };
            File::create(path).unwrap().set_len(size).unwrap();
        }

        // Occupy the only background slot while the other worker runs
        // the batch. No deferred file can disappear during the checks.
        let (entered, release) = storage.pool.pause_close();
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        if full {
            // Register all the opens before dropping any of them so that
            // no later open can pick up an earlier close.
            for _ in 0..Unlinked::LIMIT {
                assert!(storage.pool.opened().is_none());
            }
            for _ in 0..Unlinked::LIMIT {
                storage.pool.close(Files::new(
                    File::open("/dev/null").unwrap(),
                    storage.hold.clone(),
                ));
            }
        }

        let (closing, finish) = storage.pending.pause_close();
        let (batch, wait) = storage.dispatch_removals(items, None);
        assert!(wait.is_none());
        futures::executor::block_on(closing).unwrap();
        assert!(matches!(batch.peek(), Some(Ok(()))));
        let first = paths.len() - Unlinked::LIMIT;
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(removed_descriptors(path), usize::from(index >= first));
        }

        finish.send(()).unwrap();
        release.send(()).unwrap();
        storage.shutdown();
        fs::remove_dir_all(dir).unwrap();
    }

    /// A completed ticket frees its turns, but the runner cannot release
    /// the directory or return while the worker is still closing files.
    #[test]
    fn test_shutdown_drains_batch_closes() {
        let cfg = iouring::Config::default();
        let dir = cfg.storage_directory().clone();

        // Seed more names than the batch can hold open, without any
        // other blob handles whose own closes might still be pending.
        let partition = dir.join("p");
        fs::create_dir_all(&partition).unwrap();
        let paths: Vec<_> = (0..40u8).map(|i| partition.join(hex(&[i]))).collect();
        for path in &paths {
            fs::write(path, []).unwrap();
        }

        let (send, ready) = mpsc::channel();
        let runner = thread::spawn(move || {
            iouring::Runner::new(cfg).start(|ctx| async move {
                let (closing, finish) = ctx.storage().pending.pause_close();
                let removals = (0..40u8).map(|i| ("p".to_owned(), vec![i])).collect();
                let batch = ctx.start_remove_many(removals, None).await;

                // The ticket and a successor can finish while close is paused.
                closing.await.unwrap();
                batch.await.unwrap();
                assert!(ctx.scan("p").await.unwrap().is_empty());
                send.send((ctx.storage().pool.clone(), finish)).unwrap();
            });
        });

        let (pool, finish) = ready.recv_timeout(Duration::from_secs(10)).unwrap();
        pool.wait_for_shutdown();

        // Shutdown still owns the directory and the last retained files.
        let contender = File::options().write(true).open(dir.join(".hold")).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));

        let held: usize = paths.iter().map(|p| removed_descriptors(p)).sum();
        assert!((1..=16).contains(&held));
        assert!(!runner.is_finished());

        finish.send(()).unwrap();
        runner.join().unwrap();
        assert!(paths.iter().all(|p| removed_descriptors(p) == 0));
        contender.try_lock().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// An unresolved dependency and its explicit dependents cannot keep
    /// the directory locked during shutdown.
    #[test]
    fn test_shutdown_abandons_waiting_batches() {
        let cfg = iouring::Config::default().with_worker_threads(NZUsize!(1));
        let dir = cfg.storage_directory().clone();

        let (first, second, ctx) = iouring::Runner::new(cfg).start(|ctx| async move {
            for name in [b"a", b"b"] {
                drop(ctx.open("p", name).await.unwrap());
            }

            for name in [b"c", b"d"] {
                drop(ctx.open("q", name).await.unwrap());
            }

            // Neither batch can run without the external result.
            let after = Removal::submitted(std::future::pending());
            let first = ctx
                .start_remove_many(vec![("p".into(), b"a".to_vec())], Some(after))
                .await;

            let second = ctx
                .start_remove_many(
                    vec![("p".into(), b"b".to_vec()), ("q".into(), b"c".to_vec())],
                    Some(first.clone()),
                )
                .await;

            // The second batch owns q while waiting on p. Cancelling
            // its waiter must pass q to this already accepted removal.
            assert!(ctx.remove("q", Some(b"d")).now_or_never().is_none());
            (first, second, ctx)
        });

        // A new submission through the escaped context is also refused.
        let late = futures::executor::block_on(
            ctx.start_remove_many(vec![("p".into(), b"a".to_vec())], None),
        );

        for removal in [first, second, late] {
            assert!(matches!(removal.peek(), Some(Err(Error::Closed))));
        }

        // Only the independent removal of d was accepted for execution.
        drop(ctx);
        for name in [b"a", b"b"] {
            assert!(dir.join("p").join(hex(name)).exists());
        }

        assert!(dir.join("q").join(hex(b"c")).exists());
        assert!(!dir.join("q").join(hex(b"d")).exists());

        let contender = File::options().write(true).open(dir.join(".hold")).unwrap();
        contender.try_lock().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// Use the public context so the shared suite exercises background
    /// batch submission and runner-owned dependency waits.
    #[test]
    fn test_iouring_storage() {
        let cfg = iouring::Config::default();
        let dir = cfg.storage_directory().clone();

        iouring::Runner::new(cfg).start(|context| async move {
            run_storage_tests(context.child("tests"), context).await;
        });

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_blob_header_handling() {
        iouring::Runner::default().start(|_| async {
            // Verify header creation, logical offsets, resize, and reopen.
            let (storage, storage_directory) = create_test_storage();

            // Test 1: New blob (V1 by default) returns logical size 0 and correct application version
            let (blob, size) = storage.open("partition", b"test").await.unwrap();
            assert_eq!(size, 0, "new blob should have logical size 0");

            // Verify raw file holds one header page
            let data_offset = Layout::V1.data_offset();
            let file_path = storage_directory.join("partition").join(hex(b"test"));
            let metadata = std::fs::metadata(&file_path).unwrap();
            assert_eq!(
                metadata.len(),
                data_offset,
                "raw file should have a full header page"
            );

            // Test 2: Write at logical offset 0 stores at the data offset
            let data = b"hello world";
            blob.write_at(0, data.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Verify raw file size
            let metadata = std::fs::metadata(&file_path).unwrap();
            assert_eq!(metadata.len(), data_offset + data.len() as u64);

            // Verify raw file layout
            let raw_content = std::fs::read(&file_path).unwrap();
            assert_eq!(&raw_content[..Header::MAGIC_LENGTH], &Layout::V1.magic());
            // Header version (bytes 4-5) and App version (bytes 6-7)
            assert_eq!(
                &raw_content[4..6],
                &Layout::V1.layout_version().to_be_bytes()
            );
            // Data should start at the data offset
            assert_eq!(&raw_content[data_offset as usize..], data);

            // Test 3: Read at logical offset 0 returns data from the data offset
            let read_buf = blob
                .read_at(0, data.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read_buf, data);

            // Test 4: Resize with logical length
            blob.resize(5).await.unwrap();
            blob.sync().await.unwrap();
            let metadata = std::fs::metadata(&file_path).unwrap();
            assert_eq!(
                metadata.len(),
                data_offset + 5,
                "resize(5) should leave 5 raw bytes past the header page"
            );

            // resize(0) should leave only the header page
            blob.resize(0).await.unwrap();
            blob.sync().await.unwrap();
            let metadata = std::fs::metadata(&file_path).unwrap();
            assert_eq!(
                metadata.len(),
                data_offset,
                "resize(0) should leave only the header page"
            );

            // Test 5: Reopen existing blob preserves header and returns correct logical size
            blob.write_at(0, b"test data".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            let (blob2, size2) = storage.open("partition", b"test").await.unwrap();
            assert_eq!(size2, 9, "reopened blob should have logical size 9");
            let read_buf = blob2
                .read_at(0, 9, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read_buf, b"test data");
            drop(blob2);

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_blob_magic_mismatch() {
        iouring::Runner::default().start(|_| async {
            // Verify opening a blob with an invalid runtime header fails as corrupt.
            let (storage, storage_directory) = create_test_storage();

            // Create the partition directory
            let partition_path = storage_directory.join("partition");
            std::fs::create_dir_all(&partition_path).unwrap();

            // Manually create a file whose magic bytes are foreign (not a prefix of any
            // canonical header, so not a torn creation)
            let bad_magic_path = partition_path.join(hex(b"bad_magic"));
            std::fs::write(&bad_magic_path, b"XXXXXXXX").unwrap();

            // Opening should fail with corrupt error
            let err = storage
                .open("partition", b"bad_magic")
                .await
                .err()
                .expect("bad magic should fail");
            assert!(
                err.to_string().starts_with(
                    "blob corrupt: partition/6261645f6d61676963 reason: invalid magic"
                )
            );

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_blob_partial_header_reset() {
        iouring::Runner::default().start(|_| async {
            // Any file shorter than a header prelude must reset to a valid, empty blob on open
            // rather than fail as corrupt.
            let (storage, storage_directory) = create_test_storage();
            let partition_path = storage_directory.join("partition");
            std::fs::create_dir_all(&partition_path).unwrap();

            for prefix_len in 0..Header::PRELUDE_SIZE {
                let name = format!("short_{prefix_len}");
                let path = partition_path.join(hex(name.as_bytes()));
                // Seed a file shorter than a full header.
                std::fs::write(&path, vec![0u8; prefix_len]).unwrap();

                let (blob, size) = storage
                    .open("partition", name.as_bytes())
                    .await
                    .expect("interrupted create should recover, not fail");
                assert_eq!(size, 0, "recovered blob should be empty");
                drop(blob);

                // The recovered blob is a valid header-only file and reopens cleanly.
                let raw = std::fs::read(&path).unwrap();
                assert_eq!(
                    raw.len(),
                    Layout::V1.data_offset() as usize,
                    "recovered blob should be header-only"
                );
                assert_eq!(&raw[..Header::MAGIC_LENGTH], &Layout::V1.magic());
                storage
                    .open("partition", name.as_bytes())
                    .await
                    .expect("reopen after recovery should succeed");
            }

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_vectored_write_preserves_byte_order() {
        iouring::Runner::default().start(|_| async {
            // Verify the vectored submission preserves byte order across buffers.
            let (storage, storage_directory) = create_test_storage();

            let (blob, _) = storage.open("partition", b"vectest").await.unwrap();
            blob.resize(200).await.unwrap();

            // Write multiple buffers in one vectored call.
            let mut bufs = crate::IoBufs::default();
            bufs.append(crate::IoBuf::from(vec![0xAAu8; 80]));
            bufs.append(crate::IoBuf::from(vec![0xBBu8; 80]));
            blob.write_at(0, bufs, WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Read back and verify.
            let data = blob
                .read_at(0, 160, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(&data.as_ref()[..80], &[0xAAu8; 80]);
            assert_eq!(&data.as_ref()[80..], &[0xBBu8; 80]);

            drop(blob);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_read_at_reports_eof_when_blob_is_too_short() {
        iouring::Runner::default().start(|_| async {
            // Verify read-at returns `BlobInsufficientLength` when the kernel reports EOF mid-read.
            let (storage, storage_directory) = create_test_storage();

            // Persist fewer bytes than the upcoming read requests so the wrapper
            // encounters EOF after the header-adjusted offset has already started reading.
            let (blob, _) = storage.open("partition", b"short").await.unwrap();
            blob.write_at(0, b"abc".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // The wrapper should surface this as an insufficient-length error instead
            // of silently returning a short buffer.
            let err = blob
                .read_at(0, 5, ReadOptions::DONT_CACHE)
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "blob insufficient length");

            drop(blob);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_read_at_buf_preserves_multichunk_layout() {
        iouring::Runner::default().start(|_| async {
            // Verify multi-chunk caller buffers keep their shape after the temporary-buffer fallback.
            let (storage, storage_directory) = create_test_storage();

            let (blob, _) = storage.open("partition", b"multichunk").await.unwrap();
            blob.write_at(0, b"hello world".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Use a two-chunk destination so the read path must rebuild the original
            // chunk layout after reading through a temporary contiguous buffer.
            let bufs =
                IoBufsMut::from(vec![IoBufMut::with_capacity(5), IoBufMut::with_capacity(6)]);
            let read = blob
                .read_at_buf(0, 11, bufs, ReadOptions::DONT_CACHE)
                .await
                .unwrap();

            // Check the original chunk boundaries as well as the returned bytes.
            let mut chunks = [IoSlice::new(&[]); 2];
            assert_eq!(read.chunks_vectored(&mut chunks), 2);
            assert_eq!(&*chunks[0], b"hello");
            assert_eq!(&*chunks[1], b" world");

            drop(blob);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_zero_length_read_and_write_short_circuit() {
        futures::executor::block_on(async {
            // No io_uring worker is installed, so any attempted registration would panic.
            let (storage, storage_directory) = create_test_storage();

            let (blob, size) = storage.open("partition", b"empty").await.unwrap();
            assert_eq!(size, 0);

            // Zero-length operations should succeed immediately and preserve the empty blob.
            blob.write_at(0, IoBufs::default(), WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(0, IoBuf::default(), WriteOptions::default())
                .await
                .unwrap();
            blob.write_at(0, Vec::<u8>::new(), WriteOptions::default())
                .await
                .unwrap();

            // Empty reads also succeed beyond EOF without probing cache-hint support.
            let empty = blob.read_at(1, 0, ReadOptions::DONT_CACHE).await.unwrap();
            assert!(empty.is_empty());
            let _ = blob
                .read_at_buf(
                    0,
                    0,
                    IoBufsMut::from(IoBufMut::with_capacity(8)),
                    ReadOptions::DONT_CACHE,
                )
                .await
                .unwrap();

            drop(blob);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_scan_rejects_non_file_entries() {
        iouring::Runner::default().start(|_| async {
            // Verify partition scans reject unexpected directory contents as corruption.
            let (storage, storage_directory) = create_test_storage();

            // Inject a nested directory where `scan` expects only regular blob files.
            let partition = storage_directory.join("partition");
            std::fs::create_dir_all(partition.join("nested")).unwrap();

            // The wrapper should treat the partition as corrupt rather than silently skipping it.
            let err = storage.scan("partition").await.unwrap_err();
            assert_eq!(err.to_string(), "partition corrupt: partition");

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_remove_reports_missing_targets() {
        iouring::Runner::default().start(|_| async {
            // Verify wrapper-level remove errors distinguish missing partitions from missing blobs.
            let (storage, storage_directory) = create_test_storage();

            // Removing a missing partition should fail before any blob-specific path logic runs.
            let err = storage.remove("missing", None).await.unwrap_err();
            assert_eq!(err.to_string(), "partition missing: missing");

            // Once the partition exists, removing an absent blob should surface the
            // more specific `BlobMissing` error instead.
            std::fs::create_dir_all(storage_directory.join("partition")).unwrap();
            let err = storage
                .remove("partition", Some(b"missing"))
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "blob missing: partition/6d697373696e67");

            // A removal that fails for another reason is not reported as a missing blob.
            std::fs::create_dir(storage_directory.join("partition").join(hex(b"directory")))
                .unwrap();
            let err = storage
                .remove("partition", Some(b"directory"))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Io(_)), "{err}");

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// The caller can observe the removal and another thread can recreate the name while
    /// the worker still holds the unlinked file open.
    #[test]
    fn test_remove_releases_namespace_before_blob_closes() {
        let (storage, storage_directory) = create_test_storage();
        let path = storage_directory.join("partition").join(hex(b"blob"));
        drop(futures::executor::block_on(storage.open("partition", b"blob")).unwrap());

        // Hold the removal between delivering its result and closing the blob.
        let (mut entering, release) = storage.pending.pause_close();
        let (removed, removal) = mpsc::channel();
        let remover = thread::spawn({
            let storage = storage.clone();
            move || {
                let result =
                    futures::executor::block_on(storage.remove("partition", Some(b"blob")));
                removed.send(result).unwrap();
            }
        });
        removal
            .recv_timeout(Duration::from_secs(10))
            .expect("the removal must report before its close")
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while entering.try_recv().is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "removal must close its blob"
            );
            thread::yield_now();
        }
        assert!(removed_descriptors(&path) >= 1);

        // Another thread recreates the removed name and scans the partition while the blob is
        // open.
        let (tx, rx) = std::sync::mpsc::channel();
        let opener = thread::spawn({
            let storage = storage.clone();
            move || {
                let opened = futures::executor::block_on(storage.open("partition", b"blob"));
                let names = futures::executor::block_on(storage.scan("partition"));
                tx.send((opened.unwrap().1, names.unwrap())).unwrap();
            }
        });
        let (len, names) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the namespace must be free while the removed blob is open");
        assert_eq!(len, 0);
        assert_eq!(names, vec![b"blob".to_vec()]);
        release.send(()).unwrap();
        remover.join().unwrap();
        opener.join().unwrap();

        // Shutdown drains the close that owned the last descriptor.
        storage.shutdown();
        assert_eq!(removed_descriptors(&path), 0);
        drop(storage);
        let _ = std::fs::remove_dir_all(&storage_directory);
    }

    #[test]
    fn test_scan_ignores_non_utf8_file_names() {
        iouring::Runner::default().start(|_| async {
            // Verify partition scans ignore entries whose names cannot be represented as UTF-8.
            let (storage, storage_directory) = create_test_storage();

            let partition = storage_directory.join("partition");
            std::fs::create_dir_all(&partition).unwrap();

            // Create a valid file entry with a non-UTF8 name so `scan` exercises
            // the branch that skips names it cannot decode.
            let invalid_name = OsString::from_vec(vec![0xff, 0xfe, 0xfd]);
            std::fs::write(partition.join(invalid_name), []).unwrap();

            let scanned = storage.scan("partition").await.unwrap();
            assert!(scanned.is_empty());

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_scan_rejects_non_hex_file_names() {
        iouring::Runner::default().start(|_| async {
            // Verify partition scans reject UTF-8 entries that are not valid blob names.
            let (storage, storage_directory) = create_test_storage();

            let partition = storage_directory.join("partition");
            std::fs::create_dir_all(&partition).unwrap();

            // Create a file whose name is valid UTF-8 but not valid hex.
            std::fs::write(partition.join("not-hex"), []).unwrap();

            let err = storage.scan("partition").await.unwrap_err();
            assert_eq!(err.to_string(), "partition corrupt: partition");

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_scan_rejects_non_canonical_hex_file_names() {
        iouring::Runner::default().start(|_| async {
            // The filename must contain a whole number of bytes in lowercase hex.
            for bad_name in ["f", "0x626c6f62", "0X626C6F62", " 626c6f62", "626C6F62"] {
                let (storage, storage_directory) = create_test_storage();

                let partition = storage_directory.join("partition");
                std::fs::create_dir_all(&partition).unwrap();
                std::fs::write(partition.join(bad_name), []).unwrap();

                let err = match storage.scan("partition").await {
                    Ok(_) => panic!("scan should have failed for filename {bad_name:?}"),
                    Err(err) => err,
                };
                assert_eq!(
                    err.to_string(),
                    "partition corrupt: partition",
                    "filename {bad_name:?} should be rejected as corrupt",
                );

                let _ = std::fs::remove_dir_all(&storage_directory);
            }
        });
    }

    #[test]
    fn test_open_reports_partition_creation_failure() {
        iouring::Runner::default().start(|_| async {
            // Verify opening a blob reports partition-creation failures when the
            // partition path is occupied by a regular file. (An unusable storage
            // root fails Storage::new itself, when the directory hold is
            // acquired.)
            let storage_directory = create_test_directory();
            std::fs::write(storage_directory.join("partition"), b"not a directory").unwrap();

            let storage = Storage::new(Config {
                storage_directory: storage_directory.clone(),
                blob_layouts: Layout::ALL,
                max_threads: NZU32!(2),
                keep_alive: NZDuration!(Duration::from_secs(10)),
            });

            let err = storage
                .open("partition", b"blob")
                .await
                .err()
                .expect("occupied partition path should fail");
            assert_eq!(err.to_string(), "partition creation failed: partition");

            // A lookup error at the partition is still a partition failure.
            std::os::unix::fs::symlink("loop", storage_directory.join("loop")).unwrap();
            assert!(matches!(
                storage.open("loop", b"blob").await,
                Err(Error::PartitionCreationFailed(partition)) if partition == "loop"
            ));

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_open_reports_blob_open_failure_for_directory_path() {
        iouring::Runner::default().start(|_| async {
            // Verify opening a blob reports `BlobOpenFailed` when the blob path
            // already exists as a directory instead of a regular file.
            let storage_directory = create_test_directory();
            let partition = storage_directory.join("partition");
            let blob_name = hex(b"blob");

            // Pre-create the would-be blob path as a directory so `OpenOptions`
            // fails once the wrapper reaches the open call.
            std::fs::create_dir_all(partition.join(&blob_name)).unwrap();

            let storage = Storage::new(Config {
                storage_directory: storage_directory.clone(),
                blob_layouts: Layout::ALL,
                max_threads: NZU32!(2),
                keep_alive: NZDuration!(Duration::from_secs(10)),
            });

            let err = storage
                .open("partition", b"blob")
                .await
                .err()
                .expect("opening a directory as a blob should fail");
            assert!(
                err.to_string()
                    .starts_with(&format!("blob open failed: partition/{blob_name} error:"))
            );

            // ENOTDIR can also come from a broken link below a valid
            // partition. That is an error opening the blob itself.
            fs::write(partition.join("file"), []).unwrap();
            std::os::unix::fs::symlink("file/child", partition.join(hex(b"link"))).unwrap();
            assert!(matches!(
                storage.open("partition", b"link").await,
                Err(Error::BlobOpenFailed(_, _, _))
            ));

            // The same loop under an existing partition belongs to the blob.
            let path = partition.join(hex(b"loop"));
            std::os::unix::fs::symlink(&path, &path).unwrap();
            assert!(matches!(
                storage.open("partition", b"loop").await,
                Err(Error::BlobOpenFailed(_, _, _))
            ));

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// The same EACCES can mean that the partition cannot be reached
    /// or that its directory exists but cannot be written.
    #[test]
    fn test_open_reports_permission_errors_at_the_failing_level() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            let partition = directory.join("partition");
            fs::create_dir(&partition).unwrap();

            // First make the partition unreachable through its parent.
            let original = fs::metadata(&directory).unwrap().permissions();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o600)).unwrap();

            // A privileged runner can bypass the missing search permission.
            let denied = fs::metadata(&partition)
                .is_err_and(|error| error.kind() == ErrorKind::PermissionDenied);
            if denied {
                assert!(matches!(
                    storage.open("partition", b"blob").await,
                    Err(Error::PartitionCreationFailed(_))
                ));
            }
            fs::set_permissions(&directory, original).unwrap();

            // Then allow directory lookup but deny creating a blob in it.
            if denied {
                fs::set_permissions(&partition, fs::Permissions::from_mode(0o500)).unwrap();
                assert!(matches!(
                    storage.open("partition", b"blob").await,
                    Err(Error::BlobOpenFailed(_, _, _))
                ));
            }
        });

        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_write_range_overflow_before_registration() {
        for options in [WriteOptions::default(), WriteOptions::SYNC] {
            for chunks in [IOVEC_BATCH_SIZE + 1, 1, 2] {
                iouring::Runner::default().start(|_| async {
                    let (storage, directory) = create_test_storage();
                    let (blob, _) = storage.open("partition", b"range").await.unwrap();
                    let completed = storage.pending.completions();

                    // The physical offset must never become io_uring's current
                    // file-position sentinel, including writes needing restaging.
                    let offset = u64::MAX - blob.data_offset;
                    assert!(matches!(
                        blob.write_at(offset, IoBufs::default(), options).await,
                        Err(Error::OffsetOverflow)
                    ));
                    let bufs = (0..chunks).map(|_| IoBuf::from(b"x")).collect::<IoBufs>();
                    assert!(matches!(
                        blob.write_at(offset, bufs, options).await,
                        Err(Error::OffsetOverflow)
                    ));

                    // The signed file extent must also fit, including writes
                    // that would cross it during a later partial submission.
                    let last = i64::MAX as u64;
                    for physical in [last - (Widen::widen(chunks) - 1), last + 1] {
                        let bufs = (0..chunks).map(|_| IoBuf::from(b"x")).collect::<IoBufs>();
                        assert!(
                            matches!(
                                blob.write_at(physical - blob.data_offset, bufs, options)
                                    .await,
                                Err(Error::OffsetOverflow)
                            ),
                            "physical={physical} chunks={chunks} options={options:?}"
                        );
                        assert!(!blob.shared.is_dirty());
                        assert!(blob.shared.retained_failure().is_none());
                    }

                    drop(blob);
                    let (blob, size) = storage.open("partition", b"range").await.unwrap();
                    assert_eq!(size, 0);
                    assert_eq!(storage.pending.completions(), completed);
                    blob.write_at(0, b"ok", WriteOptions::SYNC).await.unwrap();
                    drop(blob);
                    drop(storage);
                    std::fs::remove_dir_all(directory).unwrap();
                });
            }
        }
    }

    #[test]
    fn test_read_range_overflow_before_registration() {
        iouring::Runner::default().start(|_| async {
            let (storage, directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"read_range").await.unwrap();
            let sentinel = u64::MAX - blob.data_offset;

            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                // Empty reads need no physical offset, including the sentinel.
                assert!(blob.read_at(sentinel, 0, options).await.unwrap().is_empty());
                for (offset, len) in [(sentinel, 1), (sentinel - 1, 2)] {
                    assert!(matches!(
                        blob.read_at(offset, len, options).await,
                        Err(Error::OffsetOverflow)
                    ));
                }
            }

            // Batches of only empty ranges read nothing either.
            let empty = [(0, 0), (5, 0)];
            let expected = vec![Vec::<u8>::new(); 2];
            assert_eq!(
                collect_many(&blob, &empty, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                collect_started(&blob, &empty, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );

            // No uncached read opened the direct descriptor.
            assert!(blob.shared.direct_slot_empty());

            drop(blob);
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn test_blob_offset_overflow_guards() {
        iouring::Runner::default().start(|_| async {
            // Verify logical offsets are checked before any filesystem or io_uring work.
            let (storage, storage_directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"overflow").await.unwrap();

            // Each operation adds the runtime header size internally, so using the
            // maximum logical offset must fail before any request is submitted.
            assert_eq!(
                blob.read_at(u64::MAX, 1, ReadOptions::default())
                    .await
                    .unwrap_err()
                    .to_string(),
                "offset overflow"
            );
            assert_eq!(
                blob.read_at(u64::MAX, 0, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap_err()
                    .to_string(),
                "offset overflow"
            );
            assert_eq!(
                blob.read_at(i64::MAX as u64, 1, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap_err()
                    .to_string(),
                "offset overflow"
            );
            assert_eq!(
                blob.write_at(u64::MAX, b"x".to_vec(), WriteOptions::default())
                    .await
                    .unwrap_err()
                    .to_string(),
                "offset overflow"
            );
            assert_eq!(
                blob.resize(u64::MAX).await.unwrap_err().to_string(),
                "offset overflow"
            );

            drop(blob);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_sync_dir_reports_missing_directory() {
        iouring::Runner::default().start(|_| async {
            // Verify directory fsync reports missing paths through the open-failure wrapper.
            let storage_directory = create_test_directory();
            let missing = storage_directory.join("missing");

            let err = sync_dir(&missing).expect_err("missing directory should fail");
            assert!(err.to_string().starts_with(&format!(
                "blob open failed: {}/directory error:",
                missing.to_string_lossy()
            )));

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_resize_reports_kernel_error() {
        iouring::Runner::default().start(|_| async {
            // Verify resize preserves its storage-specific wrapper and the kernel's errno when
            // the underlying descriptor is a socket rather than a regular file.
            let storage_directory = create_test_directory();
            let (socket, _peer) = UnixStream::pair().unwrap();
            let file = File::from(OwnedFd::from(socket));
            let blob = test_blob(
                file,
                Hold::acquire(&storage_directory).unwrap(),
                Layout::V0.data_offset(),
                Arc::new(Pending::default())
                    .admit("partition", b"blob", false)
                    .unwrap()
                    .0,
            );

            // A length the file cannot represent fails before the kernel, without recording a
            // mutation.
            let limit = i64::MAX as u64 - blob.data_offset;
            for len in [limit + 1, u64::MAX] {
                assert!(matches!(blob.resize(len).await, Err(Error::OffsetOverflow)));
            }
            assert!(!blob.shared.is_dirty());

            // Truncating a socket-backed file descriptor fails in the kernel, including at the
            // largest representable length, letting the wrapper expose `BlobResizeFailed`.
            for len in [limit, 0] {
                let err = blob
                    .resize(len)
                    .await
                    .expect_err("resize should fail on a socket fd");
                assert!(err.to_string().starts_with(&format!(
                    "blob resize failed: partition/{} error:",
                    hex(b"blob")
                )));
                assert!(matches!(
                    &err,
                    Error::BlobResizeFailed(_, _, error)
                        if error.raw_os_error() == Some(libc::EINVAL)
                ));
            }
            assert!(blob.shared.is_dirty());

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// A failed resize leaves its mutation uncovered without poisoning the open, whether it is
    /// awaited, orphaned, or rejected by a closing worker. Later barriers still run and succeed,
    /// and the next open of the name is admitted to flush the debt.
    #[test]
    fn test_resize_failure_leaves_debt() {
        // Awaited: every later barrier reaches the kernel and succeeds, and none covers the
        // failed mutation.
        iouring::Runner::default().start(|_| async {
            let directory = create_test_directory();
            let pending = Arc::new(Pending::default());
            let blob = read_only_blob(&directory, &pending);
            assert!(matches!(
                blob.resize(0).await,
                Err(Error::BlobResizeFailed(_, _, error))
                    if error.raw_os_error() == Some(libc::EINVAL)
            ));
            assert!(blob.shared.is_dirty());
            assert!(blob.shared.retained_failure().is_none());
            blob.sync().await.unwrap();
            blob.start_sync().await.await.unwrap();
            assert_eq!(blob.shared.skipped_syncs(), 0);
            assert!(blob.shared.is_dirty());
            drop(blob);
            let _ = std::fs::remove_dir_all(&directory);
        });

        // Orphaned: the ring settles the failure at its CQE, and the name keeps only the debt.
        let directory = create_test_directory();
        let pending = Arc::new(Pending::default());
        let blob = read_only_blob(&directory, &pending);
        iouring::Runner::default().start(|_| async move {
            let mut resize = Box::pin(blob.resize(0));
            assert!(futures::poll!(resize.as_mut()).is_pending());
            drop(resize);
            drop(blob);
        });
        assert!(pending.owes("partition", b"blob"));
        assert!(pending.admit("partition", b"blob", true).is_ok());
        std::fs::remove_dir_all(directory).unwrap();

        // A worker that closed before accepting the resize leaves the file unchanged and the
        // mutation uncovered.
        iouring::Runner::default().start(|_| async {
            let (storage, directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"rejected").await.unwrap();
            let path = directory.join("partition").join(hex(b"rejected"));
            let raw = fs::metadata(&path).unwrap().len();
            close_current_worker();
            assert!(matches!(
                blob.resize(5).await,
                Err(Error::BlobResizeFailed(..))
            ));
            assert_eq!(fs::metadata(&path).unwrap().len(), raw);
            assert!(blob.shared.is_dirty());
            assert_eq!(blob.shared.begin_sync(), 0);
            assert!(blob.shared.retained_failure().is_none());
            drop(blob);
            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Resizes dropped by their caller before any driver service finish at shutdown in
    /// registration order, including those queued behind a full ring, and keep the file and
    /// directory hold until they do.
    #[test]
    fn test_orphaned_resize_finishes_at_shutdown() {
        let (storage, directory) = create_test_storage();
        let pool = storage.pool.clone();
        let (blob, _) =
            futures::executor::block_on(storage.open("partition", b"orphaned")).unwrap();
        let raw = blob.data_offset;
        drop(storage);
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();

        iouring::Runner::new(
            iouring::Config::default()
                .with_ring_size(NZU32!(1))
                .with_storage_queue_depth(NZU32!(1)),
        )
        .start(|_| async {
            // With a ring of one, each resize waits for the one before it to complete.
            let mut resizes = Vec::new();
            for len in [50, 100, 7] {
                let mut resize = Box::pin(blob.resize(len));
                assert!(futures::poll!(resize.as_mut()).is_pending());
                resizes.push(resize);
            }
            drop(resizes);
            drop(blob);
            assert!(matches!(
                contender.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
        });

        // The standalone storage instance owns its own close queue.
        pool.shutdown();

        // The runner returned, so the orphaned resizes landed in order and released their hold.
        contender
            .try_lock()
            .expect("retired request must release its hold");
        let path = directory.join("partition").join(hex(b"orphaned"));
        assert_eq!(fs::metadata(path).unwrap().len(), raw + 7);
        drop(contender);
        let _ = fs::remove_dir_all(directory);
    }

    /// The first poll of a resize registers it without truncating inline. A barrier covers only
    /// the resizes that completed before it began, whether the resize is awaited first or still
    /// pending when the barrier is issued.
    #[test]
    fn test_resize_sync_ordering() {
        iouring::Runner::default().start(|_| async {
            let (storage, directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"ordering").await.unwrap();
            let path = directory.join("partition").join(hex(b"ordering"));
            let raw = fs::metadata(&path).unwrap().len();

            // The first poll leaves the file unchanged, and the resize lands once awaited, here
            // past 32-bit offsets.
            let mut resize = Box::pin(blob.resize(5 << 30));
            assert!(futures::poll!(resize.as_mut()).is_pending());
            assert_eq!(fs::metadata(&path).unwrap().len(), raw);
            resize.await.unwrap();
            assert_eq!(fs::metadata(&path).unwrap().len(), raw + (5 << 30));

            // A completed resize is covered by the next barrier, which is not skipped.
            assert!(blob.shared.is_dirty());
            blob.sync().await.unwrap();
            assert!(!blob.shared.is_dirty());
            assert_eq!(blob.shared.skipped_syncs(), 0);

            // A barrier issued while a resize is registered but uncompleted cannot credit it.
            let (resized, synced) = futures::join!(blob.resize(20), blob.sync());
            resized.unwrap();
            synced.unwrap();
            assert!(blob.shared.is_dirty());
            blob.sync().await.unwrap();
            assert!(!blob.shared.is_dirty());
            assert_eq!(blob.shared.skipped_syncs(), 0);

            // Clean again, so the next barrier is skipped.
            blob.sync().await.unwrap();
            assert_eq!(blob.shared.skipped_syncs(), 1);
            drop(blob);
            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn test_pending_blob_operations_observe_worker_closure() {
        let (blob, read, write, sync, resize, directory) =
            iouring::Runner::default().start(|_| async {
                let (storage, directory) = create_test_storage();
                let (blob, _) = storage.open("partition", b"closed").await.unwrap();
                let blob = Arc::new(blob);
                let reader = Arc::clone(&blob);
                let writer = Arc::clone(&blob);
                let syncer = Arc::clone(&blob);
                let resizer = Arc::clone(&blob);
                let mut read =
                    Box::pin(async move { reader.read_at(0, 1, ReadOptions::default()).await });
                let mut write =
                    Box::pin(
                        async move { writer.write_at(0, b"x", WriteOptions::default()).await },
                    );

                // Record an uncovered mutation so the sync reaches the ring.
                blob.shared.record_mutation();
                let mut sync = Box::pin(async move { syncer.sync().await });
                let mut resize = Box::pin(async move { resizer.resize(5).await });

                // Register each operation before allowing worker shutdown. Keeping
                // these futures tests closure of their original worker identity.
                assert!(futures::poll!(read.as_mut()).is_pending());
                assert!(futures::poll!(write.as_mut()).is_pending());
                assert!(futures::poll!(sync.as_mut()).is_pending());
                assert!(futures::poll!(resize.as_mut()).is_pending());

                (blob, read, write, sync, resize, directory)
            });

        assert!(matches!(
            futures::executor::block_on(read),
            Err(Error::Closed)
        ));
        assert!(matches!(
            futures::executor::block_on(write),
            Err(Error::WriteFailed)
        ));
        assert!(matches!(
            futures::executor::block_on(sync),
            Err(Error::BlobSyncFailed(..))
        ));
        assert!(matches!(
            futures::executor::block_on(resize),
            Err(Error::BlobResizeFailed(..))
        ));

        // The write and the resize finished at shutdown, each completion counted once, and the
        // failures the callers saw poisoned nothing.
        let path = directory.join("partition").join(hex(b"closed"));
        assert_eq!(fs::metadata(path).unwrap().len(), blob.data_offset + 5);
        assert_eq!(blob.shared.begin_sync(), 2);
        assert!(blob.shared.retained_failure().is_none());
        drop(blob);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_queued_write_and_start_sync_finish_through_shutdown() {
        let (blob, handle, directory) = iouring::Runner::new(
            iouring::Config::default()
                .with_ring_size(NZU32!(1))
                .with_storage_queue_depth(NZU32!(1)),
        )
        .start(|_| async {
            let (storage, directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"queued_sync").await.unwrap();
            let mut read = Box::pin(blob.read_at(0, 1, ReadOptions::default()));
            assert!(futures::poll!(read.as_mut()).is_pending());

            // The write is registered beyond the ring's size and dropped before
            // any driver service. Worker ownership must survive that drop.
            let mut write = Box::pin(blob.write_at(0, b"x", WriteOptions::default()));
            assert!(futures::poll!(write.as_mut()).is_pending());
            drop(write);

            // Registration returns before driver service. The escaped handle
            // must still receive the detached sync result after shutdown.
            let handle = blob.start_sync().await;
            drop(read);
            (blob, handle, directory)
        });

        futures::executor::block_on(handle).unwrap();
        iouring::Runner::default().start(|_| async move {
            let data = blob.read_at(0, 1, ReadOptions::default()).await.unwrap();
            assert_eq!(data.coalesce().as_ref(), b"x");
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_blob_sync_reports_kernel_error() {
        iouring::Runner::default().start(|_| async {
            // Both observation paths must preserve the blob identity in errors.
            for detached in [false, true] {
                let storage_directory = create_test_directory();
                let (socket, _peer) = UnixStream::pair().unwrap();
                let file = File::from(OwnedFd::from(socket));
                let blob = test_blob(
                    file,
                    Hold::acquire(&storage_directory).unwrap(),
                    Layout::V0.data_offset(),
                    Arc::new(Pending::default())
                        .admit("partition", b"blob", false)
                        .unwrap()
                        .0,
                );

                // A clean open skips the sync, so record an uncovered mutation first. Syncing
                // a socket then reaches the kernel and fails through the adapter.
                blob.shared.record_mutation();
                let result = if detached {
                    blob.start_sync().await.await
                } else {
                    blob.sync().await
                };
                let err = result.expect_err("sync should fail on a socket fd");
                assert!(err.to_string().starts_with(&format!(
                    "blob sync failed: partition/{} error:",
                    hex(b"blob")
                )));

                drop(blob);
                let _ = std::fs::remove_dir_all(&storage_directory);
            }
        });
    }

    #[test]
    fn test_blob_torn_creation_recovers() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            // Create a durable V1 blob to obtain the canonical header region bytes.
            let (blob, _) = storage.open("partition", b"torn").await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let path = storage_directory.join("partition").join(hex(b"torn"));
            let region = std::fs::read(&path).unwrap();

            // Simulate a torn creation: a prefix of the canonical header region (the full
            // state enumeration lives in the Layout::interrupted_creation unit tables).
            std::fs::write(&path, &region[..10]).unwrap();
            let (blob, size) = storage.open("partition", b"torn").await.unwrap();
            assert_eq!(size, 0);
            blob.sync().await.unwrap();
            drop(blob);

            // The healed blob round-trips through a reopen.
            let (blob, size) = storage.open("partition", b"torn").await.unwrap();
            assert_eq!(size, 0);
            drop(blob);

            // Foreign bytes are corruption, not a torn creation: nonzero padding behind a
            // torn (unparseable) prefix.
            let mut corrupt = vec![0u8; region.len()];
            corrupt[..10].copy_from_slice(&region[..10]);
            corrupt[100] = 0xFF;
            std::fs::write(&path, &corrupt).unwrap();
            let result = storage.open("partition", b"torn").await;
            assert!(matches!(result, Err(Error::BlobCorrupt(_, _, _))));

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_blob_v1_rejects_nonzero_header_padding() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            let partition_dir = storage_directory.join("partition");
            std::fs::create_dir_all(&partition_dir).unwrap();
            let path = partition_dir.join(hex(b"dirty_padding"));
            let mut raw = crate::storage::header::tests::v1_blob_bytes(0, b"payload");
            raw[Header::PARSE_LEN] = 0xFF;
            std::fs::write(&path, raw).unwrap();

            let Err(Error::BlobCorrupt(_, _, reason)) =
                storage.open("partition", b"dirty_padding").await
            else {
                panic!("nonzero header padding should be rejected");
            };
            assert!(reason.contains("header padding"));

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    #[test]
    fn test_blob_v0_legacy_read() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            // Fabricate a legacy V0 blob on disk (creation here produces V1): an 8-byte header
            // followed immediately by the payload.
            let payload = b"hello world";
            let partition_dir = storage_directory.join("partition");
            std::fs::create_dir_all(&partition_dir).unwrap();
            let file_path = partition_dir.join(hex(b"v0"));
            std::fs::write(&file_path, crate::storage::tests::v0_blob_bytes(0, payload)).unwrap();

            // The blob opens with its data intact and remains readable and writable in place.
            let (blob, size) = storage.open("partition", b"v0").await.unwrap();
            assert_eq!(size, payload.len() as u64);
            assert_eq!(
                blob.read_at(0, payload.len(), ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                payload
            );
            blob.write_at(size, b"!".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // On disk the payload still sits immediately after the 8-byte V0 header.
            let raw_content = std::fs::read(&file_path).unwrap();
            assert_eq!(raw_content.len(), Header::PRELUDE_SIZE + payload.len() + 1);
            assert_eq!(&raw_content[..Header::MAGIC_LENGTH], &Layout::V0.magic());
            assert_eq!(&raw_content[Header::PRELUDE_SIZE..], b"hello world!");

            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// Scan and removal distinguish missing partitions from existing non-directory paths.
    #[test]
    fn test_partition_failures_are_not_absence() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            let partition = storage_directory.join("partition");
            fs::write(&partition, b"not a directory").unwrap();

            assert!(matches!(
                storage.scan("partition").await,
                Err(Error::Io(error)) if error.kind() == ErrorKind::NotADirectory
            ));
            assert!(matches!(
                storage.scan("missing").await,
                Err(Error::PartitionMissing(_))
            ));

            assert!(matches!(
                storage.remove("partition", None).await,
                Err(Error::Io(_))
            ));
            assert!(partition.exists());
            assert!(matches!(
                storage.remove("missing", None).await,
                Err(Error::PartitionMissing(_))
            ));

            drop(storage);
            fs::remove_dir_all(storage_directory).unwrap();
        });
    }

    /// Wait until every request on the blob's open has retired its file reference.
    async fn retired(blob: &Blob) {
        while Arc::strong_count(&blob.shared) > 1 {
            crate::utils::reschedule().await;
        }
    }

    /// Wait until every settling open has published its outcome.
    async fn settle(pending: &Pending) {
        while pending.outstanding() > 0 {
            crate::utils::reschedule().await;
        }
    }

    #[test]
    fn test_failed_creation_does_not_publish_unsynced_header() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_failed_creation(&storage, &storage.pending).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    #[test]
    fn test_failed_creation_over_torn_header_recreates() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_failed_creation_over_torn_header(&storage, &storage.pending).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    #[test]
    fn test_durable_writes_need_no_reopen_sync() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            // A SYNC write ends in a whole-file data sync, which also covers an earlier plain write.
            shared::check_sync_writes(&storage, &storage.pending, false).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// A failed durable write poisons the open in either phase, including when shutdown
    /// finishes the request after its caller stopped waiting. A failed write reports the
    /// kernel's error as is, and a failed data sync reports it as `BlobSyncFailed`. Later
    /// durability requests and the next open return the retained failure.
    #[test]
    fn test_failed_durable_write_poisons_the_open() {
        for (write_fails, orphan) in [(true, false), (true, true), (false, false), (false, true)] {
            let directory = create_test_directory();
            let hold = Hold::acquire(&directory).unwrap();
            let pending = Arc::new(Pending::default());

            // A read-only descriptor fails the write. The null device accepts positioned
            // writes and rejects the data sync.
            let (file, code) = if write_fails {
                let path = directory.join("readonly");
                fs::write(&path, b"").unwrap();
                (File::options().read(true).open(&path).unwrap(), libc::EBADF)
            } else {
                let file = File::options().write(true).open("/dev/null").unwrap();
                (file, libc::EINVAL)
            };
            let blob = test_blob(
                file,
                hold,
                0,
                pending.admit("partition", b"blob", false).unwrap().0,
            );
            let retained = move |result: Result<(), Error>| {
                matches!(
                    result,
                    Err(Error::BlobSyncFailed(partition, name, error))
                        if partition == "partition"
                            && name == hex(b"blob")
                            && error.raw_os_error() == Some(code)
                )
            };

            iouring::Runner::default().start(|_| async move {
                let mut write = Box::pin(blob.write_at(0, b"x", WriteOptions::SYNC));
                if orphan {
                    assert!(futures::poll!(write.as_mut()).is_pending());
                    drop(write);
                } else {
                    let result = write.await;
                    if write_fails {
                        assert!(matches!(result, Err(Error::Io(error))
                            if error.raw_os_error() == Some(code)));
                    } else {
                        assert!(retained(result));
                    }
                    assert!(retained(blob.sync().await));
                    assert!(retained(blob.write_at(0, b"y", WriteOptions::SYNC).await));
                }
                drop(blob);
            });

            // The retired request left the name dirty and poisoned.
            let case = format!("write_fails={write_fails} orphan={orphan}");
            assert!(pending.owes("partition", b"blob"), "{case}");
            assert!(
                retained(pending.admit("partition", b"blob", true).map(|_| ())),
                "{case}"
            );
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn test_orphaned_write_lands_before_reopen() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_orphaned_write(&storage).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    #[test]
    fn test_orphaned_resize_lands_before_reopen() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_orphaned_resize(&storage).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// Unlinking a blob forgets its debt, whether the last dirty handle drops before or after
    /// the unlink, so no later open flushes a file that no longer exists.
    #[test]
    fn test_remove_live_dirty_owner_leaves_no_debt() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_remove_live_dirty_owner(&storage, &storage.pending).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// A handle to a removed blob records no debt against the recreated name, while the
    /// recreated blob's own dirty drop is flushed by the next open.
    #[test]
    fn test_recreate_reopen_ignores_removed_handle() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            for remove_name in [true, false] {
                let partition = "recreate_pending";
                let name = b"blob";
                let (old, _) = storage.open(partition, name).await.unwrap();
                old.write_at(0, b"old", WriteOptions::default())
                    .await
                    .unwrap();
                storage
                    .remove(partition, remove_name.then_some(name.as_slice()))
                    .await
                    .unwrap();

                let (current, len) = storage.open(partition, name).await.unwrap();
                assert_eq!(len, 0);
                let current = Arc::new(current);
                let reader = Arc::clone(&current);
                current
                    .write_at(0, b"new", WriteOptions::default())
                    .await
                    .unwrap();
                let completions = storage.pending.completions();
                drop(current);
                drop(old);
                drop(reader);
                settle(&storage.pending).await;
                assert!(storage.pending.owes(partition, name));

                let (reopened, len) = storage.open(partition, name).await.unwrap();
                assert_eq!(storage.pending.completions() - completions, 1);
                assert_eq!(len, 3);
                let bytes = reopened
                    .read_at(0, 3, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(bytes.as_ref(), b"new");
                drop(reopened);
                storage.remove(partition, None).await.unwrap();
            }
            shared::check_recreate_clean(&storage, &storage.pending).await;
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// A durable write's whole-file sync covers the plain writes before it, also when the write
    /// spans several batches or carries the cache hint. An empty durable write issues no sync.
    #[test]
    fn test_durable_write_covers_prior_mutations() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            for (case, (chunks, options, expected)) in [
                (IOVEC_BATCH_SIZE + 1, WriteOptions::SYNC, 0),
                (1, WriteOptions::SYNC | WriteOptions::DONT_CACHE, 0),
                (0, WriteOptions::SYNC, 1),
            ]
            .into_iter()
            .enumerate()
            {
                let completions = storage.pending.completions();
                let (blob, _) = storage.open("large_durable", &[case as u8]).await.unwrap();
                blob.write_at(0, b"prefix", WriteOptions::default())
                    .await
                    .unwrap();
                let mut bufs = IoBufs::default();
                for _ in 0..chunks {
                    bufs.append(IoBuf::from(vec![7u8]));
                }
                blob.write_at(6, bufs, options).await.unwrap();
                drop(blob);
                let (blob, size) = storage.open("large_durable", &[case as u8]).await.unwrap();
                assert_eq!(
                    storage.pending.completions() - completions,
                    expected,
                    "case={case}"
                );
                assert_eq!(size, 6 + chunks as u64);
                let actual = blob
                    .read_at(0, size as usize, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(&actual.as_ref()[..6], b"prefix");
                assert!(actual.as_ref()[6..].iter().all(|byte| *byte == 7));
                drop(blob);
            }
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// A durable write credits the plain writes before it when its sync completes, not when
    /// its caller resumes. A caller that stopped waiting leaves no debt, and a failure retained
    /// after completion does not fail the finished write.
    #[test]
    fn test_durable_write_credits_at_completion() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            for orphan in [true, false] {
                let name = [u8::from(orphan)];
                let (blob, _) = storage.open("durable_credit", &name).await.unwrap();
                blob.write_at(0, b"prefix", WriteOptions::default())
                    .await
                    .unwrap();
                assert!(blob.shared.is_dirty());

                // Submit the write, then wait for the request to retire its file reference. An
                // orphaned caller stops waiting once the write is queued, and the other is not
                // polled again.
                let mut write = Box::pin(blob.write_at(6, b"x", WriteOptions::SYNC));
                assert!(futures::poll!(write.as_mut()).is_pending());
                if orphan {
                    drop(write);
                    retired(&blob).await;
                    assert!(!blob.shared.is_dirty());

                    // The orphaned write leaves nothing for the next open to flush.
                    drop(blob);
                    settle(&storage.pending).await;
                    assert!(!storage.pending.owes("durable_credit", &name));
                    let completions = storage.pending.completions();
                    drop(storage.open("durable_credit", &name).await.unwrap());
                    assert_eq!(storage.pending.completions(), completions);
                } else {
                    retired(&blob).await;
                    assert!(!blob.shared.is_dirty());

                    // A later barrier's failure does not fail the finished write. Later
                    // durability claims still observe it.
                    blob.shared.poison(&Error::Closed);
                    write.await.unwrap();
                    assert!(matches!(blob.sync().await, Err(Error::Closed)));
                    drop(blob);
                }
            }
            storage.remove("durable_credit", None).await.unwrap();
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// Handles whose mutations are all durable leave no debt, and removal forgets whatever a
    /// dirty handle left behind.
    #[test]
    fn test_synced_drop_leaves_no_debt() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            // Each durability entry point (sync, start_sync, and a SYNC write) must cover its
            // mutations before the open settles.
            let (blob, _) = storage.open("partition", b"sync").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            let (blob, _) = storage.open("partition", b"start_sync").await.unwrap();
            blob.resize(16).await.unwrap();
            blob.start_sync().await.await.unwrap();
            drop(blob);

            let (blob, _) = storage.open("partition", b"sync_write").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(blob);

            // Clean settlement permits reopening without an additional completion flush.
            settle(&storage.pending).await;
            for name in [b"sync".as_slice(), b"start_sync", b"sync_write"] {
                assert!(!storage.pending.owes("partition", name));
                drop(storage.open("partition", name).await.unwrap());
            }
            assert_eq!(storage.pending.completions(), 0);

            // A dirty handle leaves debt that removal forgets.
            let (blob, _) = storage.open("partition", b"dirty").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);
            settle(&storage.pending).await;
            assert!(storage.pending.owes("partition", b"dirty"));
            storage.remove("partition", None).await.unwrap();
            assert!(!storage.pending.owes("partition", b"dirty"));
            assert_eq!(storage.pending.completions(), 0);

            drop(storage);
            let _ = std::fs::remove_dir_all(&storage_directory);
        });
    }

    /// A dropped write keeps its open alive, so the next open waits for it to retire before it
    /// flushes the debt and reports the blob's length.
    #[test]
    fn test_orphaned_write_delays_settlement() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"orphaned").await.unwrap();
            let mut write = Box::pin(blob.write_at(0, b"orphaned", WriteOptions::default()));
            assert!(futures::poll!(write.as_mut()).is_pending());
            drop(write);
            drop(blob);

            // The registered write still owns the open, so its settlement stays unpublished.
            assert_eq!(storage.pending.outstanding(), 1);
            assert_eq!(storage.pending.completions(), 0);

            let (blob, len) = storage.open("partition", b"orphaned").await.unwrap();
            assert_eq!(len, 8);
            assert_eq!(storage.pending.outstanding(), 0);
            assert_eq!(storage.pending.completions(), 1);
            let read = blob
                .read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), b"orphaned");
            drop(blob);
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// An open waiting on a settling predecessor may be cancelled or have its blob removed. A
    /// cancelled open leaves the debt to a retry. A removed open binds to the old file and
    /// leaves the replacement alone.
    #[test]
    fn test_waiting_open_cancelled_or_removed() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            for remove in [false, true] {
                // Keep the predecessor settling behind a registered orphaned write.
                let name = [u8::from(remove)];
                let (blob, _) = storage.open("partition", &name).await.unwrap();
                let predecessor = blob.shared.clone();
                let mut write = Box::pin(blob.write_at(0, b"orphaned", WriteOptions::default()));
                assert!(futures::poll!(write.as_mut()).is_pending());
                drop(write);
                drop(blob);
                let mut open = Box::pin(storage.open("partition", &name));
                assert!(futures::poll!(open.as_mut()).is_pending());

                // Fence admission, then actually poll the predecessor wait.
                // Keep its file alive even if the orphaned write has finished.
                storage.scan("partition").await.unwrap();
                assert!(futures::poll!(open.as_mut()).is_pending());
                let completions = storage.pending.completions();

                if remove {
                    // Removal detaches the settling predecessor. The replacement then opens
                    // while the removed open still waits.
                    assert_eq!(storage.pending.outstanding(), 1);
                    storage.remove("partition", Some(&name)).await.unwrap();
                    assert_eq!(storage.pending.outstanding(), 0);
                    drop(predecessor);
                    let (current, len) = storage.open("partition", &name).await.unwrap();
                    assert_eq!(len, 0);
                    let (removed, len) = open.await.unwrap();
                    assert_eq!(len, 8);
                    let read = removed
                        .read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce();
                    assert_eq!(read.as_ref(), b"orphaned");
                    drop(removed);
                    drop(current);
                    settle(&storage.pending).await;
                    assert!(!storage.pending.owes("partition", &name));
                    let (_, len) = storage.open("partition", &name).await.unwrap();
                    assert_eq!(len, 0);
                    assert_eq!(storage.pending.completions(), completions);
                } else {
                    // The retry waits for the same predecessor and flushes its debt once.
                    drop(open);
                    drop(predecessor);
                    let (retry, len) = storage.open("partition", &name).await.unwrap();
                    assert_eq!(len, 8);
                    assert_eq!(storage.pending.completions(), completions + 1);
                    let read = retry
                        .read_at(0, 8, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce();
                    assert_eq!(read.as_ref(), b"orphaned");
                }
            }
            storage.remove("partition", None).await.unwrap();
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    #[test]
    fn test_untouched_creation_needs_no_reopen_flush() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            shared::check_untouched_creation_leaves_no_debt(&storage, &storage.pending).await;
            drop(storage);
            std::fs::remove_dir_all(storage_directory).unwrap();
        });
    }

    /// A sync on an open with no uncovered mutation returns without a device flush, so callers
    /// may sync freely, including immediately after a successful open.
    #[test]
    fn test_clean_sync_is_skipped() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"clean").await.unwrap();
            blob.sync().await.unwrap();
            blob.start_sync().await.await.unwrap();
            assert_eq!(blob.shared.skipped_syncs(), 2);

            // A mutation makes the next sync real, and only the next one.
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            assert_eq!(blob.shared.skipped_syncs(), 2);
            blob.sync().await.unwrap();
            blob.resize(3).await.unwrap();
            blob.start_sync().await.await.unwrap();
            blob.start_sync().await.await.unwrap();
            assert_eq!(blob.shared.skipped_syncs(), 4);
            drop(blob);
            settle(&storage.pending).await;
            assert!(!storage.pending.owes("partition", b"clean"));
            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    #[test]
    fn test_dirty_sync_waits_without_blocking_other_io() {
        iouring::Runner::default().start(|_| async {
            let (storage, directory) = create_test_storage();
            let (blob, _) = storage.open("gate", b"first").await.unwrap();
            let (unrelated, _) = storage.open("gate", b"second").await.unwrap();
            let permit = blob.shared.gate().try_lock().unwrap();

            // A durable write leaves the open clean until its terminal result.
            let mut durable = Box::pin(blob.write_at(0, b"durable", WriteOptions::SYNC));
            assert!(futures::poll!(durable.as_mut()).is_pending());
            assert!(!blob.shared.is_dirty());

            // Clean syncs owe no barrier for the unfinished durable write.
            let mut clean = Box::pin(async {
                blob.sync().await?;
                blob.start_sync().await.await
            });
            assert!(matches!(
                futures::poll!(clean.as_mut()),
                std::task::Poll::Ready(Ok(()))
            ));
            drop(clean);

            // A completed plain write requires the sync to wait for the permit.
            blob.write_at(7, b"plain", WriteOptions::default())
                .await
                .unwrap();
            assert!(blob.shared.is_dirty());

            // start_sync must transfer ownership on its first poll, even while
            // another durability decision for this open owns the permit.
            let mut start = Box::pin(blob.start_sync());
            let std::task::Poll::Ready(handle) = futures::poll!(start.as_mut()) else {
                panic!("start_sync must return its handle on the first poll");
            };
            drop(start);
            let mut handle = Box::pin(handle);
            assert!(futures::poll!(handle.as_mut()).is_pending());

            unrelated
                .write_at(0, b"other", WriteOptions::SYNC)
                .await
                .unwrap();
            assert!(futures::poll!(durable.as_mut()).is_pending());

            drop(permit);
            durable.await.unwrap();
            handle.await.unwrap();
            blob.sync().await.unwrap();
            let bytes = blob.read_at(0, 12, ReadOptions::default()).await.unwrap();
            assert_eq!(bytes.coalesce().as_ref(), b"durableplain");
            drop(blob);
            drop(unrelated);
            storage.remove("gate", None).await.unwrap();
            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn test_recreated_blob_does_not_wait_for_removed_opens_gate() {
        iouring::Runner::default().start(|_| async {
            let (storage, directory) = create_test_storage();
            for remove_name in [true, false] {
                let (old, _) = storage.open("recreated_gate", b"blob").await.unwrap();
                let permit = old.shared.gate().try_lock().unwrap();
                storage
                    .remove("recreated_gate", remove_name.then_some(b"blob".as_slice()))
                    .await
                    .unwrap();
                let (current, len) = storage.open("recreated_gate", b"blob").await.unwrap();
                assert_eq!(len, 0);
                assert!(!Arc::ptr_eq(old.shared.gate(), current.shared.gate()));
                current
                    .write_at(0, b"new", WriteOptions::SYNC)
                    .await
                    .unwrap();
                drop(permit);
                drop(current);
                drop(old);
                storage.remove("recreated_gate", None).await.unwrap();
            }
            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A failed flush is retained: the handle reports it on every later sync, and once it drops
    /// every open of the name fails until the blob is removed.
    #[test]
    fn test_flush_failure_is_retained() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            *storage.pending.test.fail_flush.lock() = Some(Error::Closed);
            assert!(matches!(blob.sync().await, Err(Error::Closed)));
            assert!(matches!(blob.sync().await, Err(Error::Closed)));
            assert!(matches!(blob.start_sync().await.await, Err(Error::Closed)));
            drop(blob);
            settle(&storage.pending).await;
            for _ in 0..2 {
                assert!(matches!(
                    storage.open("partition", b"blob").await,
                    Err(Error::Closed)
                ));
            }
            storage.remove("partition", Some(b"blob")).await.unwrap();
            let (blob, size) = storage.open("partition", b"blob").await.unwrap();
            assert_eq!(size, 0);
            drop(blob);

            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// Completion failures poison the open before publishing the error to the namespace.
    #[test]
    fn test_completion_failure_poisons_open() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();

            *storage.pending.test.fail_flush.lock() = Some(Error::WriteFailed);
            assert!(matches!(
                blob.shared.complete_for_test(),
                Err(Error::WriteFailed)
            ));
            assert!(matches!(
                blob.shared.retained_failure(),
                Some(Error::WriteFailed)
            ));
            assert!(matches!(blob.sync().await, Err(Error::WriteFailed)));

            drop(blob);
            drop(storage);
            std::fs::remove_dir_all(storage_directory).unwrap();
        });
    }

    /// A completion that fails at open is retained for later opens instead of being retried, so
    /// a fresh descriptor cannot certify bytes the kernel already reported lost.
    #[test]
    fn test_completion_failure_is_retained() {
        iouring::Runner::default().start(|_| async {
            let (storage, storage_directory) = create_test_storage();

            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, b"hello", WriteOptions::default())
                .await
                .unwrap();
            drop(blob);
            settle(&storage.pending).await;
            *storage.pending.test.fail_flush.lock() = Some(Error::WriteFailed);
            for _ in 0..2 {
                assert!(matches!(
                    storage.open("partition", b"blob").await,
                    Err(Error::WriteFailed)
                ));
            }
            assert_eq!(storage.pending.completions(), 0);
            storage.remove("partition", None).await.unwrap();
            let (blob, size) = storage.open("partition", b"blob").await.unwrap();
            assert_eq!(size, 0);
            drop(blob);

            drop(storage);
            let _ = std::fs::remove_dir_all(storage_directory);
        });
    }

    /// read_many and start_read_many return every range of a batch, whatever its alignment,
    /// order or repetition, with and without the page cache, and fail the batch on a range past
    /// the end or beyond the file's address space.
    #[test]
    fn test_read_many_indexes_every_range() {
        const BLOCK: usize = 4096;
        const BLOCKS: u64 = 64;
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            // 64 blocks of 4096 bytes, each filled with its index.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let data: Vec<u8> = (0..BLOCKS)
                .flat_map(|i| std::iter::repeat_n(i as u8, BLOCK))
                .collect();
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();

            // Whole aligned blocks, small unaligned ranges inside and across blocks, empty,
            // duplicate and overlapping ranges, all out of offset order.
            let mut ranges: Vec<(u64, usize)> = Vec::new();
            for i in (0..BLOCKS).rev() {
                let start = i * BLOCK as u64;
                ranges.push((start, BLOCK));
                ranges.push((start + 7, 10));
                ranges.push((start + 7, 10));
                if i > 0 {
                    ranges.push((start - 3, 6));
                }
                ranges.push((start, 0));
                if i + 2 <= BLOCKS {
                    ranges.push((start + 100, 2 * BLOCK - 200));
                }
            }
            let expected = expected(&data, &ranges);

            // Exercise both batch APIs under both cache policies.
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                // Both APIs return every range, and only uncached batches open the direct
                // descriptor.
                let direct = options == ReadOptions::DONT_CACHE;
                assert_eq!(
                    collect_many(&blob, &ranges, options).await.unwrap(),
                    expected
                );
                assert_eq!(blob.shared.direct_file().is_some(), direct);
                assert_eq!(
                    collect_started(&blob, &ranges, options).await.unwrap(),
                    expected
                );
                assert_eq!(blob.shared.direct_file().is_some(), direct);

                // A range past the end fails the call as read_at does.
                let short = [(0, BLOCK), (BLOCKS * BLOCK as u64 - 1, 2)];
                assert!(matches!(
                    collect_many(&blob, &short, options).await,
                    Err(Error::BlobInsufficientLength)
                ));
                assert!(matches!(
                    collect_started(&blob, &short, options).await,
                    Err(Error::BlobInsufficientLength)
                ));

                // An offset beyond the file's address space fails the call.
                for invalid in [(u64::MAX, 1), (u64::MAX - BLOCK as u64, 2 * BLOCK)] {
                    let ranges = [(0, BLOCK), invalid];
                    assert!(matches!(
                        collect_many(&blob, &ranges, options).await,
                        Err(Error::OffsetOverflow)
                    ));
                    assert!(matches!(
                        collect_started(&blob, &ranges, options).await,
                        Err(Error::OffsetOverflow)
                    ));
                }
            }

            drop(blob);
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Under either layout, ranges that are not block-aligned are served by direct reads of their
    /// aligned supersets, including a superset that ends past the unaligned end of the blob. A
    /// range past the end fails as read_at does.
    #[test]
    fn test_read_many_serves_unaligned_ranges_directly() {
        const BLOCK: usize = 4096;
        const LEN: usize = BLOCK + 1000;

        // One block and 1000 bytes, so the blob ends partway through a block. V0's data offset
        // is its unaligned prelude size, and V1's is one block.
        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        for layout in [Layout::V0, Layout::V1] {
            let directory = create_test_directory();
            let storage = Storage::new(Config {
                storage_directory: directory.clone(),
                blob_layouts: layout..=layout,
                max_threads: NZU32!(2),
                keep_alive: NZDuration!(Duration::from_secs(10)),
            });
            iouring::Runner::default().start(|_| async {
                let (blob, _) = storage.open("partition", b"blob").await.unwrap();
                blob.write_at(0, data.clone(), WriteOptions::default())
                    .await
                    .unwrap();

                // Within a block, across a block boundary, up to the end, and the whole blob.
                let ranges = [
                    (100u64, 50usize),
                    (BLOCK as u64 - 3, 6),
                    (BLOCK as u64 + 500, 500),
                    (LEN as u64 - 1, 1),
                    (0, LEN),
                ];
                let expected = expected(&data, &ranges);

                // Both batch APIs serve every range through the direct descriptor.
                assert_eq!(
                    collect_many(&blob, &ranges, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap(),
                    expected
                );
                assert_eq!(
                    collect_started(&blob, &ranges, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap(),
                    expected
                );
                assert!(blob.shared.direct_file().is_some());

                // A range ending one byte past the end falls back once and fails as read_at does.
                let past = [(LEN as u64 - 100, 101)];
                assert!(matches!(
                    collect_started(&blob, &past, ReadOptions::DONT_CACHE).await,
                    Err(Error::BlobInsufficientLength)
                ));
            });

            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    /// Batched direct reads go through their own open file description and still see every
    /// buffered write that completed before them, synced or not, because the kernel writes a
    /// range's dirty pages back before reading it directly.
    #[test]
    fn test_read_many_sees_unsynced_buffered_writes() {
        const BLOCK: usize = 4096;
        const RANGES: [(u64, usize); 3] =
            [(0, BLOCK), (BLOCK as u64, BLOCK), (BLOCK as u64 + 100, 300)];
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            // Every batch reads uncached, so it goes through the direct descriptor.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let read_all = || async {
                let bufs = collect_many(&blob, &RANGES, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap();
                assert!(blob.shared.direct_file().is_some());
                bufs
            };

            // Two buffered, unsynced generations of the same blocks. Each batch sees the latest.
            for generation in [0x11u8, 0x22] {
                let data = vec![generation; 2 * BLOCK];
                blob.write_at(0, data.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                assert_eq!(read_all().await, expected(&data, &RANGES));
            }

            // A partial buffered overwrite inside the second block is seen too.
            blob.write_at(BLOCK as u64 + 150, vec![0x33; 100], WriteOptions::default())
                .await
                .unwrap();

            // The third range shows the overwrite in the middle of the older generation.
            let bufs = read_all().await;
            assert_eq!(&bufs[2][..50], &[0x22; 50]);
            assert_eq!(&bufs[2][50..150], &[0x33; 100]);
            assert_eq!(&bufs[2][150..], &[0x22; 150]);
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Uncached single reads under either layout are direct reads of their aligned supersets,
    /// including a superset that ends past the unaligned end of the blob. The open's direct
    /// descriptor reads a second blob, so only a direct read returns that blob's bytes. read_at
    /// hands out the aligned buffer narrowed to the range, and read_at_buf copies the range into
    /// the caller's buffers. Cached reads use the blob's own file, a range past the end fails as
    /// a buffered read does, and direct reads see completed unsynced writes.
    #[test]
    fn test_read_at_serves_uncached_reads_directly() {
        const BLOCK: usize = 4096;
        const LEN: usize = 2 * BLOCK + 1000;
        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let other: Vec<u8> = (0..LEN).map(|i| (i % 241) as u8).collect();
        for layout in [Layout::V0, Layout::V1] {
            let directory = create_test_directory();
            let storage = Storage::new(Config {
                storage_directory: directory.clone(),
                blob_layouts: layout..=layout,
                max_threads: NZU32!(2),
                keep_alive: NZDuration!(Duration::from_secs(10)),
            });
            iouring::Runner::default().start(|_| async {
                // The blob holds `data`, and its direct descriptor reads a second blob that
                // holds `other`, both written without a sync.
                let (blob, _) = storage.open("partition", b"blob").await.unwrap();
                blob.write_at(0, data.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                let (source, _) = storage.open("partition", b"source").await.unwrap();
                source
                    .write_at(0, other.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                blob.shared.set_direct(
                    File::options()
                        .read(true)
                        .custom_flags(libc::O_DIRECT)
                        .open(directory.join("partition").join(hex(b"source")))
                        .expect("temporary directory must support O_DIRECT"),
                );

                // Block-aligned, within a block, across a block boundary, longer than a block,
                // up to the unaligned end, and the whole blob.
                for (offset, len) in [
                    (0u64, BLOCK),
                    (100, 50),
                    (BLOCK as u64 - 3, 6),
                    (500, BLOCK + 1000),
                    (LEN as u64 - 300, 300),
                    (LEN as u64 - 1, 1),
                    (0, LEN),
                ] {
                    let range = offset as usize..offset as usize + len;

                    // Cached reads go through the blob's own file.
                    let cached = blob
                        .read_at(offset, len, ReadOptions::default())
                        .await
                        .unwrap();
                    assert_eq!(cached.coalesce().as_ref(), &data[range.clone()]);

                    // A cached read_at_buf reads the blob's own file into the caller's buffer.
                    let single = IoBufMut::with_capacity(len);
                    let ptr = single.as_ref().as_ptr();
                    let cached = blob
                        .read_at_buf(offset, len, single, ReadOptions::default())
                        .await
                        .unwrap();
                    let buf = cached.as_single().unwrap();
                    assert_eq!(buf.as_ref().as_ptr(), ptr);
                    assert_eq!(buf.as_ref(), &data[range.clone()]);

                    // read_at hands out the aligned buffer narrowed to the range.
                    let read = blob
                        .read_at(offset, len, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                    let buf = read.as_single().unwrap();
                    assert_eq!(buf.as_ref(), &other[range.clone()]);
                    let physical = offset + blob.data_offset;
                    assert_eq!(
                        buf.as_ref().as_ptr().addr() % BLOCK,
                        physical as usize % BLOCK
                    );

                    // read_at_buf copies the range into the caller's buffer.
                    let single = IoBufMut::with_capacity(len);
                    let ptr = single.as_ref().as_ptr();
                    let read = blob
                        .read_at_buf(offset, len, single, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                    let buf = read.as_single().unwrap();
                    assert_eq!(buf.as_ref().as_ptr(), ptr);
                    assert_eq!(buf.as_ref(), &other[range.clone()]);

                    // Across chunks, the first chunk gets one byte and the second the rest, each
                    // in place.
                    let chunks = vec![IoBufMut::with_capacity(1), IoBufMut::with_capacity(len)];
                    let ptrs: Vec<_> = chunks.iter().map(|chunk| chunk.as_ref().as_ptr()).collect();
                    let mut read = blob
                        .read_at_buf(
                            offset,
                            len,
                            IoBufsMut::from(chunks),
                            ReadOptions::DONT_CACHE,
                        )
                        .await
                        .unwrap();
                    assert!(!read.is_single());
                    assert_eq!(read.chunk().as_ptr(), ptrs[0]);
                    assert_eq!(read.chunk(), &other[range.start..range.start + 1]);
                    read.advance(1);
                    if len > 1 {
                        assert_eq!(read.chunk().as_ptr(), ptrs[1]);
                    }
                    assert_eq!(read.chunk(), &other[range.start + 1..range.end]);
                }

                // A range past the end fails as a buffered read does.
                for (offset, len) in [(LEN as u64 - 100, 101), (LEN as u64 + 5000, 10)] {
                    for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                        assert!(
                            matches!(
                                blob.read_at(offset, len, options).await,
                                Err(Error::BlobInsufficientLength)
                            ),
                            "({offset}, {len}) {options:?}"
                        );
                    }
                }

                // The next direct read sees later unsynced writes to the second blob: a partial
                // overwrite inside a block and an extension past the blob's end.
                source
                    .write_at(BLOCK as u64 + 150, vec![0x33; 100], WriteOptions::default())
                    .await
                    .unwrap();
                source
                    .write_at(LEN as u64, vec![0x44; 10], WriteOptions::default())
                    .await
                    .unwrap();
                let mut expected = other[BLOCK..].to_vec();
                expected[150..250].fill(0x33);
                expected.extend([0x44; 10]);
                let read = blob
                    .read_at(BLOCK as u64, expected.len(), ReadOptions::DONT_CACHE)
                    .await
                    .unwrap();
                assert_eq!(read.coalesce().as_ref(), expected.as_slice());
            });

            drop(storage);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    /// A batch maps its ranges to physical ones. A range whose physical offset overflows, whose
    /// nonempty physical end exceeds `i64::MAX`, or that no buffer can hold, fails the batch
    /// before any read is registered, and a single read of such a range fails the same way,
    /// cached or not.
    #[test]
    fn test_read_many_reports_unservable_range() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            // A one-block blob behind a header, so physical offsets exceed logical ones.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, vec![0u8; 4096], WriteOptions::default())
                .await
                .unwrap();

            // A nonempty range can end at the signed limit. An empty one can start at u64::MAX.
            let data_offset = blob.data_offset;
            assert!(data_offset > 0);
            let last = i64::MAX as u64;
            assert_eq!(
                blob.physical_ranges(&[
                    (0, 4096),
                    (u64::MAX - data_offset, 0),
                    (last - data_offset - 1, 1)
                ])
                .unwrap(),
                [(data_offset, 4096), (u64::MAX, 0), (last - 1, 1)]
            );

            // An unrepresentable range or a length no buffer can hold fails the mapping.
            for ranges in [
                vec![(0, 1), (last - data_offset, 1)],
                vec![(0, 1), (u64::MAX, 1)],
                vec![(0, 1), (u64::MAX - data_offset - 100, 101)],
                vec![(0, isize::MAX as usize + 1)],
                vec![(0, 0), (1 << 40, usize::MAX)],
            ] {
                assert!(
                    matches!(blob.physical_ranges(&ranges), Err(Error::OffsetOverflow)),
                    "{ranges:?}"
                );
            }

            // The first range overflows the physical end, the second is larger than any
            // allocation layout, and the third is preceded by a valid range.
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                for ranges in [
                    vec![(0, usize::MAX - 10)],
                    vec![(0, 1usize << (usize::BITS - 1))],
                    vec![(0, 4096), (0, usize::MAX - 8191)],
                ] {
                    // The handle fails without any registered read holding the open.
                    let handle = blob.start_read_many(&ranges, options).await;
                    assert_eq!(Arc::strong_count(&blob.shared), 1);
                    assert!(matches!(handle.await, Err(Error::OffsetOverflow)));

                    // The stream yields the error once and registers nothing.
                    let mut reads = pin!(blob.read_many(&ranges, options));
                    assert!(matches!(
                        reads.next().await,
                        Some(Err(Error::OffsetOverflow))
                    ));
                    assert_eq!(Arc::strong_count(&blob.shared), 1);
                    assert!(reads.next().await.is_none());
                }
            }

            // A single read of a range no buffer can hold fails the same way, cached or not,
            // before allocating its buffer.
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                for len in [usize::MAX - 10, 1usize << (usize::BITS - 1)] {
                    assert!(
                        matches!(
                            blob.read_at(0, len, options).await,
                            Err(Error::OffsetOverflow)
                        ),
                        "{len} {options:?}"
                    );
                }
            }

            // No batch or single read got far enough to open the direct descriptor.
            assert!(blob.shared.direct_file().is_none());
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Once the direct descriptor is ready, every nonempty range is admitted
    /// together before the stream yields or start_read_many returns its handle.
    #[test]
    fn test_batches_register_every_read_together() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            // Three blocks of patterned bytes, and the admission count before any batch.
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let data: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();
            let idle = admitted();

            // A cold batch can wait for the shared direct descriptor.
            // None of its ranges can be yielded before all are registered.
            let ranges = [(5, 0), (0, 4096), (100, 5000), (8192, 4096)];
            let mut reads = pin!(blob.read_many(&ranges, ReadOptions::DONT_CACHE));
            assert_eq!(admitted(), idle);
            let (index, empty) = reads.next().await.unwrap().unwrap();
            assert_eq!(index, 0);
            assert_eq!(empty.len(), 0);
            assert_eq!(admitted(), idle + 3);
            assert_eq!(Arc::strong_count(&blob.shared), 4);

            // The remaining ranges complete, and every range is yielded once.
            let mut bufs: Vec<(usize, IoBufsMut)> = reads.try_collect().await.unwrap();
            bufs.push((0, empty));
            check_indexed(&data, &ranges, bufs);

            // A first range failing at run time does not delay the others' admission.
            let ranges = [(3 * 4096 - 10, 20), (0, 4096), (8192, 4096)];
            let mut reads = pin!(blob.read_many(&ranges, ReadOptions::DONT_CACHE));
            assert!(futures::poll!(reads.next()).is_pending());
            assert_eq!(admitted(), idle + 3);
            assert_eq!(Arc::strong_count(&blob.shared), 4);

            // The failing range is still reported.
            let results: Vec<_> = reads.collect().await;
            assert!(
                results
                    .iter()
                    .any(|result| matches!(result, Err(Error::BlobInsufficientLength)))
            );

            // start_read_many admits every read before returning its handle, for both cache
            // policies.
            let ranges = [(0, 4096), (5, 0), (100, 5000), (8192, 4096)];
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                let handle = blob.start_read_many(&ranges, options).await;
                assert_eq!(admitted(), idle + 3);
                assert_eq!(Arc::strong_count(&blob.shared), 4);
                check(&data, &ranges, handle.await.unwrap());
            }

            settle(&storage.pending).await;
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// An open whose filesystem rejected direct I/O reads every later batch and single read
    /// buffered. A batch decides whether to read directly when it registers its reads, so a
    /// stream constructed before the rejection reads buffered too.
    #[test]
    fn test_rejected_direct_open_reads_buffered() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|_| async {
            // Two blocks of patterned bytes, read at, inside and across block boundaries.
            let data: Vec<u8> = (0..2 * 4096).map(|i| (i % 251) as u8).collect();
            let ranges = [(0, 4096), (10, 100), (4000, 4192)];
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();

            // Simulate the filesystem rejecting direct I/O after a stream was constructed. That
            // stream reads buffered too.
            let early = blob.read_many(&ranges, ReadOptions::DONT_CACHE);
            blob.shared.set_direct_slot(None);
            check_indexed(&data, &ranges, early.try_collect().await.unwrap());

            // Later batches read buffered too, and never open a direct descriptor.
            let expected = expected(&data, &ranges);
            assert_eq!(
                collect_many(&blob, &ranges, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                collect_started(&blob, &ranges, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );

            // Single reads read buffered too, and read_at_buf reads into the caller's buffer.
            let read = blob
                .read_at(10, 100, ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            assert_eq!(read.coalesce().as_ref(), &data[10..110]);
            let buf = IoBufMut::with_capacity(4192);
            let ptr = buf.as_ref().as_ptr();
            let read = blob
                .read_at_buf(4000, 4192, buf, ReadOptions::DONT_CACHE)
                .await
                .unwrap();
            assert_eq!(read.chunk().as_ptr(), ptr);
            assert_eq!(read.chunk(), &data[4000..]);

            // The rejection stays recorded.
            assert!(blob.shared.direct_file().is_none());
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A single uncached read is served by a buffered read in the same call when its open has
    /// no direct descriptor, or when its direct read fails, reads nothing, ends short of the
    /// range at a length that is not a multiple of a blob page, or ends at a blob page and then
    /// reads nothing. Any direct descriptor reads another file, so only a buffered read returns
    /// the open's bytes, and a failed direct read leaves later reads direct.
    #[test]
    fn test_read_at_falls_back_to_buffered_reads() {
        const BLOCK: usize = 4096;
        const OFFSET: u64 = 100;
        let data: Vec<u8> = (0..3 * BLOCK).map(|i| (i % 251) as u8).collect();
        let expected = &data[OFFSET as usize..OFFSET as usize + BLOCK];
        let directory = create_test_directory();
        let storage = Storage::new(Config {
            storage_directory: directory.clone(),
            blob_layouts: Layout::V1..=Layout::V1,
            max_threads: NZU32!(2),
            keep_alive: NZDuration!(Duration::from_secs(10)),
        });

        // The range's superset is the two blocks after the header. The first open has no direct
        // descriptor, as after a rejected open. The others cannot read at all, or read files
        // that are empty, end inside the range at an unaligned length, or end at the block
        // boundary inside it.
        let header = Layout::V1.data_offset() as usize;
        let path = |name: &str| directory.join(name);
        fs::write(path("empty"), b"").unwrap();
        fs::write(path("short"), vec![0xEE; header + 150]).unwrap();
        fs::write(path("boundary"), vec![0xEE; header + BLOCK]).unwrap();
        let direct = |name: &str, write: bool| {
            File::options()
                .read(!write)
                .write(write)
                .custom_flags(libc::O_DIRECT)
                .open(path(name))
                .expect("temporary directory must support O_DIRECT")
        };
        let cases = [
            ("rejected", None, false),
            ("unreadable", Some(direct("empty", true)), false),
            ("empty", Some(direct("empty", false)), false),
            ("short", Some(direct("short", false)), true),
            ("boundary", Some(direct("boundary", false)), true),
        ];

        iouring::Runner::default().start(|_| async {
            for (label, direct, holds_prefix) in cases {
                let (blob, _) = storage.open("partition", label.as_bytes()).await.unwrap();
                blob.write_at(0, data.clone(), WriteOptions::default())
                    .await
                    .unwrap();
                blob.shared.set_direct_slot(direct);

                // read_at and read_at_buf return the open's own bytes, in the caller's buffer
                // for read_at_buf.
                let read = blob
                    .read_at(OFFSET, BLOCK, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap();
                assert_eq!(read.coalesce().as_ref(), expected, "{label}");
                let buf = IoBufMut::with_capacity(BLOCK);
                let ptr = buf.as_ref().as_ptr();
                let read = blob
                    .read_at_buf(OFFSET, BLOCK, buf, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap();
                let buf = read.as_single().unwrap();
                assert_eq!(buf.as_ref().as_ptr(), ptr, "{label}");
                assert_eq!(buf.as_ref(), expected, "{label}");

                // The fallback left direct reads enabled, so a range the descriptor's file
                // covers is read directly.
                if holds_prefix {
                    let read = blob
                        .read_at(OFFSET, 50, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                    assert_eq!(read.coalesce().as_ref(), &[0xEE; 50], "{label}");
                }

                drop(blob);
            }
        });

        drop(storage);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Batches larger than the ring are admitted together and yield every range once.
    #[rstest::rstest]
    fn test_read_many_serves_more_ranges_than_the_ring_holds(#[values(1, 2, 128)] size: u32) {
        // Every ring size here holds fewer entries than the batch has ranges.
        let config = iouring::Config::default().with_ring_size(NZU32!(size));
        iouring::Runner::new(config).start(|context| async move {
            // Sixteen 2048-byte chunks, read as 257 ranges cycling through them.
            let data: Vec<u8> = (0..16 * 2048).map(|i| (i % 251) as u8).collect();
            let (blob, _) = context.open("partition", b"blob").await.unwrap();
            blob.write_at(0, data.clone(), WriteOptions::default())
                .await
                .unwrap();
            let ranges: Vec<(u64, usize)> =
                (0..257).map(|i| (((i % 16) * 2048) as u64, 2048)).collect();
            let expected = expected(&data, &ranges);

            // Both batch APIs return every range despite the small ring.
            assert_eq!(
                collect_many(&blob, &ranges, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                collect_started(&blob, &ranges, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap(),
                expected
            );

            drop(blob);
            context.remove("partition", None).await.unwrap();
        });
    }

    /// Constructing a read_many stream needs no worker and registers nothing. The stream
    /// may register its reads after the constructing worker has exited.
    #[test]
    fn test_read_many_registers_on_its_first_polling_worker() {
        let (storage, directory) = create_test_storage();

        // Create the blob on a runner that shuts down before any batch exists.
        let (blob, data) = iouring::Runner::default().start(|_| lifecycle_blob(&storage, b"blob"));

        // Constructed outside any runner, then polled on a new runner's worker.
        let reads = blob.read_many(&LIFECYCLE_RANGES, ReadOptions::DONT_CACHE);
        let bufs =
            iouring::Runner::default().start(|_| async { reads.try_collect().await.unwrap() });
        check_indexed(&data, &LIFECYCLE_RANGES, bufs);
        assert!(blob.shared.direct_file().is_some());

        // The constructing worker can also exit before the first poll.
        let reads = iouring::Runner::default()
            .start(|_| async { blob.read_many(&LIFECYCLE_RANGES, ReadOptions::DONT_CACHE) });
        let bufs =
            iouring::Runner::default().start(|_| async { reads.try_collect().await.unwrap() });
        check_indexed(&data, &LIFECYCLE_RANGES, bufs);
        assert!(blob.shared.direct_file().is_some());

        drop(blob);
        storage.shutdown();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A batch first observed on a plain thread after registration completes there, including
    /// one whose direct read falls back to a buffered read.
    #[test]
    fn test_plain_thread_observes_direct_reads_and_fallbacks() {
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|context| async move {
            // Ranges served directly, and a range past the end whose direct read falls back to a
            // buffered read.
            let (blob, data) = lifecycle_blob(&storage, b"blob").await;
            let past = [(data.len() as u64 - 10, 20)];
            for ranges in [&LIFECYCLE_RANGES[..], &past[..]] {
                // Register on this worker and observe only from a plain thread. Sleeping keeps
                // this worker servicing the reads until the thread sees them complete.
                let handle = blob.start_read_many(ranges, ReadOptions::DONT_CACHE).await;
                let observer = thread::spawn(move || futures::executor::block_on(handle));
                while !observer.is_finished() {
                    context.sleep(Duration::from_millis(1)).await;
                }

                // The fallback fails as read_at does, and the direct batch returns every range.
                let result = observer.join().unwrap();
                if ranges.len() == past.len() {
                    assert!(matches!(result, Err(Error::BlobInsufficientLength)));
                } else {
                    check(&data, ranges, result.unwrap());
                    assert!(blob.shared.direct_file().is_some());
                }
            }
        });

        fs::remove_dir_all(directory).unwrap();
    }

    /// Workers share one direct descriptor per open, and it reads the open's inode after the name
    /// is removed. Once the open closes, no descriptor remains on the removed inode and the
    /// directory hold is free.
    #[test]
    fn test_direct_descriptor_is_shared_across_workers() {
        let (storage, directory) = create_test_storage();
        let pool = storage.pool.clone();
        let path = directory.join("partition").join(hex(b"blob"));

        // A contender for the directory hold, to check that closing the open releases it.
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();
        let blob = iouring::Runner::default().start(|context| async move {
            // Remove the name, so only descriptors on the open's inode can still read it.
            let (blob, data) = lifecycle_blob(&storage, b"blob").await;
            storage.remove("partition", Some(b"blob")).await.unwrap();

            // Four dedicated workers and this one read the same batch concurrently.
            let blob = Arc::new(blob);
            let readers: Vec<_> = (0..4)
                .map(|_| {
                    let blob = blob.clone();
                    context
                        .child("reader")
                        .dedicated()
                        .spawn(move |_| async move {
                            collect_many(&*blob, &LIFECYCLE_RANGES, ReadOptions::DONT_CACHE).await
                        })
                })
                .collect();
            let here = collect_many(&*blob, &LIFECYCLE_RANGES, ReadOptions::DONT_CACHE)
                .await
                .unwrap();

            // Every worker must still read the removed inode's bytes.
            assert_eq!(here, expected(&data, &LIFECYCLE_RANGES));
            for reader in readers {
                assert_eq!(
                    reader.await.unwrap().unwrap(),
                    expected(&data, &LIFECYCLE_RANGES)
                );
            }
            assert!(blob.shared.direct_file().is_some());
            blob
        });

        // Drain the removal's close while the blob still owns its buffered
        // descriptor and the one direct descriptor shared by all readers.
        pool.shutdown();
        assert_eq!(removed_descriptors(&path), 2);

        // Drain the blob's own close and check that it released the hold.
        drop(blob);
        pool.shutdown();
        assert_eq!(removed_descriptors(&path), 0);
        contender
            .try_lock()
            .expect("closed open must release the directory hold");
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A paged cache batch started on one worker and joined from others is abandoned by
    /// dropping its starter and then every joiner while its reads are registered and its
    /// results held back. Later reads of its pages start a new batch.
    #[test]
    fn test_paged_batch_abandoned_by_starter_and_joiners() {
        const PAGE: u16 = 64;
        const PAGES: u64 = 8;
        let (storage, directory) = create_test_storage();
        iouring::Runner::default().start(|context| async move {
            // Wrap the blob so the first batch read holds back its results while the gate
            // sender lives.
            let cache = CacheRef::new(NZU16!(PAGE), NZUsize!(2));
            let (blob, size) = storage.open("partition", b"paged").await.unwrap();

            // The first poll must reach registration before the gate closes.
            // Cancellation during descriptor preparation has its own test.
            assert!(blob.shared.prepare_direct().await);
            let (open_gate, gate) = oneshot::channel::<()>();
            let blob = Arc::new(GatedBatchBlob {
                inner: blob,
                gate: Mutex::new(Some(gate)),
                batches: Mutex::new(Vec::new()),
            });

            // Append eight pages through a two-page cache. Writing issues no batch read.
            let physical = PAGE as usize + CHECKSUM_SIZE as usize;
            let data: Vec<u8> = (0..PAGES as usize * PAGE as usize)
                .map(|i| (i % 251) as u8)
                .collect();
            let writer = Writer::new(blob.clone(), size, 2 * physical, cache)
                .await
                .unwrap();
            let (writer, _) = writer.append(&data).await.unwrap();
            let (sealed, sync) = writer.seal().await.unwrap();
            sync.await.unwrap();
            assert!(blob.batches.lock().is_empty());

            // The two-page cache does not hold the first four pages, so reading them starts a
            // batch.
            let offsets: Vec<u64> = (0..4).map(|page| page * u64::from(PAGE)).collect();
            let item = NZUsize!(PAGE as usize);

            // Each reader polls a read of those pages once, reports the poll, and holds the
            // pending read until released.
            let read = |name: &'static str| {
                let (polled, polled_rx) = oneshot::channel();
                let (release, released) = oneshot::channel::<()>();
                let (sealed, offsets) = (sealed.clone(), offsets.clone());
                let handle = context.child(name).dedicated().spawn(move |_| async move {
                    let mut buf = vec![0u8; offsets.len() * item.get()];
                    let mut read = pin!(sealed.read_many_into(&mut buf, &offsets, item));
                    assert!(futures::poll!(read.as_mut()).is_pending());
                    polled.send(()).unwrap();
                    let _ = released.await;
                });
                (polled_rx, release, handle)
            };

            // The starter's poll starts the batch, and each joiner's poll joins it, so the blob
            // sees one batch read.
            let (polled, release_starter, starter) = read("starter");
            polled.await.unwrap();
            let mut releases = Vec::new();
            let mut joiners = Vec::new();
            for _ in 0..2 {
                let (polled, release, joiner) = read("joiner");
                polled.await.unwrap();
                releases.push(release);
                joiners.push(joiner);
            }
            assert_eq!(blob.batches.lock().len(), 1);

            // Drop the starter, then every joiner, before any result is delivered.
            drop(release_starter);
            starter.await.unwrap();
            drop(releases);
            for joiner in joiners {
                joiner.await.unwrap();
            }

            // The abandoned batch delivered nothing, so a later read of the pages starts a second
            // batch that returns them.
            let mut buf = vec![0u8; offsets.len() * item.get()];
            sealed
                .read_many_into(&mut buf, &offsets, item)
                .await
                .unwrap();
            assert_eq!(buf, data[..buf.len()]);
            let batches = blob.batches.lock().clone();
            assert_eq!(batches.len(), 2);
            assert!(blob.inner.shared.direct_file().is_some());

            // The gate stayed closed until now, so the abandoned batch never released results.
            drop(open_gate);
        });

        fs::remove_dir_all(directory).unwrap();
    }
}
