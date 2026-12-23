//! The state of one blob open, shared by its blob handle and by the requests issued through it.
//!
//! The open's handle and every request issued through it hold the same [`Shared`], so the file, the
//! directory hold and the open's durability accounting live until the handle is dropped and the
//! kernel has finished with the file. Dropping the last reference records what the open left
//! unflushed and the failure it retains if any, then queues the descriptors for closing. The next
//! open of the blob settles that debt before it returns ([`Shared::settle_predecessor`]).
//!
//! The open counts the mutations that no completed sync covers. The adapter records a plain write
//! or a resize with [`Shared::record_mutation`] before it issues the request, and asks
//! [`Shared::needs_sync`] before it issues a sync. A sync or durable write takes its snapshot with
//! [`Shared::begin_sync`] when it is built, acquires the gate ([`Shared::gate`]) before staging,
//! checks the open again once it holds it, and holds the gate until its outcome is recorded. Each
//! write, sync or resize calls the `settle_*` method of its kind when its completion is handled on
//! its worker, so a caller that stops waiting changes nothing. A failed sync or durable write
//! leaves a failure that the open retains for every later durability request and for the next open.
//!
//! The open also holds the lazily opened `O_DIRECT` descriptor and the flag that records whether
//! the cache bypass hint is still worth submitting. Concurrent reads share the attempt to open
//! the descriptor ([`Shared::prepare_direct`]). A direct read takes it from the open it retains
//! ([`Shared::direct_file`]), so the descriptor outlives the read.
//!
//! This module imports nothing from `crate::iouring`, so the engine's requests use it without the
//! engine and the storage adapter importing each other.

use super::{Pool, pool::Reclaim, retry_on_fd_exhaustion};
use crate::{
    Error,
    storage::{
        Generation, Pending, Sender, Tracker,
        hold::{Held, Hold},
    },
};
use commonware_formatting::hex;
use commonware_utils::{
    channel::oneshot,
    futures::Shared as SharedFuture,
    sync::{AsyncMutex, Mutex},
};
use once_cell::sync::OnceCell;
use std::{
    fs::File,
    io,
    ops::Deref,
    os::{fd::AsRawFd as _, unix::fs::OpenOptionsExt as _},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
#[cfg(test)]
use std::{sync::mpsc, time::Duration};

/// Declaration order closes the direct descriptor first, then the buffered
/// file, and finally releases the storage directory hold inside [Held].
pub(super) struct Files {
    /// Dropped first so tests can pause the close with both descriptors live.
    #[cfg(test)]
    pause: Option<Mutex<SlowClose>>,
    /// The `O_DIRECT` descriptor on `file`'s inode, memoized by [open_direct]. Empty until an open
    /// succeeds or is rejected, and `None` once the filesystem rejected direct I/O for this open.
    direct: OnceCell<Option<File>>,
    /// Buffered descriptor and directory hold.
    file: Held,
}

impl Files {
    pub(super) const fn new(file: File, hold: Arc<Hold>) -> Self {
        Self {
            #[cfg(test)]
            pause: None,
            direct: OnceCell::new(),
            file: Held::new(file, hold),
        }
    }
}

/// A blob's file with the writes no completed sync covers.
///
/// Every request issued through the open retains it, so it carries the directory hold into the
/// ring and keeps the open's settlement pending until the kernel has finished with the file.
/// Dropping the last reference performs no I/O: it records what the open left unflushed for the
/// next open of the blob to establish before that open returns.
pub(crate) struct Shared {
    /// Taken only on final drop, after every kernel request has retired.
    files: Option<Files>,
    /// The current attempt to open the direct descriptor. Readers share its
    /// result, but a later read can retry a transient failure.
    opening: Mutex<Option<SharedFuture<oneshot::Receiver<bool>>>>,
    /// Whether the open has served an uncached read of a single range.
    read_one: AtomicBool,
    /// Accepts the final close even if the blob outlives the runner.
    pool: Arc<Pool>,
    /// Mutations and retained durability errors on this open.
    tracker: Tracker,
    /// Serializes kernel durability operations through terminal accounting.
    /// Only driver-owned futures may wait on this mutex. Permits are released while
    /// the worker is borrowed, so their wakers must not borrow the worker again.
    durability: Arc<AsyncMutex<()>>,
    /// Registry that receives the final durability state.
    pending: Arc<Pending>,
    /// Partition and blob name this open can settle.
    key: (String, Vec<u8>),
    /// Settles the open once its last handle dropped and every request finished.
    promise: OnceLock<Sender>,
    /// Whether the kernel and filesystem may support `RWF_DONTCACHE`.
    /// Cleared on the first EOPNOTSUPP to avoid probing on every hinted I/O operation.
    dont_cache_supported: AtomicBool,
}

/// Retire the open even if settlement wakes a waiter that panics.
struct CloseOnDrop<'a> {
    pool: &'a Pool,
    files: &'a mut Option<Files>,
}

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        self.pool
            .close(self.files.take().expect("files present until drop"));
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _close = CloseOnDrop {
            pool: &self.pool,
            files: &mut self.files,
        };

        // Settlement is independent of physical reclamation. The next
        // open can start as soon as every request has finished.
        if let Some(sender) = self.promise.take() {
            self.pending.settle(
                &self.key,
                sender,
                self.tracker.is_dirty(),
                self.tracker.failure(),
            );
        }
    }
}

impl Shared {
    /// Register an open and return any queued close for the opening worker.
    pub(super) fn open(
        file: File,
        hold: Arc<Hold>,
        generation: &Generation,
        pool: Arc<Pool>,
    ) -> (Arc<Self>, Option<Reclaim<Files>>) {
        let reclaim = pool.opened();
        let shared = Arc::new(Self {
            files: Some(Files::new(file, hold)),
            opening: Mutex::default(),
            read_one: AtomicBool::new(false),
            pool,
            tracker: Tracker::default(),
            durability: Arc::new(AsyncMutex::new(())),
            pending: generation.pending.clone(),
            key: generation.key.clone(),
            promise: OnceLock::new(),
            dont_cache_supported: AtomicBool::new(true),
        });

        (shared, reclaim)
    }

    /// Both descriptors remain available until the last request releases this open.
    const fn files(&self) -> &Files {
        self.files.as_ref().expect("files present until drop")
    }

    /// Retain the sender that publishes this open's settlement on drop.
    pub(super) fn set_promise(&self, sender: Sender) {
        let _ = self.promise.set(sender);
    }

    /// Partition and blob name of this open.
    #[inline]
    pub(super) const fn key(&self) -> &(String, Vec<u8>) {
        &self.key
    }

    /// Serialize durability operations through kernel completion and settlement. Only driver-owned
    /// futures may wait on the gate. Permits are released while the worker is borrowed, so their
    /// wakers must not borrow the worker again.
    #[inline]
    pub(crate) const fn gate(&self) -> &Arc<AsyncMutex<()>> {
        &self.durability
    }

    /// Snapshot completed mutations that a new durability operation can cover.
    #[inline]
    pub(crate) fn begin_sync(&self) -> u64 {
        self.tracker.begin_sync()
    }

    /// Read a retained durability failure without starting a new operation.
    #[inline]
    pub(crate) fn retained_failure(&self) -> Option<Error> {
        self.tracker.failure()
    }

    /// Record a mutation before submitting a plain write or a resize.
    #[inline]
    pub(crate) fn record_mutation(&self) {
        self.tracker.write();
    }

    /// Settle a plain write. A failed write leaves the mutation uncovered.
    pub(crate) fn settle_write(&self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            Ok(()) => {
                self.tracker.complete();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Settle the data sync of a durable write. Its success also covers the mutations completed
    /// before the request, unless the open already retains a failure, which it returns instead. A
    /// failure records the write as uncovered and retains the kernel's writeback error unless an
    /// earlier failure is retained.
    pub(crate) fn settle_durable_write(
        &self,
        seen: u64,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        match result {
            Ok(()) => self.tracker.end_sync(seen),
            Err(error) => {
                self.tracker.write();
                Err(self.sync_failed(&error))
            }
        }
    }

    /// A durable write that failed before data sync also leaves an uncovered mutation. The write
    /// may have consumed the kernel's writeback error, as on a synchronous file or mount. Retain
    /// the failure and return the original write error.
    pub(crate) fn settle_durable_write_error(&self, error: Error) -> Result<(), Error> {
        self.tracker.write();
        self.sync_failed(&error);
        Err(error)
    }

    /// Settle a whole-file sync before its permit is released.
    pub(crate) fn settle_sync(&self, seen: u64, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            Ok(()) => self.tracker.end_sync(seen),
            Err(error) => Err(self.sync_failed(&error)),
        }
    }

    /// Settle a resize. Success completes the mutation recorded before submission. A failure leaves
    /// it uncovered and retains nothing, since a truncation cannot consume the kernel's writeback
    /// error.
    pub(crate) fn settle_resize(&self, result: &Result<(), Error>) {
        if result.is_ok() {
            self.tracker.complete();
        }
    }

    /// Whether requests may still submit the cache bypass hint.
    #[inline]
    pub(crate) fn cache_hint_supported(&self) -> bool {
        self.dont_cache_supported.load(Ordering::Relaxed)
    }

    /// Remember that a hinted request was rejected.
    #[inline]
    pub(crate) fn reject_cache_hint(&self) {
        self.dont_cache_supported.store(false, Ordering::Relaxed);
    }

    /// Check whether this open needs a full-file barrier, rejecting retained failures.
    pub(crate) fn needs_sync(&self) -> Result<bool, Error> {
        if let Some(error) = self.tracker.failure() {
            return Err(error);
        }
        let dirty = self.tracker.is_dirty();
        #[cfg(test)]
        if !dirty {
            self.tracker.skip_sync();
        } else if let Some(error) = self.pending.take_flush_failure() {
            self.tracker.poison(&error);
            return Err(error);
        }
        Ok(dirty)
    }

    /// Name a durability failure's kernel error [Error::BlobSyncFailed], retain it unless the open
    /// already retains an earlier failure, and return it.
    fn sync_failed(&self, error: &Error) -> Error {
        let (partition, name) = &self.key;
        let error = match error {
            Error::Io(error) => Error::BlobSyncFailed(partition.clone(), hex(name), error.clone()),
            error => error.clone(),
        };
        self.tracker.poison(&error);
        error
    }

    /// Flush a settled predecessor's debt and publish the outcome for this name.
    pub(super) fn settle_predecessor(&self, identity: &Weak<Generation>) -> Result<(), Error> {
        if self.pending.debt(&self.key, identity)? {
            let result = self.complete();
            self.pending.clear(&self.key, identity, &result);
            result?;
        }
        Ok(())
    }

    /// Establish a settled predecessor's debt through this open's file.
    fn complete(&self) -> Result<(), Error> {
        #[cfg(test)]
        self.pending.before_complete();
        let (partition, name) = &self.key;
        let result = self
            .sync_data()
            .map_err(|e| Error::BlobSyncFailed(partition.clone(), hex(name), e.into()));
        #[cfg(test)]
        let result = self.pending.take_flush_failure().map_or(result, Err);

        // Poison this open so its settlement carries the flush failure to later opens.
        if let Err(error) = &result {
            self.tracker.poison(error);
        }
        #[cfg(test)]
        if result.is_ok() {
            self.pending.completed();
        }
        result
    }

    /// Return whether this read can use the direct descriptor. The storage
    /// job owns the attempt so the first reader can cancel without stranding others.
    pub(super) async fn prepare_direct(self: &Arc<Self>) -> bool {
        // A permanent answer needs neither the mutex nor a job.
        if let Some(result) = self.files().direct.get() {
            return result.is_some();
        }

        let mut start = None;
        let wait = {
            let mut opening = self.opening.lock();

            // Another job may have finished between the fast path and this lock.
            if let Some(result) = self.files().direct.get() {
                return result.is_some();
            }

            // Only the reader that installs the channel submits the job.
            opening
                .get_or_insert_with(|| {
                    let (send, receive) = oneshot::channel();
                    start = Some(send);
                    SharedFuture::new(receive)
                })
                .clone()
        };

        // Submit without the lock. The job owns the file and sender even
        // if this reader drops its copy of the shared receiver.
        if let Some(send) = start {
            let shared = self.clone();
            let submitted = self.pool().submit(move || {
                let direct = retry_on_fd_exhaustion(shared.pool(), || {
                    open_direct(&shared.files().direct, &shared).map_err(Into::into)
                })
                .is_ok_and(|file| file.is_some());

                // A transient failure leaves the descriptor undecided. The
                // next read can retry as soon as this attempt finishes.
                let attempt = shared.opening.lock().take();
                drop(attempt);
                drop(shared);
                let _ = send.send(direct);
            });

            // Shutdown rejected the job and dropped its sender. Let all
            // observers of this attempt use the buffered descriptor.
            if submitted.is_err() {
                let attempt = self.opening.lock().take();
                drop(attempt);
            }
        }

        wait.await.unwrap_or(false)
    }

    /// Return whether a read of a single range can use the direct descriptor.
    ///
    /// The open's first such read uses the descriptor only if it is already open. Opening a paged
    /// blob reads its last page, so a blob that serves nothing else keeps one descriptor.
    pub(super) async fn prepare_direct_for_one(self: &Arc<Self>) -> bool {
        if !self.read_one.swap(true, Ordering::Relaxed) && self.files().direct.get().is_none() {
            return false;
        }
        self.prepare_direct().await
    }

    /// Storage jobs always belong to the pool that opened the file.
    pub(super) fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Return the direct descriptor if it is already open.
    pub(crate) fn direct_file(&self) -> Option<&File> {
        self.files().direct.get().and_then(Option::as_ref)
    }
}

/// Return the `O_DIRECT` descriptor memoized in `direct` for `file`, opening it on
/// first use.
///
/// The descriptor reopens `file` through `/proc/self/fd` read only with `O_DIRECT`, so
/// it reaches the same inode after the name is removed or reused. The open blocks the
/// caller. When the filesystem rejects direct I/O for this file, `direct` remembers the
/// rejection and every call returns `Ok(None)`. Other failures return the error
/// and leave `direct` empty so the next call can try again.
fn open_direct<'a>(
    direct: &'a OnceCell<Option<File>>,
    file: &File,
) -> io::Result<Option<&'a File>> {
    direct
        .get_or_try_init(|| {
            match File::options()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
            {
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(None),
                result => result.map(Some),
            }
        })
        .map(Option::as_ref)
}

impl Deref for Shared {
    type Target = File;

    fn deref(&self) -> &File {
        &self.files().file
    }
}

/// Pause a test close before either descriptor is released.
#[cfg(test)]
struct SlowClose(mpsc::Sender<()>, mpsc::Receiver<()>);

#[cfg(test)]
impl Drop for SlowClose {
    fn drop(&mut self) {
        let _ = self.0.send(());
        let _ = self.1.recv_timeout(Duration::from_secs(10));
    }
}

#[cfg(test)]
impl Files {
    /// Signal when this close starts and wait for the test to release it.
    pub(super) fn pause_close(&mut self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, started) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        self.pause = Some(Mutex::new(SlowClose(entered, wait)));
        (started, release)
    }
}

#[cfg(test)]
impl Shared {
    /// Retain a file and directory hold for requests issued outside any open.
    pub(crate) fn detached(file: File, hold: Arc<Hold>) -> Arc<Self> {
        let pool = Pool::new();
        assert!(pool.opened().is_none());

        Arc::new(Self {
            files: Some(Files::new(file, hold)),
            opening: Mutex::default(),
            read_one: AtomicBool::new(false),
            pool,
            tracker: Tracker::default(),
            durability: Arc::new(AsyncMutex::new(())),
            pending: Arc::new(Pending::default()),
            key: (String::new(), Vec::new()),
            promise: OnceLock::new(),
            dont_cache_supported: AtomicBool::new(true),
        })
    }

    /// Wait for a detached file's queued close before probing its directory hold.
    pub(crate) fn close_barrier(&self) -> impl FnOnce() + use<> {
        let pool = self.pool.clone();
        move || pool.shutdown()
    }

    /// Check whether any buffered mutation remains uncovered.
    pub(crate) fn is_dirty(&self) -> bool {
        self.tracker.is_dirty()
    }

    /// Record completion of a mutation in a test fixture.
    pub(crate) fn complete_mutation(&self) {
        self.tracker.complete();
    }

    /// Install a retained failure in a test fixture.
    pub(super) fn poison(&self, error: &Error) {
        self.tracker.poison(error);
    }

    /// Count syncs skipped because the open was clean.
    pub(super) fn skipped_syncs(&self) -> u64 {
        self.tracker.skipped()
    }

    /// Run the predecessor flush to exercise its error settlement.
    pub(super) fn complete_for_test(&self) -> Result<(), Error> {
        self.complete()
    }

    /// Whether the direct descriptor has yet to be opened or rejected.
    pub(super) fn direct_slot_empty(&self) -> bool {
        self.files().direct.get().is_none()
    }

    /// Simulate the result of opening the direct descriptor.
    pub(super) fn set_direct_slot(&self, result: Option<File>) {
        assert!(self.files().direct.set(result).is_ok());
    }

    /// Use `file` as the direct descriptor.
    pub(crate) fn set_direct(&self, file: File) {
        assert!(
            self.files().direct.set(Some(file)).is_ok(),
            "the direct descriptor must not be set yet"
        );
    }
}
