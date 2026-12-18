//! The state of one blob open, shared by its blob handle and by the requests issued through it.
//!
//! The open's handle and every request issued through it hold the same [`Shared`], so the file, the
//! directory hold and the open's durability accounting live until the handle is dropped and the
//! kernel has finished with the file. The last reference publishes unflushed writes and any
//! retained failure before handing the descriptors to the storage pool to close. The next open
//! settles that debt before returning ([`Shared::settle_predecessor`]).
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
//! the cache bypass hint is still worth submitting. The adapter opens the descriptor
//! ([`Shared::open_direct`]), and a direct read takes it from the open that it retains
//! ([`Shared::direct_file`]), so the descriptor outlives the read.
//!
//! This module imports nothing from `crate::iouring`, so the engine's requests use it without the
//! engine and the storage adapter importing each other.

use super::Pool;
use crate::{
    Error,
    storage::{
        Generation, Pending, Sender, Tracker,
        hold::{Held, Hold},
        open_direct,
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
    ops::Deref,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

/// A blob's file with the writes no completed sync covers.
///
/// Every request issued through the open retains it, so it carries the directory hold into the
/// ring and keeps the open's settlement pending until the kernel has finished with the file.
/// Dropping the last reference performs no I/O: it records what the open left unflushed for the
/// next open of the blob to establish before that open returns.
pub(crate) struct Shared {
    /// The `O_DIRECT` descriptor on `file`'s inode, memoized by [open_direct]. Empty until an open
    /// succeeds or is rejected, and `None` once the filesystem rejected direct I/O for this open.
    /// Declared before `file` so both descriptors close before the hold is released.
    direct: OnceCell<Option<File>>,
    /// Readers share the in-progress attempt, including a transient failure.
    opening: Mutex<Option<SharedFuture<oneshot::Receiver<bool>>>>,
    /// Taken only on final drop, after the last kernel request retires.
    file: Option<Held>,
    /// The opening pool can close these files even after the runner exits.
    /// Detached engine test files have no owning storage.
    pool: Option<Arc<Pool>>,
    /// Mutations and retained durability errors on this open.
    tracker: Tracker,
    /// Serializes kernel durability operations through terminal accounting.
    /// Only driver-owned futures may wait on this mutex. Permits are released while
    /// the worker is borrowed, so their wakers must not borrow the worker again.
    durability: Arc<AsyncMutex<()>>,
    /// Settlement registry and the name this open can settle.
    pending: Arc<Pending>,
    key: (String, Vec<u8>),
    /// Settles the open once its last handle dropped and every request finished.
    promise: OnceLock<Sender>,
    /// Whether the kernel and filesystem may support `RWF_DONTCACHE`.
    /// Cleared on the first EOPNOTSUPP to avoid probing on every hinted I/O operation.
    dont_cache_supported: AtomicBool,
}

impl Drop for Shared {
    fn drop(&mut self) {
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

        // Close the direct file first. Held releases the buffered file
        // before the directory hold.
        if let Some(pool) = &self.pool {
            pool.close((self.direct.take(), self.file.take()));
        }
    }
}

impl Shared {
    /// Construct an open backed by a namespace generation.
    pub(super) fn new(
        file: File,
        hold: Arc<Hold>,
        generation: &Generation,
        pool: Arc<Pool>,
    ) -> Arc<Self> {
        pool.opened();
        Arc::new(Self {
            direct: OnceCell::new(),
            file: Some(Held::new(file, hold)),
            opening: Mutex::default(),
            pool: Some(pool),
            tracker: Tracker::default(),
            durability: Arc::new(AsyncMutex::new(())),
            pending: generation.pending.clone(),
            key: generation.key.clone(),
            promise: OnceLock::new(),
            dont_cache_supported: AtomicBool::new(true),
        })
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

    /// Issue one open for concurrent first reads. The job owns the attempt
    /// so cancellation of the first reader cannot strand another reader.
    pub(super) async fn prepare_direct(self: &Arc<Self>) -> bool {
        if let Some(result) = self.direct.get() {
            return result.is_some();
        }

        let (send, receive) = oneshot::channel();
        let (wait, first) = {
            let mut opening = self.opening.lock();
            if let Some(result) = self.direct.get() {
                return result.is_some();
            }

            let first = opening.is_none();
            let wait = opening.get_or_insert_with(|| SharedFuture::new(receive));
            (wait.clone(), first)
        };

        if first {
            let shared = self.clone();
            let pool = self.pool.as_ref().expect("a blob belongs to storage");
            let submitted = pool.submit(move || {
                let direct = shared.open_direct().is_some();

                // A transient failure leaves the descriptor undecided. The
                // next read can retry as soon as this attempt finishes.
                let attempt = shared.opening.lock().take();
                drop(attempt);
                drop(shared);
                let _ = send.send(direct);
            });
            if submitted.is_err() {
                let attempt = self.opening.lock().take();
                drop(attempt);
            }
        }

        wait.await.unwrap_or(false)
    }

    /// Return the direct descriptor, opening it with [open_direct] on first use.
    pub(super) fn open_direct(&self) -> Option<&File> {
        open_direct(&self.direct, self)
    }

    /// Return the direct descriptor if it is already open.
    pub(crate) fn direct_file(&self) -> Option<&File> {
        self.direct.get().and_then(Option::as_ref)
    }
}

impl Deref for Shared {
    type Target = File;

    fn deref(&self) -> &File {
        self.file.as_ref().expect("file present until drop")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Shared {
        /// Retain a file and directory hold for requests issued outside any open.
        pub(crate) fn detached(file: File, hold: Arc<Hold>) -> Arc<Self> {
            Arc::new(Self {
                direct: OnceCell::new(),
                file: Some(Held::new(file, hold)),
                opening: Mutex::default(),
                pool: None,
                tracker: Tracker::default(),
                durability: Arc::new(AsyncMutex::new(())),
                pending: Arc::new(Pending::default()),
                key: (String::new(), Vec::new()),
                promise: OnceLock::new(),
                dont_cache_supported: AtomicBool::new(true),
            })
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
        pub(in crate::storage::iouring) fn poison(&self, error: &Error) {
            self.tracker.poison(error);
        }

        /// Count syncs skipped because the open was clean.
        pub(in crate::storage::iouring) fn skipped_syncs(&self) -> u64 {
            self.tracker.skipped()
        }

        /// Run the predecessor flush to exercise its error settlement.
        pub(in crate::storage::iouring) fn complete_for_test(&self) -> Result<(), Error> {
            self.complete()
        }

        /// Whether the direct descriptor has yet to be opened or rejected.
        pub(in crate::storage::iouring) fn direct_slot_empty(&self) -> bool {
            self.direct.get().is_none()
        }

        /// Simulate the result of opening the direct descriptor.
        pub(in crate::storage::iouring) fn set_direct_slot(&self, result: Option<File>) {
            assert!(self.direct.set(result).is_ok());
        }

        /// Use `file` as the direct descriptor.
        pub(crate) fn set_direct(&self, file: File) {
            assert!(
                self.direct.set(Some(file)).is_ok(),
                "the direct descriptor must not be set yet"
            );
        }
    }
}
