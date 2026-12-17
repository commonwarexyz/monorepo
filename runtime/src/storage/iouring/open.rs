//! The state of one blob open, shared by its blob handle and by the requests issued through it.
//!
//! The open's handle and every request issued through it hold the same [`Shared`], so the file, the
//! directory hold and the open's durability accounting live until the handle is dropped and the
//! kernel has finished with the file. Dropping the last reference never flushes. It records what
//! the open left unflushed, and the failure it retains if any, and the next open of the blob
//! settles that before it returns ([`Shared::settle_predecessor`]).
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
/// Dropping the last reference never flushes. It records what the open left unflushed for the
/// next open of the blob to establish before that open returns.
pub(crate) struct Shared {
    /// The `O_DIRECT` descriptor on `file`'s inode, memoized by [open_direct]. Empty until an open
    /// succeeds or is rejected, and `None` once the filesystem rejected direct I/O for this open.
    /// Declared before `file` so both descriptors close before the hold is released.
    direct: OnceCell<Option<File>>,
    /// One descriptor job for all concurrent first reads. The job clears
    /// this before delivery so a temporary failure can be retried.
    opening: Mutex<Option<SharedFuture<oneshot::Receiver<bool>>>>,
    file: Option<Held>,
    tracker: Tracker,
    /// Serializes kernel durability operations through terminal accounting.
    /// Only driver-owned futures may wait on this mutex. Permits are released while
    /// the worker is borrowed, so their wakers must not borrow the worker again.
    durability: Arc<AsyncMutex<()>>,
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
        // The last request has finished. Publish its durability state now
        // so a successor can proceed independently of descriptor cleanup.
        if let Some(sender) = self.promise.take() {
            self.pending.settle(
                &self.key,
                sender,
                self.tracker.is_dirty(),
                self.tracker.failure(),
            );
        }

        if let Some(pool) = crate::iouring::storage_pool() {
            // Preserve field drop order in the job. Held drops the buffered
            // file and then the directory hold, so the direct file goes first.
            let direct = self.direct.take();
            let held = self.file.take();
            pool.retire(move || drop((direct, held)));
        }
    }
}

impl Shared {
    /// Construct an open backed by a namespace generation.
    pub(super) fn new(file: File, hold: Arc<Hold>, generation: &Generation) -> Arc<Self> {
        Arc::new(Self {
            direct: OnceCell::new(),
            opening: Mutex::default(),
            file: Some(Held::new(file, hold)),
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
    ///
    /// Once dispatched, the flush publishes its outcome even if the caller goes away.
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

    /// Return the direct descriptor, opening it with [open_direct] on first use.
    pub(super) fn open_direct(&self) -> Option<&File> {
        open_direct(&self.direct, self)
    }

    /// Have concurrent cold reads observe one job. The job owns the open
    /// until completion, independent of which readers keep polling.
    pub(super) async fn prepare_direct(self: &Arc<Self>) -> bool {
        let Some(pool) = crate::iouring::storage_pool() else {
            return self.open_direct().is_some();
        };

        // Build the channel outside the lock since tracing can reenter.
        let (send, receive) = oneshot::channel();
        let (wait, submit) = {
            let mut opening = self.opening.lock();
            if let Some(ready) = self.direct_status() {
                return ready;
            }
            // Only the reader that installs the receiver submits a job.
            // Later readers can join it before the job even starts.
            let submit = opening.is_none();
            let wait = opening.get_or_insert_with(|| SharedFuture::new(receive));
            (wait.clone(), submit)
        };

        if submit {
            let shared = self.clone();
            pool.submit_job(move |admitted| {
                let ready = admitted.is_ok() && shared.open_direct().is_some();

                // A transient error leaves the descriptor undecided. Allow
                // the next reader to retry, dropping the waiter outside the lock.
                let wait = shared.opening.lock().take();
                drop(wait);

                // Release the job's file reference before waking any reader.
                drop(shared);
                let _ = send.send(ready);
            });
        }

        // A reader can move to an executor with a depleted cooperative
        // budget. It must not postpone an already delivered result.
        tokio::task::unconstrained(wait).await.unwrap_or(false)
    }

    /// A cached direct descriptor decision, including a permanent rejection.
    pub(super) fn direct_status(&self) -> Option<bool> {
        self.direct.get().map(Option::is_some)
    }

    /// Return the direct descriptor if it is already open.
    pub(crate) fn direct_file(&self) -> Option<&File> {
        self.direct.get().and_then(Option::as_ref)
    }
}

impl Deref for Shared {
    type Target = File;

    fn deref(&self) -> &File {
        self.file.as_ref().expect("the file is taken only at drop")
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
                opening: Mutex::default(),
                file: Some(Held::new(file, hold)),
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
