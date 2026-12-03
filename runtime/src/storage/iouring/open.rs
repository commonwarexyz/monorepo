//! File ownership and durability state for an io_uring blob open.

use super::super::{
    Generation, Pending, Sender, Tracker,
    hold::{Held, Hold},
};
use crate::Error;
use commonware_formatting::hex;
use commonware_utils::sync::AsyncMutex;
use once_cell::sync::OnceCell;
#[cfg(test)]
use std::os::fd::{AsRawFd as _, RawFd};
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
    /// The `O_DIRECT` descriptor on `file`'s inode, memoized by
    /// [super::super::open_direct]. Empty until an open succeeds or is rejected,
    /// and `None` once the filesystem rejected direct I/O for this open.
    /// Declared before `file` so both descriptors close before the hold is released.
    direct: OnceCell<Option<File>>,
    file: Held,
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
        let Some(sender) = self.promise.take() else {
            return;
        };
        self.pending.settle(
            &self.key,
            sender,
            self.tracker.is_dirty(),
            self.tracker.failure(),
        );
    }
}

impl Shared {
    /// Construct an open backed by a namespace generation.
    pub(super) fn new(file: File, hold: Arc<Hold>, generation: &Generation) -> Arc<Self> {
        Arc::new(Self {
            direct: OnceCell::new(),
            file: Held::new(file, hold),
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

    /// Serialize durability operations through kernel completion and settlement.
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

    /// Settle the data sync of a durable write. Its success also covers the mutations
    /// completed before the request. A failure records the write as uncovered and
    /// retains the kernel's writeback error.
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

    /// A durable write that failed before data sync also leaves an uncovered mutation.
    /// The write may have consumed the kernel's writeback error, as on a synchronous
    /// file or mount. Retain the failure and return the original write error.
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

    /// A failed resize leaves the mutation uncovered. Truncation cannot consume the
    /// kernel's writeback error.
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

    /// Retain a durability failure, naming its kernel error [Error::BlobSyncFailed], and return
    /// the retained error.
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
    /// This runs on the calling worker: the predecessor already finished, so no ring request
    /// can be lost to a dropped open or rejected by a closing worker.
    fn complete(&self) -> Result<(), Error> {
        #[cfg(test)]
        self.pending.before_complete();
        let (partition, name) = &self.key;
        let result = self
            .file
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

    /// Return the direct descriptor, opening it with [super::super::open_direct] on first use.
    pub(super) fn open_direct(&self) -> Option<&File> {
        super::super::open_direct(&self.direct, &self.file)
    }
}

impl Deref for Shared {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

#[cfg(test)]
impl Shared {
    /// Retain a file and directory hold for requests issued outside any open.
    pub(crate) fn detached(file: File, hold: Arc<Hold>) -> Arc<Self> {
        Arc::new(Self {
            direct: OnceCell::new(),
            file: Held::new(file, hold),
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
        self.direct.get().is_none()
    }

    /// Simulate the result of opening the direct descriptor.
    pub(super) fn set_direct_slot(&self, result: Option<File>) {
        assert!(self.direct.set(result).is_ok());
    }

    /// Use `file` as the direct descriptor, returning its raw descriptor.
    pub(crate) fn set_direct(&self, file: File) -> RawFd {
        let fd = file.as_raw_fd();
        assert!(
            self.direct.set(Some(file)).is_ok(),
            "the direct descriptor must not be set yet"
        );
        fd
    }

    /// Return the direct descriptor if it is open, without opening it.
    pub(crate) fn direct_file(&self) -> Option<&File> {
        self.direct.get().and_then(Option::as_ref)
    }
}
