//! Directory ordering, durability and removal for the native storage backends.

use super::{Pending, open_partition_dir, sync_dir, sync_open_dir};
use crate::{Error, Removal};
use commonware_formatting::hex;
use commonware_utils::{
    channel::oneshot,
    sync::{AsyncMutex, Mutex, OwnedAsyncMutexGuard},
};
#[cfg(not(target_os = "linux"))]
use std::collections::HashSet;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    future::Future,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{Arc, Weak},
    task::{Context, Poll, Waker},
};
#[cfg(test)]
use std::{sync::mpsc, thread};

/// A batch has no single caller to unwind. A lost job or panic reports
/// closure. A foreign Tokio caller can peek at either native backend with
/// an exhausted task budget. A delivered result must still be observable,
/// even if that caller never polls again.
pub(super) fn completion(
    batch: oneshot::Receiver<std::thread::Result<Result<(), Error>>>,
) -> Removal {
    Removal::submitted(tokio::task::unconstrained(async move {
        match batch.await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(Error::Closed),
        }
    }))
}

/// One running or waiting operation keeps its partition's queue alive.
pub(super) type Turn = OwnedAsyncMutexGuard<Queue>;

type Entries = HashMap<Arc<str>, Weak<AsyncMutex<Queue>>>;

/// The blobs a removal batch has unlinked and still holds open.
///
/// Closing an unlinked blob can free its blocks, which takes time, so the batch chooses where
/// that work runs by choosing where it drops this.
#[derive(Default)]
pub(super) struct Unlinked(VecDeque<fs::File>);

impl Unlinked {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The most blobs a batch holds open, so a batch of any length costs a bounded number of
    /// descriptors.
    const LIMIT: usize = 16;

    /// Unlink the blob at `path` and keep it open (see [super::unlink]), first closing the
    /// oldest blob held once [Self::LIMIT] are.
    fn unlink(&mut self, path: &Path) -> io::Result<()> {
        if self.0.len() == Self::LIMIT {
            self.0.pop_front();
        }
        self.0.extend(super::unlink(path)?);
        Ok(())
    }
}

/// The directory operation queues and directory durability of this storage instance's
/// partitions.
#[derive(Default)]
pub(super) struct Partitions {
    /// The queue of each partition with a waiting or running directory operation. A removal
    /// batch joins every queue it needs under one acquisition of this lock, so any two batches
    /// take the same relative order in every partition they share and cannot deadlock.
    entries: Mutex<Entries>,
    /// Partitions whose inherited directory changes are durable. Only the operation holding a
    /// partition's [Turn] reads or changes its entry. Removal retires the entry before
    /// unlinking, and a blob removal restores it once the partition directory is synced.
    #[cfg(not(target_os = "linux"))]
    pub(super) synced: Mutex<HashSet<PathBuf>>,
    #[cfg(test)]
    pub(super) sync_hook: Mutex<SyncHook>,
    /// Pause partition removal after unlinking its files, before retiring their names.
    #[cfg(test)]
    pub(super) before_forget:
        Mutex<Option<(oneshot::Sender<thread::ThreadId>, mpsc::Receiver<()>)>>,
}

pub(super) struct Queue {
    partition: Arc<str>,
    owner: Arc<Partitions>,
}

impl Drop for Queue {
    fn drop(&mut self) {
        let mut entries = self.owner.entries.lock();
        // An operation may already have replaced this expired entry.
        if entries
            .get(&self.partition)
            .is_some_and(|q| q.strong_count() == 0)
        {
            entries.remove(&self.partition);
        }
    }
}

impl Partitions {
    /// Makes storage root entry changes durable, with test hooks to pause or fail
    /// before the filesystem sync.
    fn sync_root(&self, root: &Path) -> Result<(), Error> {
        #[cfg(test)]
        SyncHook::run(&self.sync_hook)?;

        sync_dir(root)
    }

    /// Make a partition's directory entries durable before caching it. Supply
    /// `root` during blob creation to persist the partition's directory entry too.
    pub(super) fn sync(
        &self,
        path: impl AsRef<Path> + Into<PathBuf>,
        root: Option<&Path>,
    ) -> Result<(), Error> {
        #[cfg(test)]
        SyncHook::run(&self.sync_hook)?;

        sync_dir(path.as_ref())?;
        if let Some(root) = root {
            self.sync_root(root)?;
        }

        #[cfg(not(target_os = "linux"))]
        self.synced.lock().insert(path.into());
        Ok(())
    }

    /// Retire a partition's durability record before changing its directory entries.
    #[allow(clippy::missing_const_for_fn)]
    fn invalidate(&self, _path: &Path) {
        #[cfg(not(target_os = "linux"))]
        self.synced.lock().remove(_path);
    }

    /// Open a partition directory for a blob removal's sync (see [open_partition_dir]), with a
    /// test hook to fail the open.
    fn open_dir(&self, path: &Path, partition: &str, name: &[u8]) -> Result<fs::File, Error> {
        #[cfg(test)]
        SyncHook::open(&self.sync_hook)?;

        open_partition_dir(path, partition, name)
    }

    /// Take one place in a queue even when the batch visits it repeatedly.
    pub(super) fn names(removals: &[(String, Vec<u8>)]) -> Vec<String> {
        let mut names: Vec<_> = removals
            .iter()
            .map(|(partition, _)| partition.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names.into_iter().map(String::from).collect()
    }

    /// Only queue reservations use the distinct partition names. Apply the
    /// caller's original order, making every unlink durable before starting
    /// the next one, so a crash can only leave a removed prefix.
    pub(super) fn remove_many(
        &self,
        pending: &Pending,
        directory: &Path,
        removals: &[(String, Vec<u8>)],
        unlinked: &mut Unlinked,
    ) -> Result<(), Error> {
        for (partition, name) in removals {
            self.remove_blob(pending, directory, partition, name, unlinked)?;
        }
        Ok(())
    }

    /// Unlink one blob and make its removal durable in its partition directory. The blob stays
    /// open in `unlinked` on success and on a failed directory sync, so the caller decides
    /// where it is closed.
    pub(super) fn remove_blob(
        &self,
        pending: &Pending,
        directory: &Path,
        partition: &str,
        name: &[u8],
        unlinked: &mut Unlinked,
    ) -> Result<(), Error> {
        // Open the directory for the sync below before the blob can take a descriptor. The
        // blobs the batch already holds open may have taken the last one, and they can be given
        // back, at the cost of closing them inside the turn.
        let path = directory.join(partition);
        let dir = match self.open_dir(&path, partition, name) {
            Err(Error::BlobOpenFailed(_, _, error))
                if !unlinked.is_empty()
                    && matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
            {
                unlinked.0.clear();
                self.open_dir(&path, partition, name)?
            }
            dir => dir?,
        };

        #[cfg(test)]
        pending.checkpoint("dir");

        // Invalidate before unlinking so a failed removal cannot leave the partition marked
        // durable. Only a surviving partition regains its cache entry after a successful sync.
        self.invalidate(&path);
        unlinked
            .unlink(&path.join(hex(name)))
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => Error::BlobMissing(partition.to_string(), hex(name)),
                _ => Error::Io(error.into()),
            })?;
        pending.forget(partition, Some(name));

        #[cfg(test)]
        pending.checkpoint("unlink");

        #[cfg(test)]
        SyncHook::run(&self.sync_hook)?;

        sync_open_dir(&dir, &path)?;

        #[cfg(not(target_os = "linux"))]
        self.synced.lock().insert(path);
        Ok(())
    }

    /// Remove a partition and make the removal durable at the storage root.
    pub(super) fn remove_partition(
        &self,
        pending: &Pending,
        directory: &Path,
        partition: &str,
    ) -> Result<(), Error> {
        let path = directory.join(partition);
        self.invalidate(&path);
        fs::remove_dir_all(&path).map_err(|error| match error.kind() {
            ErrorKind::NotFound => Error::PartitionMissing(partition.to_owned()),
            _ => Error::Io(error.into()),
        })?;

        #[cfg(test)]
        {
            let pause = self.before_forget.lock().take();
            if let Some((entered, release)) = pause {
                let _ = entered.send(thread::current().id());
                let _ = release.recv();
            }
        }

        pending.forget(partition, None);

        #[cfg(test)]
        pending.checkpoint("rmdir");

        self.sync_root(directory)
    }

    /// Make a partition's inherited directory entries durable on first access.
    #[allow(clippy::missing_const_for_fn)]
    pub(super) fn sync_once(&self, _path: &Path) -> Result<(), Error> {
        #[cfg(not(target_os = "linux"))]
        {
            if self.synced.lock().contains(_path) {
                return Ok(());
            }

            self.sync(_path, None)?;
        }
        Ok(())
    }

    fn get(self: &Arc<Self>, entries: &mut Entries, partition: &str) -> Arc<AsyncMutex<Queue>> {
        if let Some(queue) = entries.get(partition).and_then(Weak::upgrade) {
            return queue;
        }
        let partition: Arc<str> = partition.into();
        let queue = Arc::new(AsyncMutex::new(Queue {
            partition: partition.clone(),
            owner: self.clone(),
        }));
        entries.insert(partition, Arc::downgrade(&queue));
        queue
    }

    /// Reserve a place in every distinct partition before returning. Poll
    /// acquisitions together so overlapping batches agree on their order.
    ///
    /// Run an uncontended submission immediately. Otherwise the backend must
    /// schedule the returned future independently of the caller. Dropping that
    /// future at shutdown releases every place, including pending acquisitions.
    pub(super) fn submit<R>(
        self: &Arc<Self>,
        partitions: &[impl AsRef<str>],
        after: Option<Removal>,
        run: R,
    ) -> Option<impl Future<Output = ()> + Send + 'static>
    where
        R: FnOnce(Vec<Turn>, Result<(), Error>) + Send + 'static,
    {
        let mut turns = Vec::with_capacity(partitions.len());
        let mut waiting = Vec::new();
        {
            let mut entries = self.entries.lock();
            let mut context = Context::from_waker(Waker::noop());
            for partition in partitions {
                let queue = self.get(&mut entries, partition.as_ref());
                // Only a contended acquisition needs a pinned future.
                if let Ok(turn) = queue.clone().try_lock_owned() {
                    turns.push(turn);
                    continue;
                }

                // Join the FIFO on this poll even when the caller has
                // exhausted its Tokio task budget.
                let mut lock = Box::pin(tokio::task::unconstrained(queue.lock_owned()));
                match lock.as_mut().poll(&mut context) {
                    Poll::Ready(turn) => turns.push(turn),
                    Poll::Pending => waiting.push(lock),
                }
            }
        }

        if waiting.is_empty() && after.is_none() {
            run(turns, Ok(()));
            return None;
        }

        Some(async move {
            for acquire in waiting {
                turns.push(acquire.await);
            }
            let result = match after {
                Some(after) => after.await,
                None => Ok(()),
            };
            run(turns, result);
        })
    }

    /// Take a turn after all submissions currently in the registry.
    pub(super) async fn drain(&self) {
        let queues: Vec<_> = self
            .entries
            .lock()
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for queue in queues {
            drop(queue.lock().await);
        }
    }

    #[cfg(test)]
    pub(super) fn queue(self: &Arc<Self>, partition: &str) -> Arc<AsyncMutex<Queue>> {
        self.get(&mut self.entries.lock(), partition)
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }
}

/// One-shot pause and failure controls applied before a directory sync, and a one-shot
/// failure of a blob removal's directory open.
#[cfg(test)]
#[derive(Default)]
pub(super) struct SyncHook {
    /// Announces entry and waits for release before the filesystem sync.
    pub(super) pause: Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
    /// Error returned in place of the next filesystem sync.
    pub(super) fail: Option<Error>,
    /// Error returned in place of the next partition directory open of a blob removal.
    pub(super) fail_open: Option<Error>,
}

#[cfg(test)]
impl SyncHook {
    /// Apply the controls armed in `hook`, which stays unlocked during a pause so syncs in
    /// other partitions can run.
    pub(super) fn run(hook: &Mutex<Self>) -> Result<(), Error> {
        let pause = hook.lock().pause.take();
        if let Some((entered, released)) = pause {
            let _ = entered.send(());
            let _ = released.recv();
        }
        let fail = hook.lock().fail.take();
        if let Some(error) = fail {
            return Err(error);
        }
        Ok(())
    }

    /// Return the error armed in `hook` for the next directory open of a blob removal.
    pub(super) fn open(hook: &Mutex<Self>) -> Result<(), Error> {
        hook.lock().fail_open.take().map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, os::unix::fs::MetadataExt as _};

    /// A batch keeps at most [Unlinked::LIMIT] blobs open, the ones it unlinked last.
    #[test]
    fn test_unlinked_holds_bounded_blobs() {
        let directory = env::temp_dir().join(format!("storage_unlinked_{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let mut unlinked = Unlinked::default();
        let mut inodes = Vec::new();
        for index in 0..Unlinked::LIMIT + 3 {
            let path = directory.join(index.to_string());
            fs::write(&path, b"blob").unwrap();
            inodes.push(fs::metadata(&path).unwrap().ino());
            unlinked.unlink(&path).unwrap();
            assert!(!path.exists());
            assert!(unlinked.0.len() <= Unlinked::LIMIT);
        }
        let held: Vec<_> = unlinked
            .0
            .iter()
            .map(|file| file.metadata().unwrap().ino())
            .collect();
        assert_eq!(held, inodes[3..]);
        drop(unlinked);
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_contended_turns_without_budget() {
        let queues = Arc::new(Partitions::default());
        let left = queues.queue("left");
        let right = queues.queue("right");
        let first = left.lock().await;
        let second = right.lock().await;
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::consume_budget().await;
        }

        let wait = queues
            .submit(&["left", "right"], None, |_, result| result.unwrap())
            .unwrap();

        // Both positions are already reserved, even though no waiter
        // has been scheduled. Neither lock needs a budget to finish.
        drop((first, second));
        assert!(left.try_lock().is_err());
        assert!(right.try_lock().is_err());
        assert!(futures::poll!(std::pin::pin!(wait)).is_ready());
        assert!(left.try_lock().is_ok());
        assert!(right.try_lock().is_ok());
    }

    #[test]
    fn test_retired_queue_keeps_replacement_entry() {
        let queues = Arc::new(Partitions::default());
        // Keep the old destructor pending while its weak reference has expired.
        let old = Arc::try_unwrap(queues.queue("partition"))
            .ok()
            .unwrap()
            .into_inner();
        let replacement = queues.queue("partition");
        drop(old);
        assert!(Arc::ptr_eq(&queues.queue("partition"), &replacement));
        drop(replacement);
        assert!(queues.is_empty());
    }
}
