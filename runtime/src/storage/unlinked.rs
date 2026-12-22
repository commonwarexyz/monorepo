//! Durable blob removal for the filesystem backends.
//!
//! Each unlink is followed by a sync of the directory opened for it.
//! The worker can keep the unlinked files open across those syncs and
//! close them after releasing the partition turns.

use super::{Pending, sync_open_dir};
use crate::Error;
use commonware_formatting::hex;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, ErrorKind},
    path::Path,
};

/// Opens and syncs partition directories for blob removals.
pub(crate) trait PartitionDirs {
    /// Open the directory for the durability barrier and invalidate any
    /// cached record of its durability before the caller changes it.
    /// While `unlinked` still holds files, let the batch handle descriptor
    /// exhaustion before waiting for any other worker.
    fn open_for_removal(
        &self,
        path: &Path,
        partition: &str,
        name: &[u8],
        unlinked: &Unlinked,
    ) -> Result<File, Error>;

    /// Persist the unlink before the next removal can begin.
    fn sync_removal(&self, dir: &File, path: &Path) -> Result<(), Error> {
        sync_open_dir(dir, path)
    }
}

/// Files kept open after unlink so the worker can defer freeing their blocks.
#[derive(Default)]
pub(crate) struct Unlinked(VecDeque<(File, u64)>);

impl Unlinked {
    /// Maximum number of descriptors retained by one removal job.
    pub(super) const LIMIT: usize = 16;

    /// Files being closed by other workers still count towards the limit.
    #[cfg(target_os = "linux")]
    #[commonware_macros::stability(ALPHA)]
    pub(super) fn make_room(&mut self, outstanding: usize) {
        if self.0.len() + outstanding == Self::LIMIT {
            self.0.pop_front();
        }
    }

    /// Offer the previous file for reclamation once its successor is durable.
    /// The newest stays available for a descriptor-pressure retry. A full
    /// queue leaves the previous file in its original position.
    #[cfg(target_os = "linux")]
    #[commonware_macros::stability(ALPHA)]
    pub(super) fn handoff(&mut self, min_len: u64, offer: impl FnOnce(File) -> Result<(), File>) {
        let Some(index) = self.0.len().checked_sub(2) else {
            return;
        };
        if self.0[index].1 < min_len {
            return;
        }
        let (file, len) = self.0.remove(index).unwrap();
        if let Err(file) = offer(file) {
            self.0.insert(index, (file, len));
        }
    }

    /// Whether the batch holds no unlinked files.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Unlink the blob and, when possible, keep its file open. Close the
    /// oldest retained file first if the batch has reached [Self::LIMIT].
    fn unlink(&mut self, path: &Path) -> io::Result<()> {
        if self.0.len() == Self::LIMIT {
            self.0.pop_front();
        }

        self.0.extend(super::unlink(path)?);
        Ok(())
    }

    /// Remove one blob durably while holding the partition's turn and
    /// the storage directory hold. A failed sync can leave the name gone
    /// and the file still open in this batch.
    pub(crate) fn remove(
        &mut self,
        dirs: &impl PartitionDirs,
        pending: &Pending,
        root: &Path,
        partition: &str,
        name: &[u8],
    ) -> Result<(), Error> {
        // Open the directory before the blob can take the last descriptor.
        // If a previous unlink took it, give up the batch's files and retry
        // just the open. Neither unlink nor sync can be repeated on error.
        let path = root.join(partition);
        let dir = match dirs.open_for_removal(&path, partition, name, self) {
            Err(Error::BlobOpenFailed(_, _, err))
                if !self.is_empty()
                    && matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
            {
                self.0.clear();
                dirs.open_for_removal(&path, partition, name, self)?
            }
            result => result?,
        };

        self.unlink(&path.join(hex(name)))
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => Error::BlobMissing(partition.to_string(), hex(name)),
                _ => Error::Io(error.into()),
            })?;

        // The name is gone even if sync fails. A later open must not
        // inherit the old file's outstanding writes or errors.
        pending.forget(partition, Some(name));
        dirs.sync_removal(&dir, &path)
    }

    /// Make each removal durable in order. The first failure leaves all
    /// later names untouched.
    pub(crate) fn remove_many(
        &mut self,
        dirs: &impl PartitionDirs,
        pending: &Pending,
        root: &Path,
        removals: &[(String, Vec<u8>)],
    ) -> Result<(), Error> {
        for (partition, name) in removals {
            self.remove(dirs, pending, root, partition, name)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, os::unix::fs::MetadataExt as _};

    /// A job keeps at most [Unlinked::LIMIT] blobs open, the ones it unlinked last.
    #[test]
    fn test_unlinked_holds_bounded_blobs() {
        let directory = env::temp_dir().join(format!("storage_unlinked_{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();

        // Cross the limit several times to exercise eviction in order.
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

        // The oldest three descriptors should have been evicted.
        let held: Vec<_> = unlinked
            .0
            .iter()
            .map(|(file, _)| file.metadata().unwrap().ino())
            .collect();

        assert_eq!(held, inodes[3..]);
        drop(unlinked);
        fs::remove_dir_all(directory).unwrap();
    }
}
