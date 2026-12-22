//! Durable removal of blobs kept in a file system.

use super::{open_partition_dir, sync_open_dir};
use crate::Error;
use commonware_formatting::hex;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, ErrorKind},
    path::Path,
};

/// A storage instance's side of a blob removal: its partition directories, and what it records
/// about them and about the names of its blobs.
///
/// [Unlinked::remove] completes each directory sync before starting the next removal.
pub(crate) trait Records {
    /// Allow the storage instance to recover descriptors for a directory open
    /// if the batch has already given up its own descriptors.
    fn with_fd_recovery(
        &self,
        mut open: impl FnMut() -> Result<File, Error>,
    ) -> Result<File, Error> {
        open()
    }

    /// Open the directory of `partition` at `path` for the sync that makes the removal of its
    /// blob `name` durable (see [open_partition_dir]).
    fn open_dir(&self, path: &Path, partition: &str, name: &[u8]) -> Result<File, Error> {
        open_partition_dir(path, partition, name)
    }

    /// Retire what is recorded about the durability of the partition directory at `path`,
    /// whose entries are about to change.
    fn invalidate(&self, _path: &Path) {}

    /// Detach the blob `name` of `partition`, which no longer has a name in its directory.
    fn forget(&self, partition: &str, name: &[u8]);

    /// Sync the open partition directory `dir` at `path` (see [sync_open_dir]).
    fn sync_dir(&self, dir: &File, path: &Path) -> Result<(), Error> {
        sync_open_dir(dir, path)
    }

    /// Record that the entries of the partition directory at `path` are durable.
    fn synced(&self, _path: &Path) {}
}

/// The blobs a removal job has unlinked and still holds open.
///
/// Closing an unlinked blob can free its blocks, which takes time, so the job chooses where
/// that work runs by choosing where it drops this.
#[derive(Default)]
pub(crate) struct Unlinked(VecDeque<File>);

impl Unlinked {
    /// The most blobs a job holds open, so a batch of any length costs a bounded number of
    /// descriptors.
    const LIMIT: usize = 16;

    /// Whether no unlinked blob is held open.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Unlink the blob at `path` and keep it open (see [super::unlink]), first closing the
    /// oldest blob held once [Self::LIMIT] are.
    fn unlink(&mut self, path: &Path) -> io::Result<()> {
        if self.0.len() == Self::LIMIT {
            self.0.pop_front();
        }
        self.0.extend(super::unlink(path)?);
        Ok(())
    }

    /// Unlink the blob `name` of `partition` in the storage directory `root` and make its
    /// removal durable in its partition directory.
    ///
    /// The blob stays open in `self` on success and on a failed directory sync, so the caller
    /// decides where it is closed. A removal that fails before its unlink leaves the blob in
    /// place, and nothing can fail a removal once its directory is synced.
    ///
    /// The caller owns the partition's turn and the hold on `root` for the whole call, so no
    /// other operation changes which directory the partition's path names.
    pub(crate) fn remove(
        &mut self,
        records: &impl Records,
        root: &Path,
        partition: &str,
        name: &[u8],
    ) -> Result<(), Error> {
        // Open the directory before the blob can take a descriptor. On
        // exhaustion, reclaim our own files before waiting on unrelated
        // closes. Never repeat an unlink or a sync.
        let path = root.join(partition);
        let open = || records.open_dir(&path, partition, name);
        let dir = records.with_fd_recovery(|| match open() {
            Err(Error::BlobOpenFailed(_, _, err))
                if !self.is_empty()
                    && matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
            {
                self.0.clear();
                open()
            }
            dir => dir,
        })?;

        // Invalidate before unlinking so a failed removal cannot leave the partition marked
        // durable. Only a surviving partition regains its record after a successful sync.
        records.invalidate(&path);
        self.unlink(&path.join(hex(name)))
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => Error::BlobMissing(partition.to_string(), hex(name)),
                _ => Error::Io(error.into()),
            })?;
        records.forget(partition, name);
        records.sync_dir(&dir, &path)?;
        records.synced(&path);
        Ok(())
    }

    /// Remove each blob of `removals` in order (see [Self::remove]), stopping at the first
    /// failure. Every removal before the failure is durable, and every blob after it is left in
    /// place.
    pub(crate) fn remove_many(
        &mut self,
        records: &impl Records,
        root: &Path,
        removals: &[(String, Vec<u8>)],
    ) -> Result<(), Error> {
        removals
            .iter()
            .try_for_each(|(partition, name)| self.remove(records, root, partition, name))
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
}
