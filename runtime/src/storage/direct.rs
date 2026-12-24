//! Direct I/O on a blob's own descriptor.
//!
//! Direct I/O moves bytes between the caller's memory and the device without the page cache, and
//! requires every offset, length, and buffer address to be a multiple of a block. [Access] tracks
//! whether an open's descriptor uses it, and [Span] widens a byte range to the blocks that hold it.

use crate::{BLOB_PAGE_SIZE, IoBufMut};
use bytes::BufMut as _;
use commonware_utils::{
    NZUsize,
    sync::{RwLock, RwLockReadGuard},
};
use std::{fs::File, io, os::unix::fs::FileExt as _};

/// The unit of direct I/O. It is the largest logical block size of supported devices, so it
/// satisfies the alignment they require of offsets, lengths, and buffers.
pub(crate) const BLOCK: usize = BLOB_PAGE_SIZE as usize;

/// Whether an open's descriptor uses direct I/O.
///
/// An open starts direct if its filesystem and device allow it. [Self::leave] switches it to
/// buffered I/O for the rest of its life. Whole-block I/O is valid in both states, so only I/O
/// that needs the page cache has to leave first.
///
/// The lock is held shared by each direct write until it returns, so the switch waits for them. The
/// page cache can hold several blocks as one unit, and a buffered write to one of them would keep
/// the kernel from dropping a copy of another that a direct write in flight made stale.
pub(crate) struct Access(RwLock<bool>);

impl Access {
    pub(crate) const fn new(direct: bool) -> Self {
        Self(RwLock::new(direct))
    }

    /// Switch `file` to direct I/O if its filesystem allows it.
    ///
    /// The filesystem can accept the switch and still reject the I/O, for example when the device's
    /// logical block is larger than [BLOCK]. The caller must read or write the file's first bytes
    /// with [Self::read_start] or [Self::write_start], which settle that, before any other I/O.
    pub(crate) fn request(file: &File) -> io::Result<Self> {
        if !cfg!(target_os = "linux") {
            return Ok(Self::new(false));
        }
        match set_direct(file, true) {
            Ok(()) => Ok(Self::new(true)),
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(Self::new(false)),
            Err(error) => Err(error),
        }
    }

    /// Read the first `len` bytes of `file`, or all of them if the file is shorter.
    ///
    /// The read leaves the descriptor direct unless the device rejects direct I/O.
    ///
    /// # Panics
    ///
    /// Panics if `len` is more than [BLOCK].
    pub(crate) fn read_start(&self, file: &File, len: usize) -> io::Result<IoBufMut> {
        assert!(len <= BLOCK, "the start of a file is at most one block");
        let mut block = IoBufMut::zeroed_with_alignment(BLOCK, NZUsize!(BLOCK));
        loop {
            match file.read_at(block.as_mut(), 0) {
                // A read can stop early anywhere, so only the file's length shows that it ended.
                Ok(read) if read >= len || file.metadata()?.len() <= read as u64 => {
                    block.truncate(read.min(len));
                    return Ok(block);
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) && self.is_direct() => {
                    self.leave(file)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Write `bytes` at the start of `file`.
    ///
    /// The write leaves the descriptor direct if `bytes` fills whole blocks, unless the device
    /// rejects direct I/O.
    pub(crate) fn write_start(&self, file: &File, bytes: &[u8]) -> io::Result<()> {
        if self.is_direct() && bytes.len().is_multiple_of(BLOCK) {
            let mut blocks = IoBufMut::with_alignment(bytes.len(), NZUsize!(BLOCK));
            blocks.put_slice(bytes);
            match file.write_all_at(blocks.as_ref(), 0) {
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {}
                result => return result,
            }
        }
        self.leave(file)?;
        file.write_all_at(bytes, 0)
    }

    /// Return whether the descriptor uses direct I/O. Once this returns `false` it always does.
    pub(crate) fn is_direct(&self) -> bool {
        *self.0.read()
    }

    /// Keep the descriptor direct until the guard drops, or return `None` if it is buffered.
    pub(crate) fn hold(&self) -> Option<RwLockReadGuard<'_, bool>> {
        let guard = self.0.read();
        guard.then_some(guard)
    }

    /// Switch `file` to buffered I/O once its direct writes in flight return. No effect if it
    /// already is.
    pub(crate) fn leave(&self, file: &File) -> io::Result<()> {
        if !self.is_direct() {
            return Ok(());
        }
        let mut direct = self.0.write();
        if *direct {
            set_direct(file, false)?;
            *direct = false;
        }
        Ok(())
    }
}

/// Set whether `file` uses direct I/O.
#[cfg(target_os = "linux")]
fn set_direct(file: &File, direct: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let fd = file.as_raw_fd();
    // SAFETY: `file` owns a valid fd for this call, which accesses no memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = if direct {
        flags | libc::O_DIRECT
    } else {
        flags & !libc::O_DIRECT
    };
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Direct I/O is only requested on Linux.
#[cfg(not(target_os = "linux"))]
const fn set_direct(_: &File, _: bool) -> io::Result<()> {
    Ok(())
}

/// The blocks that hold a non-empty byte range of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    /// Offset of the first block.
    pub(crate) offset: u64,
    /// Bytes between the start of the first block and the start of the range.
    pub(crate) skip: usize,
    /// Length of the range.
    pub(crate) range: usize,
    /// Length of the blocks.
    pub(crate) len: usize,
}

impl Span {
    /// The largest offset a block can end at.
    pub(crate) const MAX_END: u64 = i64::MAX as u64 - i64::MAX as u64 % BLOCK as u64;

    /// Return the blocks that hold the `len` bytes at `offset`, or `None` when they end past the
    /// largest file offset.
    pub(crate) fn new(offset: u64, len: usize) -> Option<Self> {
        let within = offset % BLOCK as u64;
        let skip = within as usize;
        let span = Self {
            offset: offset - within,
            skip,
            range: len,
            len: skip.checked_add(len)?.checked_next_multiple_of(BLOCK)?,
        };
        span.offset
            .checked_add(span.len as u64)
            .is_some_and(|end| end <= Self::MAX_END)
            .then_some(span)
    }

    /// Return whether the range is exactly its blocks.
    pub(crate) const fn is_whole(&self) -> bool {
        self.range == self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process};

    /// Reading the start of a file returns every byte asked for, up to the end of the file, and
    /// leaves the descriptor as it was.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_read_start() {
        let path = env::temp_dir().join(format!("storage_read_start_{}", process::id()));
        let data: Vec<u8> = (0..BLOCK + 100).map(|i| (i % 251) as u8).collect();
        for file_len in [0, 5, BLOCK - 1, BLOCK, BLOCK + 100] {
            fs::write(&path, &data[..file_len]).unwrap();
            let file = File::open(&path).unwrap();
            for direct in [false, true] {
                for len in [0, 8, BLOCK - 1, BLOCK] {
                    let access = Access::new(direct);
                    let start = access.read_start(&file, len).unwrap();
                    assert_eq!(start.as_ref(), &data[..len.min(file_len)]);
                    assert_eq!(access.is_direct(), direct);
                }
            }
        }
        fs::remove_file(path).unwrap();
    }

    /// Writing whole blocks at the start of a file keeps a direct descriptor direct. Any other
    /// write switches it to buffered I/O.
    #[test]
    fn test_write_start() {
        let path = env::temp_dir().join(format!("storage_write_start_{}", process::id()));
        for (len, whole) in [(8, false), (BLOCK, true), (BLOCK + 8, false)] {
            let file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            let access = Access::request(&file).unwrap();
            let direct = access.is_direct();
            assert_eq!(direct, cfg!(target_os = "linux"));

            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            access.write_start(&file, &data).unwrap();
            assert_eq!(access.is_direct(), direct && whole);
            assert_eq!(fs::read(&path).unwrap(), data);
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_span() {
        let block = BLOCK as u64;
        for (offset, len, expected, whole) in [
            (0, BLOCK, (0, 0, BLOCK), true),
            (block, 3 * BLOCK, (block, 0, 3 * BLOCK), true),
            (0, 1, (0, 0, BLOCK), false),
            (block - 1, 1, (0, BLOCK - 1, BLOCK), false),
            (block - 1, 2, (0, BLOCK - 1, 2 * BLOCK), false),
            (block + 7, BLOCK, (block, 7, 2 * BLOCK), false),
        ] {
            let span = Span::new(offset, len).unwrap();
            assert_eq!((span.offset, span.skip, span.len), expected);
            assert_eq!(span.is_whole(), whole);
        }

        // The blocks of a range near the largest offset can end past it.
        let last = i64::MAX as u64;
        assert!(Span::new(last - 1, 1).is_none());
        assert!(Span::new(last - 2 * block, 1).is_some());
        assert!(Span::new(0, usize::MAX).is_none());
    }

    /// A file whose filesystem rejects direct I/O is buffered from the start and stays readable.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_request_without_direct_support() {
        // procfs rejects O_DIRECT.
        let file = File::open("/proc/self/stat").unwrap();
        let access = Access::request(&file).unwrap();
        assert!(!access.is_direct());
        assert!(access.hold().is_none());
        assert_eq!(access.read_start(&file, 1).unwrap().len(), 1);
    }
}
