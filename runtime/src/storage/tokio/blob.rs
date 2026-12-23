use crate::{
    Buf, Error, Handle, IoBufMut, IoBufs, IoBufsMut, ReadOptions, WriteOptions,
    storage::{
        Generation, Pending, Sender, Tracker,
        direct::{Access, BLOCK, Span},
        hold::{Held, Hold},
        read_offset,
    },
};
use bytes::{BufMut as _, buf::UninitSlice};
use cfg_if::cfg_if;
use commonware_formatting::hex;
use commonware_utils::{
    NZUsize, Widen,
    channel::oneshot,
    sync::{Mutex, MutexGuard},
};
use futures::{StreamExt as _, stream};
use std::{
    fs::File,
    io::IoSlice,
    ops::Deref,
    os::{fd::AsRawFd, unix::fs::FileExt},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
#[cfg(test)]
use std::{sync::mpsc, thread};
use tokio::task;

cfg_if! {
    if #[cfg(any(
        all(target_os = "linux", not(target_env = "musl")),
        target_os = "android",
        target_os = "hurd",
    ))] {
        // The ordinary pread can have a 32-bit offset on these targets.
        use libc::pread64 as pread;
    } else {
        use libc::pread;
    }
}

// The most bytes one positioned read requests. Apple rejects a count above INT_MAX.
const READ_LIMIT: usize = if cfg!(target_vendor = "apple") {
    libc::c_int::MAX as usize
} else {
    libc::ssize_t::MAX as usize
};

// Linux rejects more than IOV_MAX (1024) iovecs with EINVAL. Use the maximum so storage writes
// span as few submissions as possible.
const IOVEC_BATCH_SIZE: usize = 1024;

#[cfg(target_os = "linux")]
mod aio;

/// Page-cache policy for one positioned I/O request.
enum Cache {
    /// Use the operating system's normal page-cache behavior.
    Enabled,
    /// Best-effort bypass of the page cache while the backend supports it.
    Disabled,
}

impl Cache {
    /// Return whether the next Linux submission should request cache bypass.
    fn is_disabled(&self, supported: &AtomicBool) -> bool {
        cfg!(target_os = "linux")
            && matches!(self, Self::Disabled)
            && supported.load(Ordering::Relaxed)
    }

    /// Return whether an unsupported cache-bypass attempt should be retried with normal caching.
    fn retry_cached(
        &mut self,
        supported: &AtomicBool,
        err: &std::io::Error,
        attempted_dont_cache: bool,
    ) -> bool {
        if err.raw_os_error() != Some(libc::EOPNOTSUPP) || !attempted_dont_cache {
            return false;
        }
        let Self::Disabled = std::mem::replace(self, Self::Enabled) else {
            return false;
        };
        supported.store(false, Ordering::Relaxed);
        true
    }
}

/// Field order keeps the directory hold until the descriptor closes.
struct Files {
    file: Held,
    #[cfg(test)]
    closed: Closed,
}

impl Deref for Files {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

/// Reports the thread that dropped it, after the fields declared before it.
#[cfg(test)]
#[derive(Default)]
struct Closed(Mutex<Option<oneshot::Sender<thread::ThreadId>>>);

#[cfg(test)]
impl Drop for Closed {
    fn drop(&mut self) {
        if let Some(closed) = self.0.get_mut().take() {
            let _ = closed.send(thread::current().id());
        }
    }
}

/// Every operation retains the open until its I/O and durability accounting finish.
/// The next open establishes any outstanding mutations before returning.
struct Shared {
    /// Taken only in `drop`, when closing can free an unlinked file's blocks.
    files: Option<Files>,
    /// Whether the descriptor uses direct I/O.
    access: Access,
    tracker: Tracker,
    durability: Mutex<()>,
    pending: Arc<Pending>,
    key: (String, Vec<u8>),
    /// Settles the open once its last handle dropped and every operation finished.
    promise: OnceLock<Sender>,
    /// Whether the kernel and filesystem may support `RWF_DONTCACHE`.
    /// Cleared on the first EOPNOTSUPP to avoid probing on every hinted I/O operation.
    dont_cache_supported: AtomicBool,
    /// The opening runtime takes the last close unless the open failed to reach its caller.
    runtime: Option<tokio::runtime::Handle>,
    #[cfg(test)]
    test: Hooks,
}

/// Hooks for controlling blocking storage operations in lifecycle tests.
#[cfg(test)]
#[derive(Default)]
struct Hooks {
    /// Pause the next plain write that uses a single buffer and no per-write flags, or the next
    /// resize, after it enters the blocking pool.
    before_mutation: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>,
    /// Pause the next sync after the filesystem operation completes, or a durable write whose
    /// write failed.
    after_sync: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>,
    /// Pause the next start_sync worker after publishing its completion.
    after_start_sync: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>,
    /// Ranges batched reads served from their direct reads rather than a positioned fallback.
    #[cfg(target_os = "linux")]
    direct_reads: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Shared {
    fn wait_before_mutation(&self) {
        let hook = self.test.before_mutation.lock().take();
        if let Some((entered, release)) = hook {
            let _ = entered.send(());
            let _ = release.recv();
        }
    }

    fn wait_after_sync(&self) {
        let hook = self.test.after_sync.lock().take();
        if let Some((entered, release)) = hook {
            let _ = entered.send(());
            let _ = release.recv();
        }
    }
}

impl Deref for Shared {
    type Target = Files;

    fn deref(&self) -> &Files {
        self.files.as_ref().expect("files are present until drop")
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Publish the outcome before handing the descriptor to the blocking pool.
        if let Some(sender) = self.promise.take() {
            self.pending.settle(
                &self.key,
                sender,
                self.tracker.is_dirty(),
                self.tracker.failure(),
            );
        }

        // A partition removal can unlink the file before it forgets the name.
        // Even an open that settled above can free the file's blocks on its last close.
        if let Some(runtime) = &self.runtime {
            let files = self.files.take();
            runtime.spawn_blocking(move || drop(files));
        }
    }
}

impl Shared {
    /// Return the blocks to read with direct I/O for the `len` bytes at `offset`, or `None` to read
    /// them through the page cache.
    ///
    /// A read that wants the page cache ends direct I/O for the open, as does one whose blocks end
    /// past the largest file offset.
    fn direct_read(&self, cache: &Cache, offset: u64, len: usize) -> Result<Option<Span>, Error> {
        if !self.access.is_direct() {
            return Ok(None);
        }
        let span = match cache {
            Cache::Disabled => Span::new(offset, len),
            Cache::Enabled => None,
        };
        if span.is_none() {
            self.access.leave(self)?;
        }
        Ok(span)
    }

    /// Serialize a blocking barrier with its terminal accounting.
    fn durability(&self) -> Result<MutexGuard<'_, ()>, Error> {
        let guard = self.durability.lock();
        if let Some(error) = self.tracker.failure() {
            return Err(error);
        }
        Ok(guard)
    }

    fn barrier(&self) -> Result<(), Error> {
        // Data durability is the contract. `sync_data` covers the bytes and metadata required to
        // retrieve them, including file size, while avoiding timestamp-only journal commits.
        // Other platforms retain `sync_all` for their platform-specific guarantees.
        cfg_if! {
            if #[cfg(target_os = "linux")] {
                let result = self.file.sync_data();
            } else {
                let result = self.file.sync_all();
            }
        }
        let (partition, name) = &self.key;
        let result =
            result.map_err(|e| Error::BlobSyncFailed(partition.clone(), hex(name), e.into()));
        #[cfg(test)]
        let result = {
            let result = self.pending.take_flush_failure().map_or(result, Err);
            self.wait_after_sync();
            result
        };
        result
    }

    /// Flush this open's mutations, crediting the tracker on success and poisoning it on failure.
    /// A poisoned open rejects every later durability claim.
    fn flush(&self, seen: u64) -> Result<(), Error> {
        let _durability = self.durability()?;
        match self.barrier() {
            Ok(()) => self.tracker.end_sync(seen),
            Err(error) => {
                self.tracker.poison(&error);
                Err(error)
            }
        }
    }

    /// Establish a settled predecessor's debt through this open's file.
    ///
    /// A failure also poisons this open, so its settlement retains the error even when a
    /// successor was admitted during the flush. Removing or recreating the name clears the error.
    fn complete(&self) -> Result<(), Error> {
        #[cfg(test)]
        self.pending.before_complete();
        let result = self.barrier();
        if let Err(error) = &result {
            self.tracker.poison(error);
        }
        #[cfg(test)]
        if result.is_ok() {
            self.pending.completed();
        }
        result
    }
}

pub struct Blob {
    /// File state retained by issued operations.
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
            let _ = self.shared.promise.set(sender);
        }
    }
}

impl Blob {
    /// Close an undelivered open on its blocking worker before it takes another job.
    pub(super) fn discard(mut self) {
        let shared = Arc::get_mut(&mut self.shared).expect("undelivered blob has a single owner");
        shared.runtime = None;
    }

    /// Establish what the settled predecessor left unflushed, then read the captured file's
    /// length. A failed flush is retained until the name is removed or recreated.
    pub(super) async fn complete(&self) -> Result<u64, Error> {
        let shared = self.shared.clone();
        let identity = Arc::downgrade(&self.generation);
        let offset = self.data_offset;
        task::spawn_blocking(move || {
            #[cfg(test)]
            {
                let hook = shared.pending.test.before_metadata.lock().take();
                if let Some((entered, release)) = hook {
                    let _ = entered.send(());
                    let _ = release.recv();
                }
            }
            if shared.pending.debt(&shared.key, &identity)? {
                let result = shared.complete();
                shared.pending.clear(&shared.key, &identity, &result);
                result?;
            }
            Ok(shared.metadata()?.len() - offset)
        })
        .await
        .map_err(|_| Error::ReadFailed)?
    }

    pub(crate) fn new(
        file: File,
        access: Access,
        data_offset: u64,
        hold: Arc<Hold>,
        generation: Arc<Generation>,
    ) -> Self {
        let shared = Arc::new(Shared {
            files: Some(Files {
                file: Held::new(file, hold),
                #[cfg(test)]
                closed: Closed::default(),
            }),
            access,
            tracker: Tracker::default(),
            durability: Mutex::new(()),
            pending: generation.pending.clone(),
            key: generation.key.clone(),
            promise: OnceLock::new(),
            dont_cache_supported: AtomicBool::new(true),
            runtime: tokio::runtime::Handle::try_current().ok(),
            #[cfg(test)]
            test: Hooks::default(),
        });
        Self {
            shared,
            generation,
            data_offset,
        }
    }

    /// Number of syncs this open skipped because it had nothing to persist.
    #[cfg(test)]
    pub(super) fn skipped_syncs(&self) -> u64 {
        self.shared.tracker.skipped()
    }

    /// Read the `len` bytes at `offset` into a new buffer.
    ///
    /// The buffer of a direct read is a view of the blocks that hold the range.
    fn read_owned_at(
        cache: Cache,
        file: &Shared,
        offset: u64,
        len: usize,
    ) -> Result<IoBufMut, Error> {
        if let Some(span) = file.direct_read(&cache, offset, len)? {
            return Self::read_direct(file, &span);
        }
        let mut buf = IoBufMut::with_capacity(len);
        Self::read_exact_at(cache, file, &mut buf.chunk_mut()[..len], offset)?;
        // SAFETY: read_exact_at returned Ok, so it wrote all `len` bytes.
        unsafe { buf.advance_mut(len) };
        Ok(buf)
    }

    /// Read the range of `span` by reading its blocks.
    ///
    /// The result is the blocks' allocation narrowed to the range, so a caller that retains the
    /// bytes retains the whole allocation. A range that ends past the end of the file fails with
    /// [Error::BlobInsufficientLength].
    fn read_direct(file: &File, span: &Span) -> Result<IoBufMut, Error> {
        let mut buf =
            IoBufMut::try_with_alignment(span.len, NZUsize!(BLOCK)).ok_or(Error::OffsetOverflow)?;

        // Only the kernel writes the allocation, and only the bytes it reported become readable.
        let end = span.skip + span.range;
        let mut filled = 0;
        while filled < end {
            let count = (span.len - filled).min(READ_LIMIT - READ_LIMIT % BLOCK);
            // SAFETY: `file` owns a valid fd for this call. `filled < end <= span.len`, so the
            // `count` bytes at `filled` lie within the allocation, which nothing else accesses
            // until the read returns.
            let ret = unsafe {
                pread(
                    file.as_raw_fd(),
                    buf.as_mut_ptr().add(filled).cast(),
                    count,
                    (span.offset + filled as u64) as _,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }

            // A read that stops inside a block resumes at that block's start. One that completes no
            // block has reached the end of the file, unless the file holds the rest of the range.
            let read = filled + ret as usize;
            let next = if read < end {
                read - read % BLOCK
            } else {
                read
            };
            if next == filled && file.metadata()?.len() < span.offset + end as u64 {
                return Err(Error::BlobInsufficientLength);
            }
            filled = next;
        }

        // SAFETY: the kernel initialized the first `filled >= end` bytes of the allocation.
        unsafe { buf.set_len(end) };
        buf.advance(span.skip);
        Ok(buf)
    }

    /// Fill `buf` from `offset` on a descriptor that is not direct.
    #[cfg(target_os = "linux")]
    fn read_exact_at(
        mut cache: Cache,
        file: &Shared,
        mut buf: &mut UninitSlice,
        mut offset: u64,
    ) -> Result<(), Error> {
        if !cache.is_disabled(&file.dont_cache_supported) {
            return Self::read_exact_cached(file, buf, offset);
        }

        while buf.len() != 0 {
            // On 32-bit Linux glibc, preadv2 takes a 32-bit off_t while pread64 takes 64-bit.
            let Ok(position) = libc::off_t::try_from(offset) else {
                return Self::read_exact_cached(file, buf, offset);
            };
            let iovec = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            // SAFETY: `file` owns a valid fd for this call. `iovec` describes the exclusive
            // writable destination borrowed for the duration of the syscall.
            let ret = unsafe {
                libc::preadv2(file.as_raw_fd(), &iovec, 1, position, libc::RWF_DONTCACHE)
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if cache.retry_cached(&file.dont_cache_supported, &err, true) {
                    return Self::read_exact_cached(file, buf, offset);
                }
                return Err(err.into());
            }

            let bytes_read = ret as usize;
            if bytes_read == 0 {
                return Err(Error::BlobInsufficientLength);
            }
            let read = buf;
            buf = &mut read[bytes_read..];
            offset = offset
                .checked_add(bytes_read as u64)
                .ok_or(Error::OffsetOverflow)?;
        }
        Ok(())
    }

    /// Fill `buf` from `offset` on a descriptor that is not direct.
    #[cfg(not(target_os = "linux"))]
    fn read_exact_at(
        _: Cache,
        file: &Shared,
        buf: &mut UninitSlice,
        offset: u64,
    ) -> Result<(), Error> {
        Self::read_exact_cached(file, buf, offset)
    }

    /// Fill `buf` from `offset` through the page cache. A range that ends past the end of the
    /// file fails with [Error::BlobInsufficientLength].
    fn read_exact_cached(file: &Shared, buf: &mut UninitSlice, offset: u64) -> Result<(), Error> {
        Self::pread_exact(file, buf, offset).map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => Error::BlobInsufficientLength,
            _ => error.into(),
        })
    }

    /// Fill `buf` from `offset` through the page cache, as [FileExt::read_exact_at] fills an
    /// initialized slice. Fails with [std::io::ErrorKind::UnexpectedEof] if the file ends first.
    fn pread_exact(file: &File, mut buf: &mut UninitSlice, mut offset: u64) -> std::io::Result<()> {
        while buf.len() != 0 {
            // SAFETY: `file` owns a valid fd for this call, and `buf` is the exclusive writable
            // destination of at least the requested count for the duration of the syscall. As in
            // the standard library, an offset past the largest signed one turns negative and the
            // kernel rejects it.
            let ret = unsafe {
                pread(
                    file.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len().min(READ_LIMIT),
                    offset as _,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if ret == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let bytes_read = ret as usize;
            let read = buf;
            buf = &mut read[bytes_read..];
            offset += bytes_read as u64;
        }
        Ok(())
    }

    fn write_single_at(file: &File, offset: u64, buf: &[u8]) -> Result<(), Error> {
        file.write_all_at(buf, offset)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::WriteZero => Error::WriteFailed,
                _ => err.into(),
            })
    }

    /// Return `bufs` in memory that direct I/O can write from, copying them unless they already
    /// are. Their length must be a multiple of a block.
    fn align(bufs: &IoBufs) -> Result<IoBufs, Error> {
        let mut aligned = true;
        bufs.for_each_chunk(|chunk| {
            aligned &=
                chunk.as_ptr().addr().is_multiple_of(BLOCK) && chunk.len().is_multiple_of(BLOCK);
        });
        if aligned {
            return Ok(bufs.clone());
        }
        let mut blocks = IoBufMut::try_with_alignment(bufs.len(), NZUsize!(BLOCK))
            .ok_or(Error::OffsetOverflow)?;
        bufs.for_each_chunk(|chunk| blocks.put_slice(chunk));
        Ok(blocks.into())
    }

    /// Write `bufs` at `offset`, batching up to [IOVEC_BATCH_SIZE] iovecs per submission.
    ///
    /// `flags` apply to every submission, so callers must only pass durability flags when the
    /// write fits one submission. Hinted submissions carry `RWF_DONTCACHE` on Linux while the
    /// backend may support it. An EOPNOTSUPP disables the hint and retries normally.
    fn write_vectored_at(
        mut cache: Cache,
        file: &Shared,
        mut offset: u64,
        bufs: &mut IoBufs,
        flags: Option<libc::c_int>,
    ) -> Result<(), Error> {
        assert!(
            flags.is_none() || bufs.chunk_count() <= IOVEC_BATCH_SIZE,
            "durability flags on a multi-submission write serialize its batches"
        );

        while bufs.has_remaining() {
            // Scratch sized to the write, so small vectored writes never initialize a
            // full IOVEC_BATCH_SIZE array.
            let mut io_slices = vec![IoSlice::new(&[]); bufs.chunk_count().min(IOVEC_BATCH_SIZE)];
            let io_slices_len = bufs.chunks_vectored(&mut io_slices);
            assert!(
                io_slices_len > 0,
                "chunks_vectored should produce at least one slice when bufs has remaining"
            );

            // On targets with a 32-bit off_t (such as 32-bit Linux glibc and 32-bit Android),
            // pwritev/pwritev2 cannot address offsets >= 2 GiB. Fall back to large-file
            // positioned writes when no per-write durability flag is set.
            let Ok(position) = libc::off_t::try_from(offset) else {
                assert!(
                    flags.is_none(),
                    "durability flags require offsets representable by pwritev2"
                );
                while bufs.has_remaining() {
                    let chunk = bufs.chunk();
                    let chunk_len = chunk.len();
                    Self::write_single_at(file, offset, chunk)?;
                    bufs.advance(chunk_len);
                    offset = offset
                        .checked_add(Widen::widen(chunk_len))
                        .ok_or(Error::OffsetOverflow)?;
                }
                return Ok(());
            };

            cfg_if! {
                if #[cfg(target_os = "linux")] {
                    let attempted_dont_cache = cache.is_disabled(&file.dont_cache_supported);
                    // SAFETY: `IoSlice` is ABI-compatible with `libc::iovec` on Unix.
                    // `io_slices` points to valid readable buffers held alive for this syscall.
                    let ret = unsafe {
                        libc::pwritev2(
                            file.as_raw_fd(),
                            io_slices.as_ptr().cast::<libc::iovec>(),
                            io_slices_len as i32,
                            position,
                            flags.unwrap_or(0)
                                | if attempted_dont_cache { libc::RWF_DONTCACHE } else { 0 },
                        )
                    };
                } else {
                    let _ = &cache;
                    let attempted_dont_cache = false;
                    assert!(flags.is_none(), "flags are only supported on Linux");

                    // SAFETY: `IoSlice` is ABI-compatible with `libc::iovec` on Unix.
                    // `io_slices` points to valid readable buffers held alive for this syscall.
                    let ret = unsafe {
                        libc::pwritev(
                            file.as_raw_fd(),
                            io_slices.as_ptr().cast::<libc::iovec>(),
                            io_slices_len as i32,
                            position,
                        )
                    };
                }
            }

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }

                // Retry normally and stop requesting an unsupported cache-bypass hint.
                if cache.retry_cached(&file.dont_cache_supported, &err, attempted_dont_cache) {
                    continue;
                }
                return Err(err.into());
            }

            let bytes_written = ret as usize;
            if bytes_written == 0 {
                return Err(Error::WriteFailed);
            }
            bufs.advance(bytes_written);
            offset = offset
                .checked_add(bytes_written as u64)
                .ok_or(Error::OffsetOverflow)?;
        }

        Ok(())
    }
}

#[cfg(test)]
impl Blob {
    /// Make the blob hold exactly `data` without ending direct I/O on it.
    async fn fill(&self, data: &[u8]) {
        use crate::Blob as _;

        let mut blocks = data.to_vec();
        blocks.resize(data.len().next_multiple_of(BLOCK), 0);
        self.write_at(0, blocks, WriteOptions::DONT_CACHE)
            .await
            .unwrap();
        self.resize(data.len() as u64).await.unwrap();
    }
}

impl crate::Blob for Blob {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        // Reject a range no buffer or file can hold before allocating.
        let physical = read_offset(self.data_offset, offset, len).ok_or(Error::OffsetOverflow)?;

        // A direct read hands out the blocks it read, narrowed to the range, without copying.
        if options.contains(ReadOptions::DONT_CACHE) && len > 0 {
            let file = self.shared.clone();
            return task::spawn_blocking(move || {
                Self::read_owned_at(Cache::Disabled, &file, physical, len).map(Into::into)
            })
            .await
            .map_err(|_| Error::ReadFailed)?;
        }

        self.read_at_buf(offset, len, IoBufMut::with_capacity(len), options)
            .await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let mut bufs = bufs.into();
        // SAFETY: the buffers are returned only once all `len` bytes are written, through
        // UninitSlice or copy_from_slice, neither of which makes a slice over them.
        unsafe { bufs.set_len(len) };
        let offset = read_offset(self.data_offset, offset, len).ok_or(Error::OffsetOverflow)?;
        if len == 0 {
            return Ok(bufs);
        }
        let file = self.shared.clone();
        let cache = if options.contains(ReadOptions::DONT_CACHE) {
            Cache::Disabled
        } else {
            Cache::Enabled
        };
        task::spawn_blocking(move || {
            // A direct read fills whole blocks, so the range is copied into the caller's buffers.
            if let Some(span) = file.direct_read(&cache, offset, len)? {
                let buf = Self::read_direct(&file, &span)?;
                bufs.copy_from_slice(buf.as_ref());
                return Ok(bufs);
            }

            // Otherwise read the range through the page cache.
            if let Some(buf) = bufs.as_single_mut() {
                // Read directly into the single buffer (zero-copy), through its capacity.
                buf.clear();
                Self::read_exact_at(cache, &file, &mut buf.chunk_mut()[..len], offset)?;
                // SAFETY: read_exact_at returned Ok, so it wrote all `len` bytes.
                unsafe { buf.advance_mut(len) };
            } else {
                // Read into a temporary contiguous buffer and copy back to preserve structure.
                let temp = Self::read_owned_at(cache, &file, offset, len)?;
                bufs.copy_from_slice(temp.as_ref());
            }
            Ok(bufs)
        })
        .await
        .map_err(|_| Error::ReadFailed)?
    }

    fn read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> impl futures::Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
        // Uncached reads use direct I/O where they can, submitted together so the device sees them
        // all at once.
        #[cfg(target_os = "linux")]
        if options.contains(ReadOptions::DONT_CACHE) {
            return aio::read_many(&self.shared, self.data_offset, ranges);
        }

        // Other reads run one per blocking task. Every range is checked before any read starts, so
        // a batch with a bad range yields only its error.
        if ranges
            .iter()
            .any(|&(offset, len)| read_offset(self.data_offset, offset, len).is_none())
        {
            return stream::iter([Err(Error::OffsetOverflow)]).boxed();
        }

        crate::read_each(self, ranges, options).boxed()
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        // Reads the page cache need not retain bypass it with direct I/O, submitted together.
        #[cfg(target_os = "linux")]
        if options.contains(ReadOptions::DONT_CACHE) {
            let reads = aio::read_many(&self.shared, self.data_offset, ranges);
            return Handle::from_future(crate::collect_reads(reads, ranges.len()));
        }

        // Reads it should retain go through it, one blocking task per read as read_at does.
        // Every range is checked before any read starts, so a bad range leaves none behind.
        let mut offsets = Vec::with_capacity(ranges.len());
        for &(offset, len) in ranges {
            let Some(offset) = read_offset(self.data_offset, offset, len) else {
                return Handle::ready(Err(Error::OffsetOverflow));
            };
            offsets.push((offset, len));
        }
        let reads = offsets
            .into_iter()
            .map(|(offset, len)| {
                if len == 0 {
                    return Handle::ready(Ok(IoBufMut::default().into()));
                }
                let cache = if options.contains(ReadOptions::DONT_CACHE) {
                    Cache::Disabled
                } else {
                    Cache::Enabled
                };
                let (tx, rx) = oneshot::channel();
                let file = self.shared.clone();
                task::spawn_blocking(move || {
                    let result = Self::read_owned_at(cache, &file, offset, len);
                    let _ = tx.send(result.map(Into::into));
                });
                Handle::from_receiver(rx)
            })
            .collect();
        crate::join_reads(reads)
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

        // Validate the signed file extent before recording debt or entering the blocking pool.
        // Each submission after partial progress then has a representable offset.
        let end = offset
            .checked_add(Widen::widen(bufs.len()))
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or(Error::OffsetOverflow)?;

        // Derive per-write policy from the requested options. The blocking worker checks
        // backend support before each hinted submission.
        let file = self.shared.clone();
        let sync = options.contains(WriteOptions::SYNC);
        if sync && let Some(error) = self.shared.tracker.failure() {
            return Err(error);
        }
        let cache = if options.contains(WriteOptions::DONT_CACHE) {
            Cache::Disabled
        } else {
            Cache::Enabled
        };

        // Plain syscall paths own mutation debt before submission, including worker unwind.
        // On Linux, a SYNC write fitting one submission fuses the barrier into that write, unless
        // it is direct and extends the file. Other SYNC writes finish with a full-file flush.
        cfg_if! {
            if #[cfg(target_os = "linux")] {
                let flags = (sync
                    && bufs.chunk_count() <= IOVEC_BATCH_SIZE
                    && libc::off_t::try_from(end).is_ok())
                    .then_some(libc::RWF_DSYNC);
            } else {
                let flags: Option<libc::c_int> = None;
            }
        }
        if flags.is_none() {
            self.shared.tracker.write();
        }
        task::spawn_blocking(move || {
            // An uncached write of whole blocks keeps the open direct. Any other write needs the
            // page cache, which ends direct I/O for the open.
            let owners;
            let direct = match cache {
                Cache::Disabled
                    if Span::new(offset, bufs.len()).is_some_and(|span| span.is_whole()) =>
                {
                    file.access.hold()
                }
                _ => {
                    file.access.leave(&file)?;
                    None
                }
            };

            // The caller's buffers are kept until every guard is released, so no buffer destructor
            // runs under one. A direct write needs no hint to bypass the page cache.
            let (bufs, cache) = if direct.is_some() {
                let blocks = Self::align(&bufs)?;
                owners = Some(bufs);
                (blocks, Cache::Enabled)
            } else {
                owners = sync.then(|| bufs.clone());
                (bufs, cache)
            };

            // Before Linux 6.7, ext4 can report a direct write that extends a file durable before
            // the file's new size is, so a durable one is flushed separately.
            let flags = if direct.is_some() && flags.is_some() && end > file.metadata()?.len() {
                file.tracker.write();
                None
            } else {
                flags
            };
            let fused = flags.is_some();

            // Preserve the single-buffer fast path when no option requires per-write flags.
            let mut bufs = if !sync && !cache.is_disabled(&file.dont_cache_supported) {
                match bufs.try_into_single() {
                    Ok(buf) => {
                        #[cfg(test)]
                        file.wait_before_mutation();
                        Self::write_single_at(&file, offset, buf.as_ref())?;
                        file.tracker.complete();
                        return Ok(());
                    }
                    Err(bufs) => bufs,
                }
            } else {
                bufs
            };

            // A durable write holds the open's durability guard until it retains a failure, so a
            // concurrent barrier cannot certify earlier writes after the write consumed the
            // kernel's writeback error.
            let durability = if sync { Some(file.durability()?) } else { None };
            let result = Self::write_vectored_at(cache, &file, offset, &mut bufs, flags);
            #[cfg(test)]
            if fused || (sync && result.is_err()) {
                file.wait_after_sync();
            }
            if sync && let Err(error) = &result {
                // A failed durable write may have consumed the kernel's writeback error, in its
                // fused barrier or within the write itself, as on a synchronous inode or mount.
                if fused {
                    file.tracker.write();
                }
                let (partition, name) = &file.key;
                let error = match error {
                    Error::Io(error) => {
                        Error::BlobSyncFailed(partition.clone(), hex(name), error.clone())
                    }
                    error => error.clone(),
                };
                file.tracker.poison(&error);
            }
            result?;
            if !fused {
                file.tracker.complete();
            }
            drop(durability);
            drop(direct);
            drop(owners);
            if sync && !fused {
                let seen = file.tracker.begin_sync();
                file.flush(seen)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::WriteFailed)?
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        let file = self.shared.clone();
        // Validate the signed file length before mutation accounting.
        let len = len
            .checked_add(self.data_offset)
            .filter(|len| *len <= i64::MAX as u64)
            .ok_or(Error::OffsetOverflow)?;
        self.shared.tracker.write();
        task::spawn_blocking(move || {
            #[cfg(test)]
            file.wait_before_mutation();
            file.set_len(len)?;
            file.tracker.complete();
            Ok(())
        })
        .await
        .map_err(|e| e.into())
        .and_then(|r: std::io::Result<()>| r)
        .map_err(|e| {
            let (partition, name) = &self.shared.key;
            Error::BlobResizeFailed(partition.clone(), hex(name), e.into())
        })?;
        Ok(())
    }

    async fn sync(&self) -> Result<(), Error> {
        if let Some(error) = self.shared.tracker.failure() {
            return Err(error);
        }
        if !self.shared.tracker.is_dirty() {
            #[cfg(test)]
            self.shared.tracker.skip_sync();
            return Ok(());
        }
        let file = self.shared.clone();
        let seen = self.shared.tracker.begin_sync();
        task::spawn_blocking(move || file.flush(seen))
            .await
            .map_err(|e| {
                let err: std::io::Error = e.into();
                let (partition, name) = &self.shared.key;
                Error::BlobSyncFailed(partition.clone(), hex(name), err.into())
            })?
    }

    async fn start_sync(&self) -> Handle<()> {
        if let Some(error) = self.shared.tracker.failure() {
            return Handle::ready(Err(error));
        }
        if !self.shared.tracker.is_dirty() {
            #[cfg(test)]
            self.shared.tracker.skip_sync();
            return Handle::ready(Ok(()));
        }
        let (tx, rx) = oneshot::channel();
        let file = self.shared.clone();
        let seen = self.shared.tracker.begin_sync();
        #[cfg(test)]
        let after_start_sync = file.test.after_start_sync.lock().take();
        task::spawn_blocking(move || {
            // Release this operation's blob ownership before publishing its completion.
            let result = file.flush(seen);
            drop(file);
            let _ = tx.send(result);
            #[cfg(test)]
            if let Some((entered, release)) = after_start_sync {
                let _ = entered.send(());
                let _ = release.recv();
            }
        });
        Handle::from_receiver(rx)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::{
        Blob as _, BlobVersion, Storage as _,
        storage::{
            Layout,
            tokio::{Config, Storage},
        },
    };
    use commonware_utils::futures::try_join_all;
    use futures::{FutureExt as _, TryStreamExt as _};
    use rand::RngExt as _;
    use std::{
        env,
        ops::RangeInclusive,
        path::{Path, PathBuf},
        process,
        time::Duration,
    };

    fn storage_for_reopen_test(label: &str, layouts: RangeInclusive<Layout>) -> (Storage, PathBuf) {
        let directory = env::temp_dir().join(format!("storage_tokio_{label}_{}", process::id()));
        (
            Storage::new(Config::new(directory.clone(), layouts)),
            directory,
        )
    }

    /// Create the file `name` and open it as a blob. Whole-block I/O is also valid on an ordinary
    /// descriptor, so an open that is treated as `direct` can be tested on any platform.
    fn blob_with_access(storage: &Storage, directory: &Path, name: &str, direct: bool) -> Blob {
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.join(name))
            .unwrap();
        let (generation, _, _) = storage
            .pending
            .admit("partition", name.as_bytes(), false)
            .unwrap();
        Blob::new(
            file,
            Access::new(direct),
            0,
            storage.hold.clone(),
            generation,
        )
    }

    /// Positioned reads write a new buffer through its spare capacity, at an offset past the
    /// largest 32-bit one, with and without the page cache. A read the file ends before fails
    /// with [Error::BlobInsufficientLength].
    ///
    /// Miri runs the page-cache reads only, since it cannot call `preadv2`.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_positioned_read_into_spare_capacity() {
        let (storage, directory) = storage_for_reopen_test("positioned_read", Layout::ALL);
        let blob = blob_with_access(&storage, &directory, "file", false);

        // A sparse file whose only data lies past the largest 32-bit offset.
        let offset = 1u64 << 32;
        blob.shared.write_all_at(b"data", offset).unwrap();

        let caches: &[fn() -> Cache] = if cfg!(miri) {
            &[|| Cache::Enabled]
        } else {
            &[|| Cache::Enabled, || Cache::Disabled]
        };
        for cache in caches {
            let buf = Blob::read_owned_at(cache(), &blob.shared, offset, 4).unwrap();
            assert_eq!(buf.as_ref(), b"data");
            let buf = Blob::read_owned_at(cache(), &blob.shared, offset + 1, 0).unwrap();
            assert!(buf.is_empty());
            assert!(matches!(
                Blob::read_owned_at(cache(), &blob.shared, offset, 5),
                Err(Error::BlobInsufficientLength)
            ));
        }

        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Return whether the descriptor has `O_DIRECT` set.
    #[cfg(target_os = "linux")]
    fn has_direct_flag(blob: &Blob) -> bool {
        // SAFETY: the blob owns a valid fd for this call, which accesses no memory.
        let flags = unsafe { libc::fcntl(blob.shared.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        flags & libc::O_DIRECT != 0
    }

    /// The first operation that needs the page cache switches the open to buffered I/O for good.
    /// Uncached reads of any range, uncached writes of whole blocks, resizes, syncs, and reads that
    /// fail past the end do not.
    #[tokio::test]
    async fn test_access_leaves_direct_once() {
        #[derive(Clone, Copy, Debug)]
        enum Trigger {
            CachedRead,
            CachedReadBuf,
            CachedReadMany,
            CachedStartReadMany,
            CachedWrite,
            PartialWrite,
            PartialSyncWrite,
        }

        let (storage, directory) = storage_for_reopen_test("access_leaves", Layout::ALL);
        for (i, trigger) in [
            Trigger::CachedRead,
            Trigger::CachedReadBuf,
            Trigger::CachedReadMany,
            Trigger::CachedStartReadMany,
            Trigger::CachedWrite,
            Trigger::PartialWrite,
            Trigger::PartialSyncWrite,
        ]
        .into_iter()
        .enumerate()
        {
            // An open through storage is direct where the platform allows it.
            let opened = storage.open("opened", &[i as u8]).await.unwrap().0;
            let assumed = blob_with_access(&storage, &directory, &format!("{i}"), true);
            #[cfg(target_os = "linux")]
            {
                assert!(
                    opened.shared.access.is_direct(),
                    "temporary directory must support O_DIRECT"
                );
                assert!(has_direct_flag(&opened));
            }
            for blob in [opened, assumed] {
                let direct = blob.shared.access.is_direct();
                blob.fill(&[7; BLOCK + 100]).await;
                blob.write_at(
                    0,
                    vec![7; BLOCK],
                    WriteOptions::SYNC | WriteOptions::DONT_CACHE,
                )
                .await
                .unwrap();
                blob.sync().await.unwrap();
                for (offset, len) in [(0, BLOCK), (5, 10), (BLOCK as u64, 100)] {
                    let read = blob
                        .read_at(offset, len, ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                    assert_eq!(read.coalesce().as_ref(), vec![7; len]);
                }
                assert!(matches!(
                    blob.read_at(BLOCK as u64, 101, ReadOptions::DONT_CACHE)
                        .await,
                    Err(Error::BlobInsufficientLength)
                ));
                assert_eq!(blob.shared.access.is_direct(), direct);

                match trigger {
                    Trigger::CachedRead => {
                        blob.read_at(0, BLOCK, ReadOptions::default())
                            .await
                            .unwrap();
                    }
                    Trigger::CachedReadBuf => {
                        let buf = IoBufMut::with_capacity(9);
                        blob.read_at_buf(3, 9, buf, ReadOptions::default())
                            .await
                            .unwrap();
                    }
                    Trigger::CachedReadMany => {
                        blob.read_many(&[(3, 9)], ReadOptions::default())
                            .try_collect::<Vec<_>>()
                            .await
                            .unwrap();
                    }
                    Trigger::CachedStartReadMany => {
                        blob.start_read_many(&[(3, 9)], ReadOptions::default())
                            .await
                            .await
                            .unwrap();
                    }
                    Trigger::CachedWrite => blob
                        .write_at(0, vec![7; BLOCK], WriteOptions::default())
                        .await
                        .unwrap(),
                    Trigger::PartialWrite => blob
                        .write_at(1, vec![7], WriteOptions::DONT_CACHE)
                        .await
                        .unwrap(),
                    Trigger::PartialSyncWrite => blob
                        .write_at(1, vec![7], WriteOptions::SYNC | WriteOptions::DONT_CACHE)
                        .await
                        .unwrap(),
                }
                assert!(!blob.shared.access.is_direct(), "{trigger:?}");
                #[cfg(target_os = "linux")]
                assert!(!has_direct_flag(&blob), "{trigger:?}");

                // Whole-block uncached I/O keeps working and does not switch back.
                blob.write_at(0, vec![8; BLOCK], WriteOptions::DONT_CACHE)
                    .await
                    .unwrap();
                let read = blob
                    .read_at(0, BLOCK + 1, ReadOptions::DONT_CACHE)
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(read.as_ref()[..BLOCK], [8; BLOCK]);
                assert_eq!(read.as_ref()[BLOCK], 7);
                assert!(!blob.shared.access.is_direct());
            }
        }

        // Reading an existing header leaves the new open direct.
        let (blob, _) = storage.open("opened", &[0]).await.unwrap();
        assert_eq!(blob.shared.access.is_direct(), cfg!(target_os = "linux"));
        drop(blob);

        // Data that does not start on a block boundary can be read directly but not written, and
        // neither can the header before it.
        let unaligned = directory.join("v0");
        let v0 = Storage::new(Config::new(unaligned, Layout::V0..=Layout::V0));
        let (blob, _) = v0.open("partition", b"blob").await.unwrap();
        assert!(!blob.shared.access.is_direct());
        blob.write_at(0, vec![9; BLOCK], WriteOptions::DONT_CACHE)
            .await
            .unwrap();
        assert!(!blob.shared.access.is_direct());
        drop(blob);
        let (blob, _) = v0.open("partition", b"blob").await.unwrap();
        let read = blob
            .read_at(1, BLOCK - 1, ReadOptions::DONT_CACHE)
            .await
            .unwrap();
        assert_eq!(read.coalesce().as_ref(), [9; BLOCK - 1]);
        assert_eq!(blob.shared.access.is_direct(), cfg!(target_os = "linux"));
        drop(blob);
        drop(v0);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// The bytes and length of a blob match a byte vector before, across, and after the switch from
    /// direct to buffered I/O.
    #[tokio::test]
    async fn test_direct_open_matches_model() {
        let (storage, directory) = storage_for_reopen_test("direct_model", Layout::ALL);
        let mut rng = commonware_utils::test_rng();
        for round in 0..24u32 {
            let blob = if round % 2 == 0 {
                blob_with_access(&storage, &directory, &format!("{round}"), true)
            } else {
                let name = round.to_be_bytes();
                storage.open("partition", &name).await.unwrap().0
            };
            let direct = blob.shared.access.is_direct();
            let mut model: Vec<u8> = Vec::new();
            for step in 0..60u32 {
                // Only the second half of a round writes partial blocks or uses the page cache.
                let any = step >= 30;
                let offset = if any {
                    rng.random_range(0..=5 * BLOCK)
                } else {
                    rng.random_range(0..=5) * BLOCK
                };
                match rng.random_range(0..8) {
                    0 => {
                        let len = rng.random_range(0..=6 * BLOCK);
                        blob.resize(len as u64).await.unwrap();
                        model.resize(len, 0);
                    }
                    1 if step % 8 == 0 => blob.sync().await.unwrap(),
                    _ => {
                        let len = if any {
                            rng.random_range(1..2 * BLOCK)
                        } else {
                            rng.random_range(1..=2) * BLOCK
                        };
                        let data: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                        let split = rng.random_range(0..=len);
                        let bufs = IoBufs::from(vec![
                            crate::IoBuf::from(data[..split].to_vec()),
                            crate::IoBuf::from(data[split..].to_vec()),
                        ]);
                        let mut options = WriteOptions::default();
                        if !any || rng.random() {
                            options |= WriteOptions::DONT_CACHE;
                        }
                        if rng.random_range(0..16) == 0 {
                            options |= WriteOptions::SYNC;
                        }
                        blob.write_at(offset as u64, bufs, options).await.unwrap();
                        model.resize(model.len().max(offset + len), 0);
                        model[offset..offset + len].copy_from_slice(&data);
                    }
                }
                assert_eq!(
                    blob.shared.metadata().unwrap().len(),
                    model.len() as u64 + blob.data_offset,
                    "round {round} step {step}"
                );

                // Read the whole blob, a range within it, and a range that ends one byte past it.
                let options = if any && rng.random() {
                    ReadOptions::default()
                } else {
                    ReadOptions::DONT_CACHE
                };
                if !model.is_empty() {
                    let start = rng.random_range(0..model.len());
                    let len = rng.random_range(1..=model.len() - start);
                    for (start, len) in [(0, model.len()), (start, len)] {
                        let read = blob.read_at(start as u64, len, options).await.unwrap();
                        assert!(
                            read.coalesce().as_ref() == &model[start..start + len],
                            "round {round} step {step}"
                        );
                    }
                }
                let start = rng.random_range(0..=model.len());
                assert!(matches!(
                    blob.read_at(start as u64, model.len() - start + 1, options)
                        .await,
                    Err(Error::BlobInsufficientLength)
                ));
                if !any {
                    assert_eq!(blob.shared.access.is_direct(), direct);
                }
            }
            assert!(!blob.shared.access.is_direct());
        }
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Whole-block writes in flight while other writes and reads switch the open to buffered I/O
    /// all survive, and later reads see them.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_direct_writes_survive_the_switch() {
        const BLOCKS: usize = 64;
        let (storage, directory) = storage_for_reopen_test("direct_switch", Layout::ALL);
        for round in 0..20u8 {
            let (blob, _) = storage.open("partition", &[round]).await.unwrap();
            blob.fill(&[0xFF; BLOCKS * BLOCK]).await;

            // Every eighth block is written in two halves, and every other block whole.
            let writes = (0..BLOCKS).map(|i| {
                let blob = &blob;
                async move {
                    let offset = (i * BLOCK) as u64;
                    let value = i as u8;
                    if i % 8 != 7 {
                        let data = vec![value; BLOCK];
                        return blob.write_at(offset, data, WriteOptions::DONT_CACHE).await;
                    }
                    let half = BLOCK / 2;
                    futures::try_join!(
                        blob.write_at(offset, vec![value; half], WriteOptions::DONT_CACHE),
                        blob.write_at(
                            offset + half as u64,
                            vec![value; half],
                            WriteOptions::default()
                        ),
                    )?;
                    Ok(())
                }
            });
            try_join_all(writes).await.unwrap();
            assert!(!blob.shared.access.is_direct());

            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                let read = blob
                    .read_at(0, BLOCKS * BLOCK, options)
                    .await
                    .unwrap()
                    .coalesce();
                for (i, block) in read.as_ref().chunks(BLOCK).enumerate() {
                    assert!(
                        block.iter().all(|byte| *byte == i as u8),
                        "round {round} block {i}"
                    );
                }
            }
        }
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// An operation that needs the page cache waits for a direct write in flight.
    #[tokio::test]
    async fn test_switch_waits_for_direct_writes() {
        let (storage, directory) = storage_for_reopen_test("switch_waits", Layout::ALL);
        let blob = blob_with_access(&storage, &directory, "file", true);
        blob.fill(&[1; 2 * BLOCK]).await;

        // Pause a direct write inside the blocking pool.
        let (entered, entry) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *blob.shared.test.before_mutation.lock() = Some((entered, gate));
        let mut write = Box::pin(blob.write_at(0, vec![2; BLOCK], WriteOptions::DONT_CACHE));
        assert!(futures::poll!(&mut write).is_pending());
        entry.await.unwrap();

        let mut read = Box::pin(blob.read_at(0, 2 * BLOCK, ReadOptions::default()));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut read)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        write.await.unwrap();
        let read = read.await.unwrap().coalesce();
        assert_eq!(read.as_ref()[..BLOCK], [2; BLOCK]);
        assert_eq!(read.as_ref()[BLOCK..], [1; BLOCK]);
        assert!(!blob.shared.access.is_direct());

        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A direct read covers the blocks of its range and hands out only the range, including one
    /// whose last block ends past the end of the file. A range that itself ends past the end of the
    /// file fails, wherever in a block the file ends.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_read_direct_covers_blocks() {
        let data: Vec<u8> = (0..3 * BLOCK).map(|i| (i % 251) as u8).collect();
        let (storage, directory) = storage_for_reopen_test("read_direct", Layout::ALL);
        for file_len in [3 * BLOCK - 50, 3 * BLOCK] {
            let blob = blob_with_access(&storage, &directory, &file_len.to_string(), true);
            blob.shared.write_all_at(&data[..file_len], 0).unwrap();
            for (offset, len) in [
                (0, BLOCK),
                (100, 5000),
                (2 * BLOCK + 10, BLOCK - 60),
                (0, file_len),
            ] {
                let span = Span::new(offset as u64, len).unwrap();
                let buf = Blob::read_direct(&blob.shared, &span).unwrap();
                assert_eq!(buf.as_ref(), &data[offset..offset + len]);
                assert_eq!(buf.as_ref().as_ptr().addr() % BLOCK, offset % BLOCK);
            }
            for offset in [0, BLOCK + 7, 2 * BLOCK + 10, file_len] {
                let span = Span::new(offset as u64, file_len - offset + 1).unwrap();
                assert!(matches!(
                    Blob::read_direct(&blob.shared, &span),
                    Err(Error::BlobInsufficientLength)
                ));
            }
        }
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A durable direct write that extends the file is followed by a flush, which covers the file's
    /// new size on every kernel. One within the file needs none.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_extending_durable_direct_write_flushes() {
        let (storage, directory) = storage_for_reopen_test("extending_durable", Layout::ALL);
        let blob = blob_with_access(&storage, &directory, "file", true);
        let options = WriteOptions::SYNC | WriteOptions::DONT_CACHE;
        blob.write_at(0, vec![1; BLOCK], options).await.unwrap();

        *storage.pending.test.fail_flush.lock() = Some(Error::WriteFailed);
        blob.write_at(0, vec![2; BLOCK], options).await.unwrap();
        let result = blob.write_at(BLOCK as u64, vec![3; BLOCK], options).await;
        assert!(matches!(result, Err(Error::WriteFailed)));
        assert!(blob.shared.access.is_direct());

        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Paged appends, and every repair recovery makes to a paged blob, leave the open direct.
    #[tokio::test]
    async fn test_paged_recovery_stays_direct() {
        use crate::buffer::paged::{CacheRef, Recovery, Writer, page_size};
        async fn recover(blob: Blob, len: u64) -> Recovery<Blob> {
            let cache = CacheRef::new(page_size(BLOCK as u32), NZUsize!(4));
            Recovery::open(blob, len, BLOCK, cache).await.unwrap()
        }

        let (storage, directory) = storage_for_reopen_test("paged_direct", Layout::ALL);
        let data: Vec<u8> = (0..3 * BLOCK).map(|i| (i % 251) as u8).collect();
        let blob = blob_with_access(&storage, &directory, "file", true);
        let shared = blob.shared.clone();
        let mut writer: Writer<_> = recover(blob, 0).await.into();
        for chunk in data.chunks(1000) {
            (writer, _) = writer.append(chunk).await.unwrap();
            writer = writer.sync().await.unwrap();
        }
        assert!(shared.access.is_direct());
        let size = shared.metadata().unwrap().len();
        drop(writer);
        drop(shared);

        // Truncate within a page, append over the shortened page, and reopen what is left.
        let mut keep = BLOCK + 100;
        let path = directory.join("file");
        let reopen = || {
            let (generation, _, _) = storage.pending.admit("partition", b"file", false).unwrap();
            let file = File::options().read(true).write(true).open(&path).unwrap();
            Blob::new(file, Access::new(true), 0, storage.hold.clone(), generation)
        };
        let blob = reopen();
        let shared = blob.shared.clone();
        let recovery = recover(blob, size).await.truncate(keep as u64).await;
        let writer: Writer<_> = recovery.unwrap().into();
        let (writer, _) = writer.append(&data[keep..keep + 50]).await.unwrap();
        let writer = writer.sync().await.unwrap();
        keep += 50;
        assert_eq!(writer.size(), keep as u64);
        assert!(shared.access.is_direct());
        drop(writer);

        // Leave part of a longer checksum in the unused slot of the last page.
        let size = shared.metadata().unwrap().len();
        let mut footer = [0; 12];
        shared.read_exact_at(&mut footer, size - 12).unwrap();
        let len = |slot: usize| u16::from_be_bytes([footer[slot], footer[slot + 1]]);
        let unused = if len(0) > len(6) { 6 } else { 0 };
        shared
            .write_all_at(&[0x0F; 6], size - 12 + unused as u64)
            .unwrap();
        drop(shared);
        let blob = reopen();
        let shared = blob.shared.clone();
        let recovery = recover(blob, size).await;
        assert_eq!(recovery.size(), keep as u64);
        let mut repaired = [0xFF; 6];
        shared
            .read_exact_at(&mut repaired, size - 12 + unused as u64)
            .unwrap();
        assert_eq!(repaired, [0; 6]);
        assert!(shared.access.is_direct());

        drop(recovery);
        drop(shared);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_overlapping_durability_failure() {
        #[derive(Clone, Copy, Debug)]
        enum Operation {
            Sync,
            StartSync,
            Write(usize),
        }

        async fn run(blob: &Blob, operation: Operation) -> Result<(), Error> {
            match operation {
                Operation::Sync => blob.sync().await,
                Operation::StartSync => blob.start_sync().await.await,
                Operation::Write(chunks) => {
                    let bufs = IoBufs::from(
                        (0..chunks)
                            .map(|_| crate::IoBuf::from(b"x"))
                            .collect::<Vec<_>>(),
                    );
                    blob.write_at(6, bufs, WriteOptions::SYNC).await
                }
            }
        }

        // Exercise both result orders and caller cancellation for every durability path. On
        // Linux, `Write(1)` fuses the barrier into its single submission. The larger write spans
        // more than one submission, so it writes and then runs a separate barrier.
        for operation in [
            Operation::Sync,
            Operation::StartSync,
            Operation::Write(1),
            Operation::Write(IOVEC_BATCH_SIZE + 1),
        ] {
            for failure_first in [false, true] {
                for cancel in [false, true] {
                    // Open a blob with unsynced data so `sync` and `start_sync` issue a barrier.
                    let (storage, directory) = storage_for_reopen_test(
                        &format!("overlapping_failure_{operation:?}_{failure_first}_{cancel}"),
                        Layout::ALL,
                    );
                    let (blob, _) = storage.open("partition", b"blob").await.unwrap();
                    blob.write_at(0, b"prefix", WriteOptions::default())
                        .await
                        .unwrap();

                    // With `failure_first`, the first barrier is a `Sync` that takes the injected
                    // flush failure. Otherwise it runs `operation` and succeeds. Pause it before
                    // its result reaches the tracker.
                    let (entered, entering) = oneshot::channel();
                    let (release, gate) = mpsc::channel();
                    *blob.shared.test.after_sync.lock() = Some((entered, gate));
                    if failure_first {
                        *storage.pending.test.fail_flush.lock() = Some(Error::Closed);
                    }
                    let mut first = Box::pin(run(
                        &blob,
                        if failure_first {
                            Operation::Sync
                        } else {
                            operation
                        },
                    ));
                    assert!((&mut first).now_or_never().is_none());
                    entering.await.unwrap();
                    assert!(
                        blob.shared.durability.try_lock().is_none(),
                        "barrier released admission before accounting"
                    );

                    // Canceling drops only the first caller's future. The blocking barrier keeps
                    // running and holds `durability` until its accounting finishes.
                    let first = if cancel {
                        drop(first);
                        None
                    } else {
                        Some(first)
                    };

                    // Without `failure_first`, inject the failure while the first barrier is
                    // paused, so only the competing `Sync` takes it.
                    if !failure_first {
                        *storage.pending.test.fail_flush.lock() = Some(Error::Closed);
                    }

                    // The competing barrier cannot finish while the paused barrier holds
                    // `durability`, in either result order.
                    let mut second = Box::pin(run(
                        &blob,
                        if failure_first {
                            operation
                        } else {
                            Operation::Sync
                        },
                    ));
                    assert!((&mut second).now_or_never().is_none());
                    let early = (&mut second).now_or_never();
                    release.send(()).unwrap();
                    assert!(
                        early.is_none(),
                        "barrier completed before predecessor accounting"
                    );

                    // Once accounting completes, every later durability claim sees the failure.
                    // When the first barrier fails, neither barrier credits a sync, so the open
                    // stays dirty.
                    let first = futures::future::OptionFuture::from(first).await;
                    let second = second.await;
                    if failure_first {
                        assert!(matches!(first, None | Some(Err(Error::Closed))));
                        assert!(matches!(second, Err(Error::Closed)));
                        assert!(blob.shared.tracker.is_dirty());
                    } else {
                        if let Some(first) = first {
                            first.unwrap();
                        }
                        assert!(matches!(second, Err(Error::Closed)));
                    }
                    assert!(matches!(blob.shared.tracker.failure(), Some(Error::Closed)));

                    // Settlement carries the failure into a later open of the same name.
                    drop(blob);
                    assert!(matches!(
                        storage.open("partition", b"blob").await,
                        Err(Error::Closed)
                    ));
                    storage.remove("partition", None).await.unwrap();
                    drop(storage);
                    std::fs::remove_dir_all(directory).unwrap();
                }
            }
        }
    }

    /// A reopen of the same incarnation waits for the canceled write or resize, with retirement
    /// on either side of its admission. Replacement leaves an earlier reopen bound to the
    /// removed file. Both paths report the captured file's settled contents. The wait itself is
    /// pinned deterministically by `test_cancelled_completion_failure_is_retained`.
    async fn check_reopen_after_gated_mutation(
        replace: bool,
        shrink: bool,
        retire_before_admit: bool,
    ) {
        // Use V0 to cover opens whose header prefix includes payload bytes.
        let (storage, directory) = storage_for_reopen_test(
            &format!("gated_reopen_{replace}_{shrink}_{retire_before_admit}"),
            Layout::V0..=Layout::V0,
        );
        let mut reopening = None;
        let mut paused = None;
        if replace {
            // The removed incarnation's reopen stays in flight while the name is recreated
            // underneath it. It pauses before its debt read, after its namespace dispatch
            // captured the old file, so it reads no debt and publishes nothing into the
            // recreated name.
            let (old, _) = storage.open("partition", b"blob").await.unwrap();
            old.write_at(0, b"old", WriteOptions::default())
                .await
                .unwrap();
            drop(old);
            let (entered, entering) = oneshot::channel();
            let (release, gate) = mpsc::channel();
            *storage.pending.test.before_metadata.lock() = Some((entered, gate));
            let mut open = Box::pin(storage.open("partition", b"blob"));
            commonware_macros::select! {
                entered = entering => entered.unwrap(),
                _ = &mut open => panic!("reopen completed before its debt read"),
            }
            reopening = Some(open);
            paused = Some(release);
            storage.remove("partition", Some(b"blob")).await.unwrap();
        }

        // Hold a mutation in the blocking pool after its caller and public blob are dropped.
        // The outstanding request must retain the file and its eventual durability debt.
        // `wait` fires once the request finishes and the dropped open settles.
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        if shrink {
            blob.write_at(0, b"orphaned", WriteOptions::SYNC)
                .await
                .unwrap();
        }
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *blob.shared.test.before_mutation.lock() = Some((entered, gate));
        let mut mutation = Box::pin(async {
            if shrink {
                blob.resize(0).await
            } else {
                blob.write_at(0, b"orphaned", WriteOptions::default()).await
            }
        });
        assert!((&mut mutation).now_or_never().is_none());
        entering.await.unwrap();
        drop(mutation);
        drop(blob);
        let wait = storage
            .pending
            .entries
            .lock()
            .get(&("partition".into(), b"blob".to_vec()))
            .unwrap()
            .settle
            .clone();

        // Select whether retirement happens before or after the successor claims the name.
        let admission = if retire_before_admit {
            let (entered, entering) = oneshot::channel();
            let (release, gate) = mpsc::channel();
            *storage.pending.test.before_admit.lock() = Some((entered, gate));
            Some((entering, release))
        } else {
            None
        };
        let mut reopening =
            reopening.unwrap_or_else(|| Box::pin(storage.open("partition", b"blob")));
        let early = (&mut reopening).now_or_never();
        if let Some((entering, release_admit)) = admission {
            // The reopen captures the file and its pre-mutation length, then pauses before
            // admission while the mutation finishes and its open settles. It is admitted with
            // no settlement outstanding, so only the recorded debt defers its length read.
            entering.await.unwrap();
            release.send(()).unwrap();
            Pending::wait(wait.clone()).await.unwrap();
            assert_eq!(storage.pending.outstanding(), 0);
            release_admit.send(()).unwrap();
        } else {
            // Namespace dispatch completes before this barrier. Without replacement, the
            // mutation still owns the captured file, so its size is not yet authoritative.
            storage.scan("partition").await.unwrap();
            release.send(()).unwrap();
        }

        // With replacement, release the earlier reopen, which captured the old incarnation.
        // Every returned length and byte sequence must describe its captured file after
        // mutations finish.
        drop(paused);
        let (reopened, size) = match early {
            Some(result) => result,
            None => reopening.as_mut().await,
        }
        .unwrap();
        drop(reopening);
        Pending::wait(wait).await.unwrap();
        if replace {
            assert_eq!(size, 3);
            assert_eq!(
                reopened
                    .read_at(0, 3, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                b"old"
            );
        } else {
            let expected = if shrink { 0 } else { 8 };
            let bytes = reopened
                .read_at(0, expected, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(
                bytes.as_ref(),
                if shrink {
                    b"".as_slice()
                } else {
                    b"orphaned".as_slice()
                }
            );
            assert_eq!(
                size, expected as u64,
                "returned length must describe the settled captured file"
            );
        }
        drop(reopened);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_reopen_replacement_after_gated_mutation() {
        for shrink in [false, true] {
            check_reopen_after_gated_mutation(true, shrink, false).await;
        }
    }

    #[tokio::test]
    async fn test_reopen_after_gated_mutation() {
        for shrink in [false, true] {
            check_reopen_after_gated_mutation(false, shrink, false).await;
        }
    }

    #[tokio::test]
    async fn test_reopen_after_retirement_before_admission() {
        for shrink in [false, true] {
            check_reopen_after_gated_mutation(false, shrink, true).await;
        }
    }

    #[tokio::test]
    async fn test_reopen_canceled_during_final_metadata() {
        // Leave a dirty predecessor and pause its successor before reading the debt and
        // the captured file's length.
        let (storage, directory) = storage_for_reopen_test("canceled_metadata", Layout::ALL);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        blob.write_at(0, b"old", WriteOptions::default())
            .await
            .unwrap();
        drop(blob);
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *storage.pending.test.before_metadata.lock() = Some((entered, gate));
        let mut opening = Box::pin(storage.open("partition", b"blob"));
        assert!((&mut opening).now_or_never().is_none());
        storage.scan("partition").await.unwrap();
        commonware_macros::select! {
            entered = entering => entered.unwrap(),
            _ = &mut opening => panic!("open must wait for metadata"),
        }
        assert_eq!(storage.pending.completions(), 0);

        // Canceling the awaiter must leave completion owned by the blocking operation.
        drop(opening);

        // Admit the retry before releasing the stale completion.
        // Only the retry may flush the debt.
        let mut retry = Box::pin(storage.open("partition", b"blob"));
        assert!((&mut retry).now_or_never().is_none());
        storage.scan("partition").await.unwrap();
        release.send(()).unwrap();
        let (blob, size) = retry.await.unwrap();
        assert_eq!(size, 3);
        assert_eq!(storage.pending.completions(), 1);
        assert!(!storage.pending.owes("partition", b"blob"));
        assert_eq!(
            blob.read_at(0, 3, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"old"
        );
        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// An open canceled while its predecessor is still settling neither replaces that
    /// settlement nor keeps the name, and the predecessor's debt survives for the next open.
    #[tokio::test]
    async fn test_reopen_canceled_during_wait_keeps_debt() {
        let (storage, directory) = storage_for_reopen_test("canceled_wait", Layout::ALL);
        let key = ("partition".to_string(), b"blob".to_vec());
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();

        // Gate a plain write inside the blocking pool so the open settles only on release.
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *blob.shared.test.before_mutation.lock() = Some((entered, gate));
        let mut mutation = Box::pin(blob.write_at(0, b"orphaned", WriteOptions::default()));
        assert!((&mut mutation).now_or_never().is_none());
        entering.await.unwrap();
        drop(mutation);
        drop(blob);
        let wait = storage
            .pending
            .entries
            .lock()
            .get(&key)
            .unwrap()
            .settle
            .clone();
        assert!(wait.is_some());
        assert_eq!(storage.pending.outstanding(), 1);

        // The reopen is admitted behind the settling predecessor and waits for it. The scan
        // proves its namespace dispatch, and with it the admission, completed.
        let mut opening = Box::pin(storage.open("partition", b"blob"));
        assert!((&mut opening).now_or_never().is_none());
        storage.scan("partition").await.unwrap();
        assert!((&mut opening).now_or_never().is_none());
        {
            let entries = storage.pending.entries.lock();
            let entry = entries.get(&key).unwrap();
            assert_eq!(entry.identity.strong_count(), 1);
            assert!(entry.settle.is_some());
            assert!(!entry.dirty);
        }

        // Canceling the waiting reopen releases the name without settling anything, so the
        // entry keeps the predecessor's settlement.
        drop(opening);
        {
            let entries = storage.pending.entries.lock();
            let entry = entries.get(&key).unwrap();
            assert_eq!(entry.identity.strong_count(), 0);
            assert!(entry.settle.is_some());
            assert!(!entry.dirty);
            assert!(entry.failed.is_none());
        }
        assert_eq!(storage.pending.outstanding(), 1);
        assert_eq!(storage.pending.completions(), 0);

        // The write lands and its settlement records the debt on the retained entry.
        release.send(()).unwrap();
        Pending::wait(wait).await.unwrap();
        assert_eq!(storage.pending.outstanding(), 0);
        assert!(storage.pending.owes("partition", b"blob"));

        // The next open establishes the debt before returning.
        let (blob, size) = storage.open("partition", b"blob").await.unwrap();
        assert_eq!(size, 8);
        assert_eq!(storage.pending.completions(), 1);
        assert!(!storage.pending.owes("partition", b"blob"));
        assert_eq!(
            blob.read_at(0, 8, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"orphaned"
        );
        drop(blob);
        assert!(storage.pending.entries.lock().is_empty());
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_header_read_after_payload_shrink() {
        // V0 header reads overlap the payload, so a shrink can shorten the captured prefix
        // without invalidating the header itself.
        let (storage, directory) =
            storage_for_reopen_test("header_shrink", Layout::V0..=Layout::V0);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        let file = File::open(directory.join("partition").join(hex(b"blob"))).unwrap();
        let access = Access::request(&file).unwrap();

        // Capture the raw length before shrinking, then resolve the header with that stale
        // length. The original sizes put the stale length below and above the header read
        // limit, and the retained sizes leave an empty or partial payload.
        for original in [8, 5000] {
            for retained in [0, 3] {
                blob.resize(original).await.unwrap();
                let raw_len = file.metadata().unwrap().len();
                blob.resize(retained).await.unwrap();
                let (size, _, offset) = crate::storage::resolve_header(
                    &file,
                    &access,
                    raw_len,
                    &Layout::ALL,
                    &(BlobVersion::new(0)..=BlobVersion::new(0)),
                    "partition",
                    b"blob",
                )
                .unwrap()
                .unwrap();

                // The shrunken file is shorter than the requested prefix, so the size comes from
                // the bytes read rather than the stale length.
                assert_eq!(offset, Layout::V0.data_offset());
                assert_eq!(size, retained);
            }
        }
        drop(file);
        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_read_many_indexes_every_range() {
        let (storage, directory) = storage_for_reopen_test("read_many", Layout::ALL);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();

        // 64 blocks of 4096 bytes, each filled with its index.
        const BLOCKS: u64 = 64;
        let data: Vec<u8> = (0..BLOCKS)
            .flat_map(|i| std::iter::repeat_n(i as u8, BLOCK))
            .collect();
        blob.fill(&data).await;

        // Whole blocks, unaligned ranges inside and across blocks, and empty ranges, all out of
        // offset order.
        let mut ranges: Vec<(u64, usize)> = Vec::new();
        for i in (0..BLOCKS).rev() {
            ranges.push((i * BLOCK as u64, BLOCK));
            ranges.push((i * BLOCK as u64 + 7, 10));
            if i > 0 {
                ranges.push((i * BLOCK as u64 - 3, 6));
            }
            ranges.push((i * BLOCK as u64, 0));
            if i + 2 <= BLOCKS {
                ranges.push((i * BLOCK as u64 + 100, 2 * BLOCK - 200));
            }
        }
        #[cfg(target_os = "linux")]
        let before = blob.shared.test.direct_reads.load(Ordering::Relaxed);
        let mut bufs: Vec<(usize, IoBufsMut)> = blob
            .read_many(&ranges, ReadOptions::DONT_CACHE)
            .try_collect()
            .await
            .unwrap();
        assert_eq!(bufs.len(), ranges.len());
        #[cfg(target_os = "linux")]
        assert_eq!(
            blob.shared.test.direct_reads.load(Ordering::Relaxed) - before,
            ranges.iter().filter(|(_, len)| *len > 0).count(),
            "temporary directory must support O_DIRECT"
        );
        bufs.sort_by_key(|(index, _)| *index);
        for (i, ((offset, len), (index, bufs))) in ranges.iter().zip(bufs).enumerate() {
            assert_eq!(index, i);
            let expected: Vec<u8> = (*offset..*offset + *len as u64)
                .map(|o| (o / BLOCK as u64) as u8)
                .collect();
            assert_eq!(bufs.coalesce().as_ref(), expected.as_slice(), "range {i}");
        }

        // A range past the end fails the batch.
        assert!(
            blob.read_many(
                &[(0, BLOCK), (BLOCKS * BLOCK as u64 - 1, 2)],
                ReadOptions::DONT_CACHE,
            )
            .try_collect::<Vec<_>>()
            .await
            .is_err()
        );

        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_read_many_retired_runtime_reports_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (storage, directory) = storage_for_reopen_test("read_many_retired", Layout::ALL);
        let blob = runtime.block_on(async {
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            blob.fill(b"data").await;
            blob
        });
        if !blob.shared.access.is_direct() {
            drop(blob);
            runtime.block_on(storage.remove("partition", None)).unwrap();
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
            return;
        }

        let handle = runtime.handle().clone();
        drop(runtime);
        let entered = handle.enter();
        let result = futures::executor::block_on(
            blob.read_many(&[(0, 4)], ReadOptions::DONT_CACHE)
                .try_collect::<Vec<_>>(),
        );
        assert!(matches!(result, Err(Error::ReadFailed)));
        drop(entered);
        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_read_many_at_signed_limit() {
        let (storage, directory) =
            storage_for_reopen_test("read_many_signed_limit", Layout::V1..=Layout::V1);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();

        // Only some filesystems (such as tmpfs) hold a file this large and serve direct I/O.
        let len = i64::MAX as u64 - blob.data_offset;
        if blob.resize(len).await.is_err() || !blob.shared.access.is_direct() {
            drop(blob);
            storage.remove("partition", None).await.unwrap();
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
            return;
        }
        let offset = len - 1;
        // The blocks that hold this byte end beyond the largest signed file offset, so reading it
        // ends direct I/O.
        let bufs: Vec<_> = blob
            .read_many(&[(offset, 1)], ReadOptions::DONT_CACHE)
            .try_collect()
            .await
            .unwrap();
        assert!(!blob.shared.access.is_direct());
        assert_eq!(bufs.len(), 1);
        let (index, buf) = bufs.into_iter().next().unwrap();
        assert_eq!(index, 0);
        assert_eq!(buf.coalesce().as_ref(), &[0]);

        for options in [ReadOptions::DONT_CACHE, ReadOptions::default()] {
            assert_eq!(
                blob.read_at(offset, 1, options)
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                &[0]
            );
        }

        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "allocates more than 4 GiB"]
    async fn test_read_many_beyond_single_read_limit() {
        let (storage, directory) = storage_for_reopen_test("read_many_large", Layout::ALL);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        assert!(
            blob.shared.access.is_direct(),
            "temporary directory must support O_DIRECT"
        );

        // Linux returns at most just under 2 GiB from one read, so the direct read of this
        // range completes short.
        const LEN: usize = 1 << 31;
        blob.write_at(
            (LEN - BLOCK) as u64,
            vec![1; BLOCK],
            WriteOptions::DONT_CACHE,
        )
        .await
        .unwrap();
        let bufs: Vec<_> = blob
            .read_many(&[(0, LEN)], ReadOptions::DONT_CACHE)
            .try_collect()
            .await
            .unwrap();
        assert_eq!(bufs.len(), 1);
        let (index, buf) = bufs.into_iter().next().unwrap();
        assert_eq!(index, 0);
        let buf = buf.coalesce();
        assert_eq!(buf.len(), LEN);
        assert_eq!(buf.as_ref()[LEN - 1], 1);
        drop(buf);

        // A single read of the range continues from where the first read stopped.
        let buf = blob
            .read_at(0, LEN, ReadOptions::DONT_CACHE)
            .await
            .unwrap()
            .coalesce();
        assert_eq!(buf.len(), LEN);
        assert_eq!(buf.as_ref()[LEN - 1], 1);

        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Ranges that are not block-aligned are read together by reading their blocks, including
    /// blocks that end past the unaligned end of the blob. A range past the end fails as read_at
    /// does.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_read_many_serves_unaligned_ranges_directly() {
        const LEN: usize = BLOCK + 1000;
        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let (storage, directory) =
            storage_for_reopen_test("read_many_unaligned", Layout::V1..=Layout::V1);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        assert!(
            blob.shared.access.is_direct(),
            "temporary directory must support O_DIRECT"
        );
        blob.fill(&data).await;

        // Within a block, across a block boundary, up to the end, and the whole blob.
        let ranges = [
            (100u64, 50usize),
            (BLOCK as u64 - 3, 6),
            (BLOCK as u64 + 500, 500),
            (LEN as u64 - 1, 1),
            (0, LEN),
        ];
        let before = blob.shared.test.direct_reads.load(Ordering::Relaxed);
        let bufs: Vec<(usize, IoBufsMut)> = blob
            .read_many(&ranges, ReadOptions::DONT_CACHE)
            .try_collect()
            .await
            .unwrap();
        assert_eq!(
            blob.shared.test.direct_reads.load(Ordering::Relaxed) - before,
            ranges.len()
        );
        assert_eq!(bufs.len(), ranges.len());
        for (index, bufs) in bufs {
            let (offset, len) = ranges[index];
            let offset = usize::try_from(offset).unwrap();
            assert_eq!(bufs.coalesce().as_ref(), &data[offset..offset + len]);
        }

        // A single nonempty range keeps its index and shares the aligned read buffer.
        let reads = blob
            .start_read_many(&[(0, 0), (1, BLOCK)], ReadOptions::DONT_CACHE)
            .await
            .await
            .unwrap();
        let bytes = reads[1].as_single().unwrap().as_ref();
        assert_eq!(bytes, &data[1..=BLOCK]);
        let physical = blob.data_offset as usize + 1;
        assert_eq!(bytes.as_ptr().addr() % BLOCK, physical % BLOCK);

        // A range ending one byte past the end fails as read_at does.
        let result = blob
            .read_many(&[(LEN as u64 - 100, 101)], ReadOptions::DONT_CACHE)
            .try_collect::<Vec<_>>()
            .await;
        assert!(matches!(result, Err(Error::BlobInsufficientLength)));

        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A batched read sees every write that completed before it, synced or not.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_read_many_sees_unsynced_writes() {
        let (storage, directory) = storage_for_reopen_test("read_many_coherent", Layout::ALL);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        assert!(
            blob.shared.access.is_direct(),
            "temporary directory must support O_DIRECT"
        );

        const RANGES: [(u64, usize); 3] =
            [(0, BLOCK), (BLOCK as u64, BLOCK), (BLOCK as u64 + 100, 300)];
        async fn read_all(blob: &Blob, direct: usize) -> Vec<Vec<u8>> {
            let before = blob.shared.test.direct_reads.load(Ordering::Relaxed);
            let mut bufs: Vec<(usize, IoBufsMut)> = blob
                .read_many(&RANGES, ReadOptions::DONT_CACHE)
                .try_collect()
                .await
                .unwrap();

            // `direct` ranges were served by their direct reads, and the others by positioned ones.
            assert_eq!(
                blob.shared.test.direct_reads.load(Ordering::Relaxed) - before,
                direct
            );
            bufs.sort_by_key(|(index, _)| *index);
            bufs.into_iter()
                .map(|(_, bufs)| bufs.coalesce().as_ref().to_vec())
                .collect()
        }

        // Two unsynced generations of the same blocks. Each batched read sees the
        // latest one.
        for generation in [0x11u8, 0x22] {
            let data = vec![generation; 2 * BLOCK];
            blob.write_at(0, data.clone(), WriteOptions::DONT_CACHE)
                .await
                .unwrap();
            let bufs = read_all(&blob, RANGES.len()).await;
            for ((offset, len), buf) in RANGES.iter().zip(bufs) {
                let offset = *offset as usize;
                assert_eq!(
                    buf,
                    &data[offset..offset + len],
                    "generation {generation:#x}"
                );
            }
        }

        // A partial overwrite inside the second block is seen too. It ends direct I/O.
        blob.write_at(BLOCK as u64 + 150, vec![0x33; 100], WriteOptions::default())
            .await
            .unwrap();
        let bufs = read_all(&blob, 0).await;
        assert_eq!(&bufs[2][..50], &[0x22; 50]);
        assert_eq!(&bufs[2][50..150], &[0x33; 100]);
        assert_eq!(&bufs[2][150..], &[0x22; 150]);

        drop(blob);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A range whose length no buffer can hold fails a batch or a single read with
    /// OffsetOverflow, whether or not the open uses direct I/O.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_read_many_reports_unservable_range() {
        let (storage, directory) = storage_for_reopen_test("read_many_unservable", Layout::ALL);

        let direct = blob_with_access(&storage, &directory, "direct", true);
        let buffered = blob_with_access(&storage, &directory, "buffered", false);

        for blob in [&direct, &buffered] {
            blob.fill(&[0; BLOCK]).await;

            // Both lengths are larger than any allocation, one just below usize::MAX and one just
            // past isize::MAX. A batch with such a range fails as a whole before any read starts,
            // even when a valid range comes first, so its stream yields the error as its only item.
            for options in [ReadOptions::DONT_CACHE, ReadOptions::default()] {
                for len in [usize::MAX - 10, 1usize << (usize::BITS - 1)] {
                    for ranges in [vec![(0, len)], vec![(0, 4096), (0, len)]] {
                        let results: Vec<_> = blob.read_many(&ranges, options).collect().await;
                        assert!(
                            matches!(results.as_slice(), [Err(Error::OffsetOverflow)]),
                            "{ranges:?} {options:?}"
                        );

                        let result = blob.start_read_many(&ranges, options).await.await;
                        assert!(
                            matches!(result, Err(Error::OffsetOverflow)),
                            "{ranges:?} {options:?}"
                        );
                    }

                    // A single read of such a range fails the same way.
                    assert!(
                        matches!(
                            blob.read_at(0, len, options).await,
                            Err(Error::OffsetOverflow)
                        ),
                        "{len} {options:?}"
                    );
                }
            }
        }

        drop(direct);
        drop(buffered);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// read_at hands out the blocks' allocation narrowed to the range. read_at_buf fills the
    /// caller's buffers in place.
    #[tokio::test]
    async fn test_direct_read_buffers() {
        const LEN: usize = 2 * BLOCK + 1000;
        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let (storage, directory) = storage_for_reopen_test("direct_buffers", Layout::ALL);
        let blob = blob_with_access(&storage, &directory, "file", true);
        blob.fill(&data).await;
        for (offset, len) in [(0, BLOCK), (100, 50), (500, BLOCK + 1000), (0, LEN)] {
            let expected = &data[offset..offset + len];
            let read = blob
                .read_at(offset as u64, len, ReadOptions::DONT_CACHE)
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), expected);
            assert_eq!(read.as_ref().as_ptr().addr() % BLOCK, offset % BLOCK);

            // The first chunk gets one byte and the second the rest, each in place.
            let chunks = vec![IoBufMut::with_capacity(1), IoBufMut::with_capacity(len)];
            let ptrs: Vec<_> = chunks.iter().map(|chunk| chunk.as_ref().as_ptr()).collect();
            let mut read = blob
                .read_at_buf(
                    offset as u64,
                    len,
                    IoBufsMut::from(chunks),
                    ReadOptions::DONT_CACHE,
                )
                .await
                .unwrap();
            assert_eq!(read.chunk().as_ptr(), ptrs[0]);
            assert_eq!(read.chunk(), &expected[..1]);
            read.advance(1);
            assert_eq!(read.chunk().as_ptr(), ptrs[1]);
            assert_eq!(read.chunk(), &expected[1..]);
        }
        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_oversized_missing_header_is_not_recreated() {
        let (storage, directory) = storage_for_reopen_test("oversized_header", Layout::ALL);
        let parent = directory.join("partition");
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join(hex(b"blob"));
        let raw = vec![0; 4097];
        std::fs::write(&path, &raw).unwrap();
        assert!(matches!(
            storage.open("partition", b"blob").await,
            Err(Error::BlobCorrupt(_, _, _))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), raw);
        storage.remove("partition", None).await.unwrap();
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_fused_write_error_is_recorded_before_buffer_drop() {
        struct WriteErrorObserver {
            shared: std::sync::Weak<Shared>,
            accounted: Arc<AtomicBool>,
        }

        impl AsRef<[u8]> for WriteErrorObserver {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for WriteErrorObserver {
            fn drop(&mut self) {
                self.accounted.store(
                    self.shared.upgrade().unwrap().tracker.is_dirty(),
                    Ordering::Release,
                );
            }
        }

        let (storage, directory) = storage_for_reopen_test("write_error_order", Layout::ALL);
        let path = directory.join("readonly");
        std::fs::write(&path, b"").unwrap();
        let blob = Blob::new(
            File::options().read(true).open(&path).unwrap(),
            Access::new(false),
            0,
            storage.hold.clone(),
            storage
                .pending
                .admit("partition", b"readonly", false)
                .unwrap()
                .0,
        );

        let accounted = Arc::new(AtomicBool::new(false));
        let bufs = bytes::Bytes::from_owner(WriteErrorObserver {
            shared: Arc::downgrade(&blob.shared),
            accounted: accounted.clone(),
        });

        // The read-only descriptor makes the fused syscall fail after submission.
        // Its terminal accounting must precede retirement of the supplied buffer.
        let result = blob.write_at(0, bufs, WriteOptions::SYNC).await;
        let poisoned = blob.shared.tracker.failure().is_some();
        drop(blob);
        let retained = storage.pending.admit("partition", b"readonly", true);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
        assert!(
            matches!(result, Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EBADF))
        );
        assert!(accounted.load(Ordering::Acquire));
        assert!(poisoned, "a failed fused write must poison the open");
        assert!(
            matches!(retained, Err(Error::BlobSyncFailed(partition, name, error))
            if partition == "partition" && name == hex(b"readonly")
                && error.raw_os_error() == Some(libc::EBADF))
        );
    }

    /// A durable write too large to fuse its barrier also poisons the open when its write
    /// fails, since the write may have consumed the kernel's writeback error. A concurrent sync
    /// waits for that and reports the failure.
    #[tokio::test]
    async fn test_failed_unfused_durable_write_poisons_the_open() {
        let (storage, directory) = storage_for_reopen_test("unfused_write_error", Layout::ALL);
        let path = directory.join("readonly");
        std::fs::write(&path, b"").unwrap();
        let blob = Blob::new(
            File::options().read(true).open(&path).unwrap(),
            Access::new(false),
            0,
            storage.hold.clone(),
            storage
                .pending
                .admit("partition", b"readonly", false)
                .unwrap()
                .0,
        );
        let retained = |result: Result<(), Error>| {
            matches!(result, Err(Error::BlobSyncFailed(partition, name, error))
                if partition == "partition" && name == hex(b"readonly")
                    && error.raw_os_error() == Some(libc::EBADF))
        };

        // Pause the write after its failed syscall, before it retains the failure.
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *blob.shared.test.after_sync.lock() = Some((entered, gate));
        let bufs: IoBufs = (0..IOVEC_BATCH_SIZE + 1)
            .map(|_| crate::IoBuf::from(b"x"))
            .collect();
        let mut write = Box::pin(blob.write_at(0, bufs, WriteOptions::SYNC));
        assert!((&mut write).now_or_never().is_none());
        entering.await.unwrap();
        assert!(
            blob.shared.durability.try_lock().is_none(),
            "durable write released durability before retaining its failure"
        );

        // A competing sync cannot finish first, and then reports the retained failure.
        let mut sync = Box::pin(blob.sync());
        assert!((&mut sync).now_or_never().is_none());
        release.send(()).unwrap();
        let result = write.await;
        assert!(
            matches!(result, Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EBADF))
        );
        assert!(retained(sync.await));
        assert!(retained(blob.sync().await));
        drop(blob);
        assert!(retained(
            storage
                .pending
                .admit("partition", b"readonly", true)
                .map(|_| ())
        ));
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_kernel_errors_keep_their_code() {
        let (storage, directory) = storage_for_reopen_test("kernel_errors", Layout::ALL);
        let open = |file, name: &[u8]| {
            Blob::new(
                file,
                Access::new(false),
                0,
                storage.hold.clone(),
                storage.pending.admit("partition", name, false).unwrap().0,
            )
        };
        let path = directory.join("file");
        crate::storage::shared::check_kernel_errors(&path, IOVEC_BATCH_SIZE, open, |blob| {
            (
                blob.shared.tracker.is_dirty(),
                blob.shared.tracker.failure(),
            )
        })
        .await;
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_invalid_write_range_leaves_open_clean() {
        // Validate physical extents with both header layouts before any mutation is recorded.
        for (case, layouts) in [Layout::V0..=Layout::V0, Layout::ALL]
            .into_iter()
            .enumerate()
        {
            let (storage, directory) =
                storage_for_reopen_test(&format!("invalid_write_range_{case}"), layouts);
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let header = blob.data_offset;
            let last = i64::MAX as u64;
            let completed = storage.pending.completions();

            for options in [WriteOptions::default(), WriteOptions::SYNC] {
                // Empty writes skip I/O but still reject a start past the signed file extent,
                // including one that overflows when adding the header offset.
                blob.write_at(last - header, IoBufs::default(), options)
                    .await
                    .unwrap();
                for offset in [last + 1 - header, u64::MAX - header, u64::MAX] {
                    assert!(
                        matches!(
                            blob.write_at(offset, IoBufs::default(), options).await,
                            Err(Error::OffsetOverflow)
                        ),
                        "offset={offset} options={options:?}"
                    );
                }

                // Each nonempty write exceeds the signed file extent by one byte. Chunk counts
                // cover one buffer, several buffers in one iovec batch, and more than one batch.
                for chunks in [1, 2, IOVEC_BATCH_SIZE + 1] {
                    let physical = last - (Widen::widen(chunks) - 1);
                    let bufs = (0..chunks)
                        .map(|_| crate::IoBuf::from(b"x"))
                        .collect::<IoBufs>();
                    assert!(
                        matches!(
                            blob.write_at(physical - header, bufs, options).await,
                            Err(Error::OffsetOverflow)
                        ),
                        "chunks={chunks} options={options:?}"
                    );
                    assert!(!blob.shared.tracker.is_dirty());
                    assert!(blob.shared.tracker.failure().is_none());
                }
            }

            // Rejected extents must leave neither flush debt nor a failure for the next open.
            drop(blob);
            let (blob, size) = storage.open("partition", b"blob").await.unwrap();
            assert_eq!(size, 0);
            assert_eq!(storage.pending.completions(), completed);
            blob.write_at(0, b"ok", WriteOptions::SYNC).await.unwrap();
            drop(blob);
            storage.remove("partition", None).await.unwrap();
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_resize_length_bound() {
        let (storage, directory) = storage_for_reopen_test("resize_length_bound", Layout::ALL);
        let path = directory.join("readonly");
        std::fs::write(&path, b"").unwrap();
        let data_offset = Layout::V0.data_offset();
        let blob = Blob::new(
            File::options().read(true).open(&path).unwrap(),
            Access::new(false),
            data_offset,
            storage.hold.clone(),
            storage
                .pending
                .admit("partition", b"readonly", false)
                .unwrap()
                .0,
        );

        // A physical length beyond the signed file limit fails before any mutation is recorded.
        let limit = i64::MAX as u64 - data_offset;
        for len in [limit + 1, u64::MAX] {
            assert!(matches!(blob.resize(len).await, Err(Error::OffsetOverflow)));
        }
        assert!(!blob.shared.tracker.is_dirty());

        // The largest representable length reaches the kernel, which rejects the read-only
        // descriptor.
        assert!(matches!(
            blob.resize(limit).await,
            Err(Error::BlobResizeFailed(_, _, error)) if error.raw_os_error() == Some(libc::EINVAL)
        ));
        assert!(blob.shared.tracker.is_dirty());
        drop(blob);
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn close_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    async fn removed_blob(storage: &Storage) -> Blob {
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        storage.remove("partition", Some(b"blob")).await.unwrap();
        blob
    }

    /// Report the thread that closes `blob`'s files, once they and their hold have closed.
    fn closing(blob: &Blob) -> oneshot::Receiver<thread::ThreadId> {
        let (closed, closing) = oneshot::channel();
        *blob.shared.closed.0.lock() = Some(closed);
        closing
    }

    /// A partition can lose its files while their handles still own their names.
    #[test]
    fn test_close_during_partition_removal() {
        let runtime = close_runtime();
        runtime.block_on(async {
            let (storage, directory) = storage_for_reopen_test("close_during_remove", Layout::ALL);
            let (blob, _) = storage.open("partition", b"blob").await.unwrap();
            let closing = closing(&blob);

            // Hold the only blocking worker between unlink and registry cleanup.
            let (entered, entering) = oneshot::channel();
            let (release, gate) = mpsc::channel();
            *storage.partitions.before_forget.lock() = Some((entered, gate));
            let mut removal = std::pin::pin!(storage.remove("partition", None));
            assert!(futures::poll!(&mut removal).is_pending());
            let worker = entering.await.unwrap();
            assert!(!directory.join("partition").exists());

            // The last close must wait for the worker even though the name is still registered.
            drop(blob);
            release.send(()).unwrap();
            removal.await.unwrap();
            assert_eq!(closing.await.unwrap(), worker);
            std::fs::remove_dir_all(directory).unwrap();
        });
    }

    /// An abandoned fresh open returns its descriptor before the worker takes the next job.
    #[test]
    fn test_close_cancelled_open() {
        let runtime = close_runtime();
        runtime.block_on(async {
            let (storage, directory) = storage_for_reopen_test("cancelled_close", Layout::ALL);

            // Cancel the open behind a busy worker and queue an observer immediately after it.
            let (release, released) = mpsc::channel();
            task::spawn_blocking(move || released.recv().unwrap());
            assert!(storage.open("partition", b"blob").now_or_never().is_none());
            let hold = Arc::downgrade(&storage.hold);
            let next = task::spawn_blocking(move || hold.strong_count());
            release.send(()).unwrap();

            // Only storage itself should still hold the directory.
            let owners = next.await.unwrap();
            assert!(directory.join("partition").join(hex(b"blob")).exists());
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
            assert_eq!(owners, 1);
        });
    }

    /// Rejecting a job drops its last blob handle, which submits a close to the same
    /// pool. Tokio must release the pool lock before dropping the job.
    #[test]
    fn test_close_in_rejected_job() {
        let runtime = close_runtime();
        let (storage, directory) = storage_for_reopen_test("rejected_close", Layout::ALL);
        let blob = runtime.block_on(removed_blob(&storage));
        let hold = Arc::downgrade(&storage.hold);
        let handle = runtime.handle().clone();
        drop(storage);
        drop(runtime);

        // Bound the wait in case rejecting the job deadlocks the submitting thread.
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            drop(handle.spawn_blocking(move || drop(blob)));
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("rejecting a job must release its blob");
        assert!(hold.upgrade().is_none());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A burst of last drops leaves every removed file for the blocking pool.
    #[test]
    fn test_last_drop_closes_file_on_blocking_pool() {
        let runtime = close_runtime();
        runtime.block_on(async {
            let (storage, directory) =
                storage_for_reopen_test("close_on_blocking_pool", Layout::ALL);
            let mut blobs = Vec::new();
            let mut closes = Vec::new();
            for _ in 0..17 {
                let blob = removed_blob(&storage).await;
                closes.push(closing(&blob));
                blobs.push(blob);
            }

            // Keep the only blocking worker busy while dropping blobs outside and inside Tokio.
            let (release, released) = mpsc::channel();
            let worker = task::spawn_blocking(move || {
                released.recv().unwrap();
                thread::current().id()
            });
            let last = blobs.pop().unwrap();
            thread::spawn(move || drop(blobs)).join().unwrap();
            drop(last);

            // Every close must run on that worker, including the last one in the burst.
            release.send(()).unwrap();
            let worker = worker.await.unwrap();
            for closing in closes {
                assert_eq!(closing.await.unwrap(), worker);
            }
            drop(storage);
            std::fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Pauses before panicking as the write releases its first buffer.
    struct PanickingOwner {
        entered: Option<oneshot::Sender<()>>,
        release: mpsc::Receiver<()>,
    }

    impl AsRef<[u8]> for PanickingOwner {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for PanickingOwner {
        fn drop(&mut self) {
            let _ = self.entered.take().unwrap().send(());
            let _ = self.release.recv();
            panic!("buffer owner dropped");
        }
    }

    /// A durable write releases the caller's buffers outside the open's durability guard, so a
    /// buffer destructor may wait for a sync on the same open.
    #[tokio::test]
    async fn test_durable_write_releases_buffers_outside_durability() {
        // Pauses as the write releases its buffer.
        struct PausingOwner {
            entered: Option<oneshot::Sender<()>>,
            release: mpsc::Receiver<()>,
        }

        impl AsRef<[u8]> for PausingOwner {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for PausingOwner {
            fn drop(&mut self) {
                let _ = self.entered.take().unwrap().send(());
                let _ = self.release.recv();
            }
        }

        // On Linux, two chunks fuse the barrier into the write and the larger write does not.
        let (storage, directory) = storage_for_reopen_test("owner_sync", Layout::ALL);
        for chunks in [2, IOVEC_BATCH_SIZE + 1] {
            let name = chunks.to_be_bytes();
            let (blob, _) = storage.open("partition", &name).await.unwrap();
            blob.write_at(0, b"prefix", WriteOptions::default())
                .await
                .unwrap();
            let (entered, entering) = oneshot::channel();
            let (release, released) = mpsc::channel();
            let mut bufs = vec![crate::IoBuf::from(bytes::Bytes::from_owner(PausingOwner {
                entered: Some(entered),
                release: released,
            }))];
            for _ in 1..chunks {
                bufs.push(crate::IoBuf::from(vec![b'x']));
            }
            let blob = Arc::new(blob);
            let writing_blob = Arc::clone(&blob);
            let writing =
                ::tokio::spawn(
                    async move { writing_blob.write_at(6, bufs, WriteOptions::SYNC).await },
                );

            // The destructor runs after the write released the guard, and a sync completes
            // while it waits.
            entering.await.unwrap();
            assert!(
                blob.shared.durability.try_lock().is_some(),
                "buffer destructor ran under the durability guard, chunks={chunks}"
            );
            blob.sync().await.unwrap();
            release.send(()).unwrap();
            writing.await.unwrap().unwrap();
        }
        drop(storage);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_reopen_syncs_fallback_write_after_owner_panic() {
        // Exceed the Linux fused-write batch so payload destruction can interrupt the
        // fallback path after bytes reach the file but before its full-file flush.
        let storage_directory =
            env::temp_dir().join(format!("storage_tokio_owner_panic_{}", process::id()));
        let storage = Storage::new(Config::new(storage_directory.clone(), Layout::ALL));
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let mut chunks = vec![crate::IoBuf::from(bytes::Bytes::from_owner(
            PanickingOwner {
                entered: Some(entered),
                release: released,
            },
        ))];
        for _ in 0..IOVEC_BATCH_SIZE {
            chunks.push(crate::IoBuf::from(vec![b'x']));
        }
        let blob = Arc::new(blob);
        let writing_blob = Arc::clone(&blob);
        let writing =
            ::tokio::spawn(
                async move { writing_blob.write_at(0, chunks, WriteOptions::SYNC).await },
            );

        // Observe written bytes before releasing the destructor to unwind the worker.
        entering.await.unwrap();
        let bytes = blob.read_at(0, 1, ReadOptions::default()).await;
        release.send(()).unwrap();
        let result = writing.await.unwrap();
        assert_eq!(bytes.unwrap().coalesce().as_ref(), b"x");
        assert!(matches!(result, Err(Error::WriteFailed)));

        // The failed mutation leaves debt. A reopen must wait for its flush before returning
        // the bytes that survived the worker panic.
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *storage.pending.test.before_complete.lock() = Some((entered, gate));
        drop(blob);
        let mut reopen = Box::pin(storage.open("partition", b"blob"));
        commonware_macros::select! {
            entered = entering => entered.unwrap(),
            _ = &mut reopen => panic!("reopen returned before the failed write was made durable"),
        }
        assert!(
            (&mut reopen).now_or_never().is_none(),
            "reopen returned before the failed write was made durable"
        );
        release.send(()).unwrap();
        let (blob, size) = reopen.await.unwrap();
        assert!(size >= 1);
        assert_eq!(
            blob.read_at(0, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"x"
        );
        drop(blob);
        let flushes = storage.pending.completions();
        drop(storage);
        let _ = std::fs::remove_dir_all(storage_directory);
        assert_eq!(flushes, 1);
    }

    #[tokio::test]
    async fn test_reopen_after_start_sync_completion() {
        let (storage, storage_directory) = storage_for_reopen_test("sync_completion", Layout::ALL);
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        let (entered, entering) = oneshot::channel();
        let (release, released) = mpsc::channel();
        *blob.shared.test.after_start_sync.lock() = Some((entered, released));

        // Keep the completed sync worker alive while the caller writes and closes the blob.
        blob.write_at(0, b"before", WriteOptions::default())
            .await
            .unwrap();
        let observed = async {
            blob.start_sync().await.await?;
            entering.await.expect("sync worker did not pause");
            blob.write_at(0, b"after sync", WriteOptions::default())
                .await?;
            drop(blob);
            let (reopened, len) = storage.open("partition", b"blob").await?;
            let bytes = reopened
                .read_at(0, len as usize, ReadOptions::default())
                .await?;
            Ok::<_, Error>((len, bytes.coalesce(), storage.pending.completions()))
        }
        .await;

        // Release the worker before checking results so a failure cannot strand it.
        let _ = release.send(());
        let (len, bytes, syncs) = observed.unwrap();
        let _ = std::fs::remove_dir_all(storage_directory);
        assert_eq!(len, 10);
        assert_eq!(bytes.as_ref(), b"after sync");
        assert_eq!(syncs, 1, "reopen did not flush the later write");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn test_cache_bypass_is_ignored_off_linux() {
        let supported = AtomicBool::new(true);
        let cache = Cache::Disabled;
        assert!(!cache.is_disabled(&supported));
    }

    #[test]
    fn test_cache_bypass_retry_decision() {
        let supported = AtomicBool::new(true);
        let mut cache = Cache::Disabled;
        let mut sibling = Cache::Disabled;
        let unsupported = std::io::Error::from_raw_os_error(libc::EOPNOTSUPP);
        let invalid = std::io::Error::from_raw_os_error(libc::EINVAL);

        assert!(!cache.retry_cached(&supported, &invalid, true));
        assert!(supported.load(Ordering::Relaxed));
        assert!(!cache.retry_cached(&supported, &unsupported, false));
        assert!(supported.load(Ordering::Relaxed));
        assert!(cache.retry_cached(&supported, &unsupported, true));
        assert!(!supported.load(Ordering::Relaxed));
        assert!(!sibling.is_disabled(&supported));
        assert!(sibling.retry_cached(&supported, &unsupported, true));
        assert!(!cache.retry_cached(&supported, &unsupported, true));
    }
}
