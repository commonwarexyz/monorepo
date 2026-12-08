//! Request types and state machines for the io_uring loop.
//!
//! A [`Request`] owns every descriptor, buffer, and scratch allocation referenced
//! by its SQEs, and only its worker advances its progress. A terminal completion
//! splits it into a typed [`RequestOutput`] for the observer and
//! [`RetiredResources`] that the driver drops outside its local borrow, so no
//! external destructor runs while runtime state is borrowed. Consumed write
//! chunks therefore stay owned until retirement.
//!
//! A cancellation CQE never retires resources. Once an operation SQE is
//! in flight, only its CQE establishes that the kernel has stopped accessing them.

use super::{
    sockaddr::SockAddr,
    sys::SqueueEntry,
    waiter::{WaiterId, WaiterState},
};
use crate::{BLOB_PAGE_SIZE, Error, IoBuf, IoBufMut, IoBufs, storage::iouring::Shared};
use bytes::Buf as _;
use commonware_utils::{NZUsize, sync::AsyncMutex};
use std::{
    net::TcpListener,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

/// Linux rejects more than IOV_MAX (1024) iovecs with EINVAL. Use the maximum so storage writes
/// span as few submissions as possible.
pub const IOVEC_BATCH_SIZE: usize = 1024;

/// Alignment of the file offset, length and destination address of every direct read. One blob
/// page is a multiple of the logical block size of every supported device.
pub(crate) const DIRECT_ALIGN: usize = BLOB_PAGE_SIZE as usize;

/// Largest length of one direct read: `i32::MAX` rounded down to a multiple of [DIRECT_ALIGN].
///
/// The kernel returns at most `MAX_RW_COUNT` (`INT_MAX` rounded down to the page size) bytes from
/// one read. On pages larger than [DIRECT_ALIGN], a full chunk therefore completes short at a
/// length that is a multiple of [DIRECT_ALIGN], so the read continues from an aligned cursor.
const DIRECT_CHUNK: usize = i32::MAX as usize / DIRECT_ALIGN * DIRECT_ALIGN;

/// Normalized write buffer for [SendRequest] and [WriteAtRequest].
///
/// Preserves a single-buffer fast path and a vectored path with reusable
/// iovec scratch space.
pub enum WriteBuffers {
    /// Contiguous bytes and their completed prefix.
    Single {
        /// Original owner, retained through terminal completion.
        buf: IoBuf,
        /// Number of bytes already written.
        offset: usize,
    },
    /// Chunked bytes and stable scratch for each vectored submission.
    Vectored {
        /// Original owners, including completely consumed chunks.
        bufs: IoBufs,
        /// Index of the next chunk to write.
        chunk: usize,
        /// Completed prefix within the current chunk.
        offset: usize,
        /// Number of bytes left across all chunks.
        remaining: usize,
        /// Kernel-visible iovec array with stable backing storage.
        iovecs: Box<[libc::iovec]>,
    },
}

// SAFETY: `WriteBuffers` owns both the immutable byte owners and the boxed iovec
// array. Scratch pointers are never dereferenced by Rust and are refreshed from
// those owners before submission. Moving this owner does not move either backing
// allocation. Only its owning worker accesses it while a submission is active.
unsafe impl Send for WriteBuffers {}

impl From<IoBufs> for WriteBuffers {
    /// Normalize caller-provided buffers into either a single-buffer fast path
    /// or a vectored representation with reusable iovec scratch space.
    fn from(bufs: IoBufs) -> Self {
        match bufs.try_into_single() {
            Ok(buf) => Self::Single { buf, offset: 0 },
            Err(bufs) => {
                let max_iovecs = bufs.chunk_count().min(IOVEC_BATCH_SIZE);
                let iovecs: Box<[libc::iovec]> = std::iter::repeat_n(
                    libc::iovec {
                        iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
                        iov_len: 0,
                    },
                    max_iovecs,
                )
                .collect();
                Self::Vectored {
                    remaining: bufs.len(),
                    bufs,
                    chunk: 0,
                    offset: 0,
                    iovecs,
                }
            }
        }
    }
}

impl WriteBuffers {
    /// Return the remaining number of bytes that still need to be written.
    fn remaining_len(&self) -> usize {
        match self {
            Self::Single { buf, offset } => buf.len() - offset,
            Self::Vectored { remaining, .. } => *remaining,
        }
    }

    /// Return whether all bytes have been consumed by completed writes.
    fn is_complete(&self) -> bool {
        self.remaining_len() == 0
    }

    /// Advance progress without destroying or cloning any buffer owner.
    ///
    /// A consumed chunk may own a user value whose destructor reenters the
    /// runtime. Retain it until request retirement outside the local borrow.
    fn advance(&mut self, mut n: usize) {
        assert!(
            n <= self.remaining_len(),
            "write CQE exceeds remaining bytes"
        );
        match self {
            Self::Single { offset, .. } => *offset += n,
            Self::Vectored {
                bufs,
                chunk,
                offset,
                remaining,
                ..
            } => {
                *remaining -= n;
                while n > 0 {
                    let len = bufs.chunk_at(*chunk).expect("missing write chunk").len() - *offset;
                    if n < len {
                        *offset += n;
                        break;
                    }

                    // Move the cursor past a consumed chunk while retaining its owner.
                    n -= len;
                    *chunk += 1;
                    *offset = 0;
                }
            }
        }
    }
}

/// Fill stable iovec scratch from the current cursor without touching owners.
fn fill_iovecs(bufs: &IoBufs, chunk: usize, offset: usize, iovecs: &mut [libc::iovec]) -> u32 {
    let mut count = 0;
    for (index, iovec) in iovecs.iter_mut().enumerate() {
        let Some(bytes) = bufs.chunk_at(chunk + index) else {
            break;
        };
        let bytes = if index == 0 { &bytes[offset..] } else { bytes };
        *iovec = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        count += 1;
    }
    count
}

/// In-flight request state machine stored in the waiter table.
///
/// Each variant owns all buffers and FDs needed by the kernel, and progress
/// cursors. The loop calls [build_sqe](Self::build_sqe) to produce the next
/// SQE, [on_cqe](Self::on_cqe) to evaluate completions, and
/// [complete](Self::complete) to combine a terminal status with its owned
/// resources without invoking observers.
pub enum Request {
    /// Send a whole logical buffer sequence.
    Send(SendRequest),
    /// Receive bytes into a retained destination buffer.
    Recv(RecvRequest),
    /// Read a fixed byte range from a held file.
    ReadAt(ReadAtRequest),
    /// Write a fixed byte range, optionally followed by data sync.
    WriteAt(WriteAtRequest),
    /// Make a held file durable.
    Sync(SyncRequest),
    /// Set the length of a held file.
    Resize(ResizeRequest),
    /// Connect a socket using a stable native address.
    Connect(ConnectRequest),
    /// Observe one readiness event without consuming socket data.
    Poll(PollRequest),
}

impl Request {
    /// Return the deadline for this request, if any.
    pub const fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Send(r) => r.deadline,
            Self::Recv(r) => r.deadline,
            Self::Connect(r) => r.deadline,
            Self::Poll(r) => r.deadline,
            Self::ReadAt(_) | Self::WriteAt(_) | Self::Sync(_) | Self::Resize(_) => None,
        }
    }

    /// Return whether logical work continues after its observer disappears.
    ///
    /// Storage mutations retain the same detached-work contract as blocking
    /// storage. Cancellation of reads and network requests stops follow-up SQEs.
    pub const fn retains_on_orphan(&self) -> bool {
        matches!(self, Self::WriteAt(_) | Self::Sync(_) | Self::Resize(_))
    }

    /// Return whether this request reads, writes, syncs or resizes a file.
    pub const fn is_storage(&self) -> bool {
        match self {
            Self::ReadAt(_) | Self::WriteAt(_) | Self::Sync(_) | Self::Resize(_) => true,
            Self::Send(_) | Self::Recv(_) | Self::Connect(_) | Self::Poll(_) => false,
        }
    }

    /// Gate shared by every durability operation on this open.
    pub fn durability(&self) -> Option<&Arc<AsyncMutex<()>>> {
        match self {
            Self::Sync(r) => Some(&r.file.durability),
            Self::WriteAt(r) if r.state != WriteAtState::Writing => Some(&r.file.durability),
            _ => None,
        }
    }

    /// Resolve a durability request that needs no SQE, with its permit held.
    pub fn prepare_durability(&self) -> Option<Result<(), Error>> {
        match self {
            Self::Sync(r) => match r.file.needs_sync() {
                Ok(true) => None,
                Ok(false) => Some(Ok(())),
                Err(error) => Some(Err(error)),
            },
            Self::WriteAt(r) => r.file.tracker.failure().map(Err),
            _ => unreachable!("durability permit for another request kind"),
        }
    }

    /// Build the next SQE for this request, tagged with `waiter_id`.
    pub fn build_sqe(&mut self, waiter_id: WaiterId) -> SqueueEntry {
        let sqe = match self {
            Self::Send(s) => s.build_sqe(),
            Self::Recv(r) => r.build_sqe(),
            Self::ReadAt(r) => r.build_sqe(),
            Self::WriteAt(w) => w.build_sqe(),
            Self::Sync(s) => s.build_sqe(),
            Self::Resize(t) => t.build_sqe(),
            Self::Connect(r) => r.build_sqe(),
            Self::Poll(r) => r.build_sqe(),
        };
        sqe.with_user_data(waiter_id.user_data())
    }

    /// Evaluate a CQE result against this request's progress and state.
    ///
    /// Returns the terminal status, or `None` when another SQE is needed.
    /// The caller passes terminal status to [`Self::complete`] without storing
    /// it in the pending request. When this returns `None` for a waiter in
    /// [`WaiterState::CancelRequested`], the waiter table completes the request
    /// with a timeout instead of requeueing it.
    pub fn on_cqe(&mut self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        match self {
            Self::Send(s) => s.on_cqe(state, result),
            Self::Recv(r) => r.on_cqe(state, result),
            Self::ReadAt(r) => r.on_cqe(state, result),
            Self::WriteAt(w) => w.on_cqe(state, result),
            Self::Sync(s) => s.on_cqe(state, result),
            Self::Resize(t) => t.on_cqe(state, result),
            Self::Connect(r) => r.on_cqe(state, result),
            Self::Poll(r) => r.on_cqe(state, result),
        }
    }

    /// Take the typed result and every owner that is no longer kernel-visible.
    ///
    /// The driver calls this only when no operation SQE is in flight. Both
    /// returned values must leave the local borrow before they can be destroyed
    /// or delivered to an observer.
    pub fn complete(self, result: Result<(), Error>) -> (RequestOutput, RetiredResources) {
        match self {
            Self::Send(r) => (
                RequestOutput::Send(result),
                RetiredResources::Send {
                    _fd: r.fd,
                    _write: r.write,
                },
            ),
            Self::Recv(r) => {
                let result = match result {
                    Ok(()) => Ok((r.buf, r.offset)),
                    Err(err) => Err((r.buf, err)),
                };
                (
                    RequestOutput::Recv(result),
                    RetiredResources::Socket { _fd: r.fd },
                )
            }
            Self::ReadAt(mut r) => {
                let result = match result {
                    Ok(()) => Ok(r.buf),
                    Err(err) => {
                        // The kernel may have left part of the buffer unwritten, so a failed read
                        // exposes none of it.
                        r.buf.clear();
                        Err((r.buf, err))
                    }
                };
                (
                    RequestOutput::ReadAt(result),
                    RetiredResources::File {
                        _file: r.file,
                        _write: None,
                    },
                )
            }
            Self::WriteAt(r) => {
                // Settle here so a caller that stopped waiting still leaves the open's debt
                // correct.
                let result = match (&r.state, result) {
                    // A plain write recorded its mutation before submission.
                    (WriteAtState::Writing, Ok(())) => {
                        r.file.tracker.complete();
                        Ok(())
                    }
                    (WriteAtState::Writing, Err(error)) => Err(error),
                    // The data sync also covers the mutations completed before the request.
                    // Credit them before the durability permit is released.
                    (WriteAtState::Syncing, Ok(())) => r.file.tracker.end_sync(r.seen),
                    (WriteAtState::WritingBeforeSync, Ok(())) => {
                        unreachable!("durable write finished before its data sync")
                    }
                    // A durable write covers itself, so a failure records a mutation. Either
                    // phase may have consumed the kernel's writeback error: the data sync, and
                    // also a write when the filesystem syncs within it, as on a synchronous file
                    // or mount. The open retains either failure, and the caller of a failed
                    // write gets the kernel's error as is.
                    (WriteAtState::WritingBeforeSync, Err(error)) => {
                        r.file.tracker.write();
                        r.file.sync_failed(&error);
                        Err(error)
                    }
                    (WriteAtState::Syncing, Err(error)) => {
                        r.file.tracker.write();
                        Err(r.file.sync_failed(&error))
                    }
                };
                (
                    RequestOutput::WriteAt(result),
                    RetiredResources::File {
                        _file: r.file,
                        _write: Some(r.write),
                    },
                )
            }
            Self::Sync(r) => {
                let result = match result {
                    Ok(()) => r.file.tracker.end_sync(r.seen),
                    Err(error) => Err(r.file.sync_failed(&error)),
                };
                (
                    RequestOutput::Sync(result),
                    RetiredResources::File {
                        _file: r.file,
                        _write: None,
                    },
                )
            }
            Self::Resize(r) => {
                // Settle here so a caller that stopped waiting still leaves the open's debt
                // correct. A failure leaves the mutation uncovered, as after a failed plain
                // write. A truncation cannot consume the kernel's writeback error, so it does
                // not poison the open.
                if result.is_ok() {
                    r.file.tracker.complete();
                }
                (
                    RequestOutput::Resize(result),
                    RetiredResources::File {
                        _file: r.file,
                        _write: None,
                    },
                )
            }
            Self::Connect(r) => (
                RequestOutput::Connect(result),
                RetiredResources::Connect {
                    _fd: r.fd,
                    _address: r.address,
                },
            ),
            Self::Poll(r) => (
                RequestOutput::Poll(result),
                RetiredResources::Listener { _listener: r.fd },
            ),
        }
    }
}

/// Typed terminal results retained after their driver requests retire.
#[derive(Debug)]
pub enum RequestOutput {
    /// Completion of a logical network send.
    Send(Result<(), Error>),
    /// Receive result and its destination owner, including on error.
    Recv(Result<(IoBufMut, usize), (IoBufMut, Error)>),
    /// Positioned read result and its destination owner, including on error.
    ReadAt(Result<IoBufMut, (IoBufMut, Error)>),
    /// Completion of the whole positioned write and durability sequence.
    WriteAt(Result<(), Error>),
    /// Completion of a data sync.
    Sync(Result<(), Error>),
    /// Completion of a file resize.
    Resize(Result<(), Error>),
    /// Completion of a socket connection attempt.
    Connect(Result<(), Error>),
    /// Completion of one socket readiness observation.
    Poll(Result<(), Error>),
}

/// Owners detached at terminal completion.
///
/// The driver drops them after releasing its local borrow.
pub enum RetiredResources {
    /// Listener used by a readiness observation.
    Listener {
        /// Shared listener to release outside the worker borrow.
        _listener: Arc<TcpListener>,
    },
    /// Socket retained by a receive operation.
    Socket {
        /// Descriptor no longer referenced by an operation SQE.
        _fd: Arc<OwnedFd>,
    },
    /// Socket and all write owners retained by a logical send.
    Send {
        /// Descriptor used by the completed send sequence.
        _fd: Arc<OwnedFd>,
        /// Original byte owners, including consumed chunks.
        _write: WriteBuffers,
    },
    /// Storage open, directory hold, and any positioned write buffers.
    File {
        /// Storage open carrying its file, directory hold, and durability debt.
        _file: Arc<Shared>,
        /// Original write owners, absent for reads, standalone syncs, and resizes.
        _write: Option<WriteBuffers>,
    },
    /// Socket and stable address retained by a connection attempt.
    Connect {
        /// Descriptor used by the connection attempt.
        _fd: Arc<OwnedFd>,
        /// Boxed native address whose kernel access has ended.
        _address: Box<SockAddr>,
    },
}

/// Shared classification of a CQE result for the request state machines.
///
/// `CqeResult::from_raw` collapses the raw io_uring result space into the small
/// set of cases the per-request state machines care about:
/// - `EAGAIN`, `EWOULDBLOCK`, and `EINTR` become [`CqeResult::Retry`]
/// - `ECANCELED` becomes [`CqeResult::Cancelled`] only when the waiter was
///   already in [`WaiterState::CancelRequested`]
/// - other negative results stay as [`CqeResult::Error`]
/// - zero stays distinct because some request kinds treat it differently from
///   a hard error
/// - positive results carry their byte or item count as [`CqeResult::Positive`]
///
/// This helper intentionally does not assign request-specific meaning beyond
/// that normalization. For example, [`CqeResult::Zero`] means EOF for reads
/// and recvs, but success for fsync.
enum CqeResult {
    /// Transient kernel result that may be retried with another SQE.
    Retry,
    /// `ECANCELED` for an operation whose waiter had requested cancellation.
    Cancelled,
    /// Non-retryable negative CQE result code.
    Error(i32),
    /// Successful CQE with zero progress.
    Zero,
    /// Successful CQE with positive progress.
    Positive(usize),
}

impl CqeResult {
    /// Build a classified result from a raw CQE result code and waiter state.
    const fn from_raw(result: i32, state: WaiterState) -> Self {
        // Transient "try again later" results:
        // - EAGAIN / EWOULDBLOCK: no data or capacity was ready yet
        // - EINTR: interrupted before completion
        if result == -libc::EAGAIN || result == -libc::EWOULDBLOCK || result == -libc::EINTR {
            Self::Retry
        } else if result == -libc::ECANCELED && matches!(state, WaiterState::CancelRequested) {
            Self::Cancelled
        } else if result < 0 {
            Self::Error(result)
        } else if result == 0 {
            Self::Zero
        } else {
            Self::Positive(result as usize)
        }
    }
}

/// Logical network send request and its in-loop state.
pub struct SendRequest {
    /// Socket used by the current send SQE.
    pub fd: Arc<OwnedFd>,
    /// Write cursor and buffers that still need to be sent.
    pub write: WriteBuffers,
    /// Absolute deadline for the whole logical request.
    pub deadline: Option<Instant>,
}

impl SendRequest {
    /// Build the next socket send SQE for the remaining bytes.
    fn build_sqe(&mut self) -> SqueueEntry {
        let fd = self.fd.as_raw_fd();
        match &mut self.write {
            WriteBuffers::Single { buf, offset } => {
                let bytes = &buf.as_ref()[*offset..];
                let ptr = bytes.as_ptr();
                let remaining = bytes.len();
                SqueueEntry::send(fd, ptr, remaining)
            }
            WriteBuffers::Vectored {
                bufs,
                chunk,
                offset,
                iovecs,
                ..
            } => {
                let iovecs_len = fill_iovecs(bufs, *chunk, *offset, iovecs);

                // Network sends only need ordered byte delivery, so this
                // layer needs no sendmsg ancillary data or zerocopy completion
                // management.
                SqueueEntry::send_vectored(fd, iovecs.as_ptr(), iovecs_len)
            }
        }
    }

    /// Classify one send CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&mut self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Cancelled => Some(Err(Error::Timeout)),
            CqeResult::Error(_) | CqeResult::Zero => Some(Err(Error::SendFailed)),
            CqeResult::Positive(n) => {
                self.write.advance(n);
                if self.write.is_complete() {
                    Some(Ok(()))
                } else {
                    None
                }
            }
        }
    }
}

/// Logical network recv request and its in-loop state.
pub struct RecvRequest {
    /// Socket used by the current recv SQE.
    pub fd: Arc<OwnedFd>,
    /// Destination buffer owned by the request.
    pub buf: IoBufMut,
    /// Byte offset into `buf` where the next recv should write.
    pub offset: usize,
    /// Total recv target, including any existing filled prefix before `offset`.
    pub len: usize,
    /// Whether the recv must fill the full target before succeeding.
    pub exact: bool,
    /// Absolute deadline for the whole logical request.
    pub deadline: Option<Instant>,
}

impl RecvRequest {
    /// Build the next socket recv SQE for the unread suffix of the target.
    fn build_sqe(&mut self) -> SqueueEntry {
        let fd = self.fd.as_raw_fd();
        assert!(
            self.offset <= self.len && self.len <= self.buf.capacity(),
            "recv invariant violated: need offset <= len <= capacity"
        );
        // SAFETY: buf is an IoBufMut with stable memory.
        // offset <= len <= capacity.
        let ptr = unsafe { self.buf.as_mut_ptr().add(self.offset) };
        let remaining = self.len - self.offset;
        SqueueEntry::recv(fd, ptr, remaining)
    }

    /// Classify one recv CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&mut self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Cancelled => Some(Err(Error::Timeout)),
            CqeResult::Error(_) | CqeResult::Zero => Some(Err(Error::RecvFailed)),
            CqeResult::Positive(n) => {
                let remaining = self.len - self.offset;
                assert!(
                    n <= remaining,
                    "recv CQE exceeds requested length: n={n} remaining={remaining}"
                );
                self.offset += n;
                if !self.exact || self.offset >= self.len {
                    Some(Ok(()))
                } else {
                    None
                }
            }
        }
    }
}

/// Logical positioned file read request and its in-loop state.
///
/// A direct read fills `buf` with the aligned superset of its range through the open's direct
/// descriptor, and `offset` and `read` then refer to that superset. A completion that can neither
/// finish nor continue the direct read switches the request, at most once, to a buffered read of
/// the range.
pub struct ReadAtRequest {
    /// Open whose file the current read SQE uses.
    pub file: Arc<Shared>,
    /// Starting file offset for the logical read, or for the superset of a direct read.
    pub offset: u64,
    /// Bytes already read into `buf`.
    pub read: usize,
    /// Fixed-length destination buffer owned by the request.
    pub buf: IoBufMut,
    /// Page-cache policy for this request.
    pub cache: Cache,
    /// Direct descriptor and range position in `buf` while the request reads with direct I/O.
    direct: Option<Direct>,
}

/// Direct phase of a [ReadAtRequest].
#[derive(Clone, Copy)]
struct Direct {
    /// The open's direct descriptor. The request retains the open, and the open sets the
    /// descriptor at most once and never takes it, so the descriptor outlives the request.
    fd: RawFd,
    /// Bytes of `buf` before the range.
    skip: usize,
    /// Length of the range.
    len: usize,
}

impl ReadAtRequest {
    /// Read `buf.len()` bytes at `offset` through the open's file.
    pub const fn new(file: Arc<Shared>, offset: u64, buf: IoBufMut, cache: Cache) -> Self {
        Self {
            file,
            offset,
            read: 0,
            buf,
            cache,
            direct: None,
        }
    }

    /// Read the `len` bytes at physical `offset` through the open's direct descriptor `fd` into an
    /// exact-size buffer that holds their [DIRECT_ALIGN]-aligned superset.
    ///
    /// Returns `None` when the range is empty, its superset overflows or ends past the largest file
    /// offset, or the superset's aligned buffer has no allocation layout.
    pub fn direct(file: Arc<Shared>, fd: RawFd, offset: u64, len: usize) -> Option<Self> {
        if len == 0 {
            return None;
        }

        // The superset spans the aligned blocks that hold the range and must end within the
        // largest file offset.
        let skip = (offset % DIRECT_ALIGN as u64) as usize;
        let aligned_len = skip
            .checked_add(len)?
            .checked_next_multiple_of(DIRECT_ALIGN)?;
        let aligned_offset = offset - skip as u64;
        if aligned_offset.checked_add(aligned_len as u64)? > i64::MAX as u64 {
            return None;
        }

        let mut buf = IoBufMut::try_with_alignment(aligned_len, NZUsize!(DIRECT_ALIGN))?;
        // SAFETY: Only the kernel writes this buffer, and nothing reads it before the request
        // completes. On success `on_cqe` has narrowed it to the range after completions reported
        // every byte of the range. On a fallback `on_cqe` narrows it to the range, and the buffered
        // read reports success only after it fills every byte. `Request::complete` clears the
        // length of a failed request's buffer before returning it.
        unsafe { buf.set_len(aligned_len) };

        Some(Self {
            file,
            offset: aligned_offset,
            read: 0,
            buf,
            cache: Cache::Disabled,
            direct: Some(Direct { fd, skip, len }),
        })
    }

    /// Build the next positioned read SQE for the unread suffix of the target.
    fn build_sqe(&mut self) -> SqueueEntry {
        let fd = self.file.as_raw_fd();
        let len = self.buf.len();
        assert!(
            self.read <= len,
            "read_at progress exceeds destination length"
        );

        // SAFETY: buf owns stable memory with read <= buf.len() <= capacity.
        let ptr = unsafe { self.buf.as_mut_ptr().add(self.read) };
        let remaining = len - self.read;
        let offset = self.offset + self.read as u64;

        // A direct read submits at most one chunk of its unread superset, without RWF flags.
        if let Some(direct) = self.direct {
            let len = remaining.min(DIRECT_CHUNK);
            assert!(
                len > 0
                    && len.is_multiple_of(DIRECT_ALIGN)
                    && ptr.addr().is_multiple_of(DIRECT_ALIGN)
                    && offset.is_multiple_of(DIRECT_ALIGN as u64),
                "a direct read must be nonempty and aligned"
            );
            return SqueueEntry::read(direct.fd, ptr, len, offset, 0);
        }

        // A buffered read submits its unread suffix with the request's cache policy.
        let rw_flags = self.cache.rw_flag(&self.file.dont_cache_supported);
        SqueueEntry::read(fd, ptr, remaining, offset, rw_flags)
    }

    /// Classify one read CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&mut self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        // Direct completions never reach the cache fallback below, so they never clear the
        // open's RWF_DONTCACHE support.
        if let Some(direct) = self.direct {
            let end = direct.skip + direct.len;
            match CqeResult::from_raw(result, state) {
                CqeResult::Retry => return None,
                CqeResult::Cancelled => return Some(Err(Error::ReadFailed)),
                // An unsolicited kernel cancellation fails the read with its error code.
                CqeResult::Error(code) if code == -libc::ECANCELED => {
                    return Some(Err(Error::Io(
                        std::io::Error::from_raw_os_error(-code).into(),
                    )));
                }
                CqeResult::Positive(n) => {
                    let submitted = (self.buf.len() - self.read).min(DIRECT_CHUNK);
                    assert!(
                        n <= submitted,
                        "a direct CQE must not exceed its submission: n={n} submitted={submitted}"
                    );
                    self.read += n;

                    // A completion that covers the range finishes the read, even under a
                    // cancellation request, and narrows the buffer to the range so only reported
                    // bytes stay reachable.
                    if self.read >= end {
                        self.buf.truncate(end);
                        self.buf.advance(direct.skip);
                        return Some(Ok(()));
                    }

                    // Aligned progress continues.
                    if n.is_multiple_of(DIRECT_ALIGN) {
                        return None;
                    }
                }
                CqeResult::Zero | CqeResult::Error(_) => {}
            }

            // An empty or unaligned short read, or any other error, switches the request to a
            // buffered read of the whole range into the narrowed buffer.
            self.buf.truncate(end);
            self.buf.advance(direct.skip);
            self.read = 0;
            self.offset += direct.skip as u64;
            self.direct = None;
            return None;
        }

        // A buffered read completes when it fills the buffer, and retries without the hint once
        // the kernel rejects it. A kernel error keeps its code, a requested cancellation fails
        // without one, and an empty read reaches the end of the file.
        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Error(code)
                if self.cache.fallback(&self.file.dont_cache_supported, code) =>
            {
                None
            }
            CqeResult::Error(code) => Some(Err(Error::Io(
                std::io::Error::from_raw_os_error(-code).into(),
            ))),
            CqeResult::Cancelled => Some(Err(Error::ReadFailed)),
            CqeResult::Zero => Some(Err(Error::BlobInsufficientLength)),
            CqeResult::Positive(n) => {
                let remaining = self.buf.len() - self.read;
                assert!(
                    n <= remaining,
                    "read CQE exceeds requested length: n={n} remaining={remaining}"
                );
                self.read += n;
                if self.read >= self.buf.len() {
                    Some(Ok(()))
                } else {
                    None
                }
            }
        }
    }
}

/// Page-cache policy for a positioned I/O request.
pub enum Cache {
    /// Use the operating system's normal page-cache behavior.
    Enabled,
    /// Best-effort bypass of the page cache while the backend supports it.
    Disabled,
}

impl Cache {
    /// Return the flag for this request, falling back to normal caching if another request has
    /// already found the hint unsupported.
    fn rw_flag(&mut self, supported: &AtomicBool) -> i32 {
        match self {
            Self::Disabled if supported.load(Ordering::Relaxed) => libc::RWF_DONTCACHE,
            Self::Disabled => {
                *self = Self::Enabled;
                0
            }
            Self::Enabled => 0,
        }
    }

    /// Retry without cache bypass if the kernel rejected the hint.
    fn fallback(&mut self, supported: &AtomicBool, code: i32) -> bool {
        if code != -libc::EOPNOTSUPP {
            return false;
        }

        // Each request that submitted the hint must retry, even if a sibling
        // has already updated the shared capability flag.
        match std::mem::replace(self, Self::Enabled) {
            Self::Disabled => {
                supported.store(false, Ordering::Relaxed);
                true
            }
            Self::Enabled => false,
        }
    }
}

/// Progress and durability policy for one positioned write request.
#[derive(Eq, PartialEq)]
pub enum WriteAtState {
    /// Submit plain writes with no data sync.
    Writing,
    /// Submit plain writes, then issue one whole-file data sync.
    WritingBeforeSync,
    /// Issue the whole-file data sync.
    Syncing,
}

/// Return the terminal status of an operation that completes with zero or an errno, or
/// `None` for a retry.
fn on_status_cqe(state: WaiterState, result: i32) -> Option<Result<(), Error>> {
    match CqeResult::from_raw(result, state) {
        CqeResult::Retry => None,
        CqeResult::Cancelled => {
            let err = std::io::Error::from_raw_os_error(libc::ECANCELED);
            Some(Err(Error::Io(err.into())))
        }
        CqeResult::Error(code) => {
            let err = std::io::Error::from_raw_os_error(-code);
            Some(Err(Error::Io(err.into())))
        }
        CqeResult::Zero | CqeResult::Positive(_) => Some(Ok(())),
    }
}

/// Logical positioned file write request and its in-loop state.
pub struct WriteAtRequest {
    /// Open whose file the current write SQE uses.
    pub file: Arc<Shared>,
    /// File offset for the next write SQE.
    pub offset: u64,
    /// Write cursor and buffers that still need to be written.
    pub write: WriteBuffers,
    /// Current write and durability phase.
    pub state: WriteAtState,
    /// Page-cache policy for this request.
    pub cache: Cache,
    /// Completed mutations that preceded this request, which its whole-file sync covers.
    seen: u64,
}

impl WriteAtRequest {
    /// Record the mutation frontier the whole-file sync can cover before ring submission.
    pub fn new(
        file: Arc<Shared>,
        offset: u64,
        write: WriteBuffers,
        state: WriteAtState,
        cache: Cache,
    ) -> Self {
        let seen = file.tracker.begin_sync();
        Self {
            file,
            offset,
            write,
            state,
            cache,
            seen,
        }
    }

    /// Build the next positioned write SQE for the remaining bytes.
    fn build_sqe(&mut self) -> SqueueEntry {
        if self.state == WriteAtState::Syncing {
            return SqueueEntry::fdatasync(self.file.as_raw_fd());
        }

        // Durability comes from the data sync, so writes carry only the cache hint.
        let fd = self.file.as_raw_fd();
        let rw_flags = self.cache.rw_flag(&self.file.dont_cache_supported);
        match &mut self.write {
            WriteBuffers::Single { buf, offset } => {
                let bytes = &buf.as_ref()[*offset..];
                let ptr = bytes.as_ptr();
                SqueueEntry::write(fd, ptr, bytes.len(), self.offset, rw_flags)
            }
            WriteBuffers::Vectored {
                bufs,
                chunk,
                offset,
                iovecs,
                ..
            } => {
                let iovecs_len = fill_iovecs(bufs, *chunk, *offset, iovecs);

                SqueueEntry::writev(fd, iovecs.as_ptr(), iovecs_len, self.offset, rw_flags)
            }
        }
    }

    /// Classify one write CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&mut self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        if self.state == WriteAtState::Syncing {
            return on_status_cqe(state, result);
        }

        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Error(code)
                if self.cache.fallback(&self.file.dont_cache_supported, code) =>
            {
                None
            }
            // Every write keeps the kernel's error code, and a failed durable write also poisons
            // the open, which retains it. A requested cancellation or a write without progress
            // fails without one.
            CqeResult::Error(code) => Some(Err(Error::Io(
                std::io::Error::from_raw_os_error(-code).into(),
            ))),
            CqeResult::Cancelled | CqeResult::Zero => Some(Err(Error::WriteFailed)),
            CqeResult::Positive(n) => {
                self.write.advance(n);
                self.offset += n as u64;
                if self.write.is_complete() {
                    if self.state == WriteAtState::WritingBeforeSync {
                        // All bytes must be written before the data sync starts.
                        self.state = WriteAtState::Syncing;
                        None
                    } else {
                        Some(Ok(()))
                    }
                } else {
                    None
                }
            }
        }
    }
}

/// Logical fsync request and its in-loop state.
pub struct SyncRequest {
    /// Open whose file the fsync SQE uses.
    pub file: Arc<Shared>,
    /// Completed mutations that preceded this request's construction.
    seen: u64,
}

impl SyncRequest {
    /// Record the mutation frontier this sync can cover before ring submission.
    pub fn new(file: Arc<Shared>) -> Self {
        let seen = file.tracker.begin_sync();
        Self { file, seen }
    }

    /// Build the fsync SQE for this request.
    fn build_sqe(&self) -> SqueueEntry {
        SqueueEntry::fdatasync(self.file.as_raw_fd())
    }

    /// Classify one fsync CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        on_status_cqe(state, result)
    }
}

/// Logical file resize request and its in-loop state.
pub struct ResizeRequest {
    /// Open whose file the ftruncate SQE uses.
    pub file: Arc<Shared>,
    /// Physical length the file takes.
    len: u64,
}

impl ResizeRequest {
    /// Retain the open until the kernel has finished with its file.
    pub const fn new(file: Arc<Shared>, len: u64) -> Self {
        Self { file, len }
    }

    /// Build the ftruncate SQE for this request.
    fn build_sqe(&self) -> SqueueEntry {
        SqueueEntry::ftruncate(self.file.as_raw_fd(), self.len)
    }

    /// Classify one ftruncate CQE and decide whether the logical request completes
    /// or needs another SQE.
    fn on_cqe(&self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        on_status_cqe(state, result)
    }
}

/// Socket connection request with stable kernel address storage.
pub struct ConnectRequest {
    /// Socket retained through its operation CQE.
    pub fd: Arc<OwnedFd>,
    /// Native address that cannot move after its pointer is staged.
    pub address: Box<SockAddr>,
    /// Absolute deadline for the whole logical request.
    pub deadline: Option<Instant>,
}

impl ConnectRequest {
    /// Build a connection SQE pointing into the boxed native address.
    fn build_sqe(&self) -> SqueueEntry {
        let (address, len) = self.address.as_raw();
        SqueueEntry::connect(self.fd.as_raw_fd(), address, len)
    }

    /// Preserve connection success when it races a cancellation request.
    fn on_cqe(&self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        if result == -libc::EISCONN || result == 0 {
            return Some(Ok(()));
        }

        // A repeated connect can report that the previous attempt is still pending.
        let result = if result == -libc::EALREADY {
            -libc::EAGAIN
        } else {
            result
        };

        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Cancelled => Some(Err(Error::Timeout)),
            CqeResult::Error(code) => Some(Err(Error::Io(
                std::io::Error::from_raw_os_error(-code).into(),
            ))),
            CqeResult::Zero | CqeResult::Positive(_) => Some(Err(Error::ConnectionFailed)),
        }
    }
}

/// Single-shot readiness observation that never consumes an accepted socket.
pub struct PollRequest {
    /// Descriptor retained until readiness completes or cancellation retires.
    pub fd: Arc<TcpListener>,
    /// Absolute deadline for this readiness observation.
    pub deadline: Option<Instant>,
}

impl PollRequest {
    /// Build one readiness SQE, leaving multishot mode disabled.
    fn build_sqe(&self) -> SqueueEntry {
        SqueueEntry::poll_add(self.fd.as_raw_fd(), libc::POLLIN as u32)
    }

    /// Treat readiness as a hint, allowing the caller to retry the actual syscall.
    fn on_cqe(&self, state: WaiterState, result: i32) -> Option<Result<(), Error>> {
        match CqeResult::from_raw(result, state) {
            CqeResult::Retry => None,
            CqeResult::Cancelled => Some(Err(Error::Timeout)),
            CqeResult::Error(code) => Some(Err(Error::Io(
                std::io::Error::from_raw_os_error(-code).into(),
            ))),
            CqeResult::Zero | CqeResult::Positive(_) => Some(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{iouring::waiter::tests::waiter_id, storage::hold::Hold};
    use bytes::Bytes;
    use std::{
        fs::File,
        net::SocketAddr,
        os::unix::net::UnixStream,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{OnceLock, atomic::AtomicUsize},
    };

    /// Waiter state before any deadline or orphan cancellation.
    const ACTIVE: WaiterState = WaiterState::Active;

    /// Create a socket owner for SQE construction without submitting kernel I/O.
    fn make_socket_fd() -> Arc<OwnedFd> {
        let (left, _right) = UnixStream::pair().expect("failed to create unix socket pair");
        Arc::new(left.into())
    }

    /// Retain a descriptor and directory hold for simulated storage requests.
    fn make_file() -> Arc<Shared> {
        let (left, _right) = UnixStream::pair().expect("failed to create unix socket pair");
        let file = File::from(OwnedFd::from(left));

        // All requests in this process share the directory exclusion.
        static HOLD: OnceLock<Arc<Hold>> = OnceLock::new();
        let hold = HOLD.get_or_init(|| {
            Hold::acquire(
                &std::env::temp_dir()
                    .join(format!("commonware_request_test_{}", std::process::id())),
            )
            .unwrap()
        });
        Shared::detached(file, hold.clone())
    }

    /// Create a five-byte send with no deadline.
    fn make_send_request() -> SendRequest {
        SendRequest {
            fd: make_socket_fd(),
            write: IoBufs::from(IoBuf::from(b"hello")).into(),
            deadline: None,
        }
    }

    /// Create a five-byte receive, optionally requiring the entire buffer.
    fn make_recv_request(exact: bool) -> RecvRequest {
        RecvRequest {
            fd: make_socket_fd(),
            buf: IoBufMut::with_capacity(5),
            offset: 0,
            len: 5,
            exact,
            deadline: None,
        }
    }

    /// Create a five-byte positioned read with the requested cache policy.
    fn make_read_request(file: Arc<Shared>, cache: Cache) -> ReadAtRequest {
        ReadAtRequest::new(file, 0, IoBufMut::zeroed(5), cache)
    }

    /// Create a five-byte positioned write with no durability requirement.
    fn make_write_request(file: Arc<Shared>, cache: Cache) -> WriteAtRequest {
        WriteAtRequest::new(
            file,
            0,
            IoBufs::from(IoBuf::from(b"hello")).into(),
            WriteAtState::Writing,
            cache,
        )
    }

    /// Create a connection request with stable storage for a native address.
    fn make_connect_request(address: &str) -> ConnectRequest {
        ConnectRequest {
            fd: make_socket_fd(),
            address: Box::new(address.parse::<SocketAddr>().unwrap().into()),
            deadline: None,
        }
    }

    /// Create a listener readiness request without accepting a connection.
    fn make_poll_request() -> PollRequest {
        PollRequest {
            fd: Arc::new(TcpListener::bind("127.0.0.1:0").unwrap()),
            deadline: None,
        }
    }

    /// Apply a terminal CQE, release retired resources, and return the typed output.
    fn complete(mut request: Request, state: WaiterState, result: i32) -> RequestOutput {
        let status = request.on_cqe(state, result).expect("terminal completion");
        let (output, retired) = request.complete(status);
        drop(retired);
        output
    }

    /// Create a simulated open with its direct descriptor set, and return both.
    fn make_direct_file() -> (Arc<Shared>, RawFd) {
        let file = make_file();
        let (direct, _peer) = UnixStream::pair().expect("failed to create unix socket pair");
        let fd = file.set_direct(File::from(OwnedFd::from(direct)));
        (file, fd)
    }

    /// Create a direct read of the 4096 bytes at physical offset 4196. Its aligned superset is the
    /// 8192 bytes at offset 4096.
    fn make_direct_request(file: Arc<Shared>, fd: RawFd) -> ReadAtRequest {
        ReadAtRequest::direct(file, fd, 4196, 4096).unwrap()
    }

    /// Positioned read fields of an SQE: opcode, descriptor, offset, address, length and RWF
    /// flags.
    fn read_fields(sqe: &SqueueEntry) -> (u8, i32, u64, u64, u32, i32) {
        (
            sqe.opcode(),
            sqe.fd(),
            sqe.off(),
            sqe.addr(),
            sqe.len(),
            sqe.op_flags().cast_signed(),
        )
    }

    #[test]
    fn test_write_cursor_retains_owners_across_batches() {
        /// Byte owner that records when the write cursor releases it.
        struct Owner {
            /// Count shared by every chunk in the logical write.
            dropped: Arc<AtomicUsize>,
            /// Stable bytes referenced by the generated iovecs.
            bytes: [u8; 3],
        }

        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl Drop for Owner {
            fn drop(&mut self) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }

        let dropped = Arc::new(AtomicUsize::new(0));
        let count = IOVEC_BATCH_SIZE + 2;
        let mut bufs = IoBufs::default();
        for _ in 0..count {
            bufs.append(IoBuf::from(Bytes::from_owner(Owner {
                dropped: dropped.clone(),
                bytes: *b"abc",
            })));
        }

        let mut write = WriteBuffers::from(bufs);
        let inspect = |write: &mut WriteBuffers, expected: &[u8], expected_count| {
            let WriteBuffers::Vectored {
                bufs,
                chunk,
                offset,
                iovecs,
                ..
            } = write
            else {
                panic!("expected vectored buffers");
            };
            assert_eq!(fill_iovecs(bufs, *chunk, *offset, iovecs), expected_count);
            assert_eq!(iovecs[0].iov_len, expected.len());
            // SAFETY: scratch points into `bufs`, retained and immutably borrowed
            // throughout this inspection. Its length describes initialized bytes.
            let first = unsafe {
                std::slice::from_raw_parts(iovecs[0].iov_base.cast::<u8>(), iovecs[0].iov_len)
            };
            assert_eq!(first, expected);
        };

        // Partial progress changes only the first iovec's starting offset.
        inspect(&mut write, b"abc", IOVEC_BATCH_SIZE as u32);
        write.advance(1);
        inspect(&mut write, b"bc", IOVEC_BATCH_SIZE as u32);

        // Crossing a batch boundary reuses scratch without releasing earlier chunks.
        write.advance(2);
        inspect(&mut write, b"abc", IOVEC_BATCH_SIZE as u32);
        write.advance(3 * IOVEC_BATCH_SIZE);
        inspect(&mut write, b"abc", 1);
        write.advance(3);
        assert!(write.is_complete());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);

        drop(write);
        assert_eq!(dropped.load(Ordering::Relaxed), count);
    }

    #[test]
    fn test_write_cursor_single_and_overrun() {
        let mut write = WriteBuffers::from(IoBufs::from(IoBuf::from(b"abc")));
        write.advance(1);
        let WriteBuffers::Single { buf, offset } = &write else {
            panic!("expected single buffer");
        };
        assert_eq!(buf.as_ref(), b"abc");
        assert_eq!(*offset, 1);

        // Reject excess progress before changing the cursor.
        assert!(catch_unwind(AssertUnwindSafe(|| write.advance(3))).is_err());
        assert_eq!(write.remaining_len(), 2);

        write.advance(2);
        assert!(write.is_complete());
    }

    #[test]
    fn test_connect_completion_rules() {
        // The address remains stable when the request moves between staging attempts.
        for address in ["127.0.0.1:1234", "[::1]:1234"] {
            let connect = make_connect_request(address);
            let pointer = connect.address.as_raw();
            connect.build_sqe();
            let connect = std::hint::black_box(connect);
            assert_eq!(connect.address.as_raw(), pointer);

            for result in [-libc::EALREADY, -libc::EAGAIN, -libc::EINTR] {
                assert!(connect.on_cqe(ACTIVE, result).is_none());
            }
        }

        // A completed connection wins over a concurrent cancellation request.
        for result in [0, -libc::EISCONN] {
            let request = Request::Connect(make_connect_request("127.0.0.1:1234"));
            assert!(matches!(
                complete(request, WaiterState::CancelRequested, result),
                RequestOutput::Connect(Ok(()))
            ));
        }

        let request = Request::Connect(make_connect_request("127.0.0.1:1234"));
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, -libc::ECANCELED),
            RequestOutput::Connect(Err(Error::Timeout))
        ));

        for code in [libc::ECONNREFUSED, libc::ECANCELED] {
            let request = Request::Connect(make_connect_request("127.0.0.1:1234"));
            let RequestOutput::Connect(Err(Error::Io(error))) = complete(request, ACTIVE, -code)
            else {
                panic!("expected connect I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));
        }
    }

    #[test]
    fn test_poll_completion_rules() {
        let poll = make_poll_request();
        assert!(poll.on_cqe(ACTIVE, -libc::EINTR).is_none());

        // Readiness is only a hint to retry accept, including an empty event mask.
        for result in [0, libc::POLLIN as i32] {
            let request = Request::Poll(make_poll_request());
            assert!(matches!(
                complete(request, WaiterState::CancelRequested, result),
                RequestOutput::Poll(Ok(()))
            ));
        }

        let request = Request::Poll(make_poll_request());
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, -libc::ECANCELED),
            RequestOutput::Poll(Err(Error::Timeout))
        ));

        // An unsolicited cancellation remains an I/O error.
        for code in [libc::ECANCELED, libc::EBADF] {
            let request = Request::Poll(make_poll_request());
            let RequestOutput::Poll(Err(Error::Io(error))) = complete(request, ACTIVE, -code)
            else {
                panic!("expected poll I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));
        }
    }

    #[test]
    fn test_partial_progress_retires_reentrant_panicking_owner() {
        /// Buffer owner that reenters local state when it is released.
        struct Owner {
            /// Stand-in for the worker borrow, also counting released owners.
            local: Arc<commonware_utils::sync::Mutex<usize>>,
            /// Payload retained across partial send completions.
            bytes: [u8; 3],
            /// Whether releasing this owner also tests panic containment.
            panic: bool,
        }

        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl Drop for Owner {
            fn drop(&mut self) {
                *self
                    .local
                    .try_lock()
                    .expect("owner dropped under local borrow") += 1;
                if self.panic {
                    panic!("external owner panic");
                }
            }
        }

        let local = Arc::new(commonware_utils::sync::Mutex::new(0));
        let mut bufs = IoBufs::from(IoBuf::from(Bytes::from_owner(Owner {
            local: local.clone(),
            bytes: *b"abc",
            panic: true,
        })));
        bufs.append(IoBuf::from(Bytes::from_owner(Owner {
            local: local.clone(),
            bytes: *b"def",
            panic: false,
        })));
        let mut request = Request::Send(SendRequest {
            fd: make_socket_fd(),
            write: bufs.into(),
            deadline: None,
        });

        // Consuming a whole chunk must leave its destructor for after the borrow.
        let guard = local.lock();
        assert!(request.on_cqe(ACTIVE, 3).is_none());
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(output, RequestOutput::Send(Err(Error::Timeout))));
        assert_eq!(*guard, 0);
        drop(guard);

        // One outer boundary contains the owner panic while ordinary container
        // drop glue releases the remaining nonpanicking owner.
        let panic = catch_unwind(AssertUnwindSafe(|| drop(retired)))
            .expect_err("owner panic was not caught");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"external owner panic"));
        assert_eq!(*local.lock(), 2);
    }

    #[test]
    fn test_cqe_result_from_raw_retryable_codes() {
        for code in [-libc::EAGAIN, -libc::EWOULDBLOCK, -libc::EINTR] {
            assert!(matches!(
                CqeResult::from_raw(code, ACTIVE),
                CqeResult::Retry
            ));
        }

        for code in [0, -libc::EINVAL, -libc::ETIMEDOUT] {
            assert!(!matches!(
                CqeResult::from_raw(code, ACTIVE),
                CqeResult::Retry
            ));
        }
    }

    #[test]
    fn test_request_metadata_and_sqe_tags() {
        let id = waiter_id(3, 7);
        for deadline in [None, Some(Instant::now())] {
            let mut send = make_send_request();
            send.deadline = deadline;
            let mut recv = make_recv_request(true);
            recv.deadline = deadline;
            let mut connect = make_connect_request("127.0.0.1:1234");
            connect.deadline = deadline;
            let mut poll = make_poll_request();
            poll.deadline = deadline;

            // Every request tags its SQE. Only network requests have deadlines,
            // and only storage mutations continue after their observer disappears.
            let requests = [
                (Request::Send(send), SqueueEntry::SEND, deadline, false),
                (Request::Recv(recv), SqueueEntry::RECV, deadline, false),
                (
                    Request::ReadAt(make_read_request(make_file(), Cache::Enabled)),
                    SqueueEntry::READ,
                    None,
                    false,
                ),
                (
                    Request::WriteAt(make_write_request(make_file(), Cache::Enabled)),
                    SqueueEntry::WRITE,
                    None,
                    true,
                ),
                (
                    Request::Sync(SyncRequest::new(make_file())),
                    SqueueEntry::FSYNC,
                    None,
                    true,
                ),
                (
                    Request::Resize(ResizeRequest::new(make_file(), 4096)),
                    SqueueEntry::FTRUNCATE,
                    None,
                    true,
                ),
                (
                    Request::Connect(connect),
                    SqueueEntry::CONNECT,
                    deadline,
                    false,
                ),
                (Request::Poll(poll), SqueueEntry::POLL_ADD, deadline, false),
            ];
            for (mut request, opcode, deadline, retained) in requests {
                assert_eq!(request.deadline(), deadline);
                assert_eq!(request.retains_on_orphan(), retained);
                let sqe = request.build_sqe(id);
                assert_eq!(sqe.opcode(), opcode);
                assert_eq!(sqe.user_data(), id.user_data());
            }
        }
    }

    #[test]
    fn test_read_builders_reject_invalid_buffer_bounds() {
        // Check both sides of progress <= target <= capacity before the
        // builders perform pointer arithmetic for the next SQE.
        for (progress, len) in [(6, 5), (0, 6)] {
            let mut recv = make_recv_request(true);
            recv.offset = progress;
            recv.len = len;
            assert!(catch_unwind(AssertUnwindSafe(|| recv.build_sqe())).is_err());
        }

        let mut read = make_read_request(make_file(), Cache::Enabled);
        read.read = 6;
        assert!(catch_unwind(AssertUnwindSafe(|| read.build_sqe())).is_err());
    }

    #[test]
    fn test_scalar_builders_preserve_partial_progress() {
        let deadline = Some(Instant::now());
        let mut send = SendRequest {
            fd: make_socket_fd(),
            write: IoBufs::from(IoBuf::from(b"hello")).into(),
            deadline,
        };
        let mut recv = RecvRequest {
            fd: make_socket_fd(),
            buf: IoBufMut::with_capacity(5),
            offset: 0,
            len: 5,
            exact: true,
            deadline,
        };
        let mut read = make_read_request(make_file(), Cache::Enabled);
        read.offset = 7;

        // Real buffers remain valid while each builder advances to its suffix.
        for progress in [2, 3] {
            assert_eq!(send.build_sqe().opcode(), SqueueEntry::SEND);
            assert_eq!(recv.build_sqe().opcode(), SqueueEntry::RECV);
            assert_eq!(read.build_sqe().opcode(), SqueueEntry::READ);
            assert_eq!(send.on_cqe(ACTIVE, progress).is_some(), progress == 3);
            assert_eq!(recv.on_cqe(ACTIVE, progress).is_some(), progress == 3);
            assert_eq!(read.on_cqe(ACTIVE, progress).is_some(), progress == 3);
            assert_eq!(send.deadline, deadline);
            assert_eq!(recv.deadline, deadline);
        }

        assert!(send.write.is_complete());
        assert_eq!(recv.offset, 5);
        assert_eq!(read.read, 5);
        assert_eq!(read.offset, 7);
    }

    #[test]
    fn test_active_send_paths() {
        let mut request = Request::Send(make_send_request());
        assert!(request.on_cqe(ACTIVE, -libc::EAGAIN).is_none());

        // A vectored send is encoded as a socket write that cannot raise
        // SIGPIPE.
        let mut send = make_send_request();
        let mut bufs = IoBufs::from(IoBuf::from(b"abc"));
        bufs.append(IoBuf::from(b"de"));
        send.write = bufs.into();
        let sqe = send.build_sqe();
        let expected = SqueueEntry::send_vectored(sqe.fd(), std::ptr::null(), 0);
        assert_eq!(
            (sqe.opcode(), sqe.op_flags()),
            (expected.opcode(), expected.op_flags())
        );

        // Vectored progress crosses a chunk boundary before completing.
        let mut request = Request::Send(send);
        assert!(request.on_cqe(ACTIVE, 3).is_none());
        assert!(matches!(
            complete(request, ACTIVE, 2),
            RequestOutput::Send(Ok(()))
        ));

        for result in [0, -libc::EIO] {
            let request = Request::Send(make_send_request());
            assert!(matches!(
                complete(request, ACTIVE, result),
                RequestOutput::Send(Err(Error::SendFailed))
            ));
        }

        // Cancellation wins only if the operation did not already finish.
        let request = Request::Send(make_send_request());
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, -libc::ECANCELED),
            RequestOutput::Send(Err(Error::Timeout))
        ));

        let request = Request::Send(make_send_request());
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, 5),
            RequestOutput::Send(Ok(()))
        ));
    }

    #[test]
    fn test_active_recv_paths() {
        let mut request = Request::Recv(make_recv_request(true));
        assert!(request.on_cqe(ACTIVE, -libc::EAGAIN).is_none());

        // A non-exact receive completes on the first positive byte count.
        let request = Request::Recv(make_recv_request(false));
        assert!(matches!(
            complete(request, ACTIVE, 3),
            RequestOutput::Recv(Ok((_, 3)))
        ));

        for result in [0, -libc::EIO] {
            let request = Request::Recv(make_recv_request(true));
            assert!(matches!(
                complete(request, ACTIVE, result),
                RequestOutput::Recv(Err((_, Error::RecvFailed)))
            ));
        }

        // Cancellation wins only if the operation did not already finish.
        let request = Request::Recv(make_recv_request(true));
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, -libc::ECANCELED),
            RequestOutput::Recv(Err((_, Error::Timeout)))
        ));

        let request = Request::Recv(make_recv_request(true));
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, 5),
            RequestOutput::Recv(Ok((_, 5)))
        ));

        // Reject a CQE that claims to have written beyond the requested suffix.
        let mut request = Request::Recv(make_recv_request(true));
        let overflow = catch_unwind(AssertUnwindSafe(|| request.on_cqe(ACTIVE, 6)));
        assert!(overflow.is_err());
    }

    #[test]
    fn test_active_read_at_paths() {
        let mut request = Request::ReadAt(make_read_request(make_file(), Cache::Enabled));
        assert!(request.on_cqe(ACTIVE, -libc::EAGAIN).is_none());
        assert!(request.on_cqe(ACTIVE, -libc::EINTR).is_none());

        // Positioned reads accumulate progress until the full range is available.
        assert!(request.on_cqe(ACTIVE, 2).is_none());
        assert!(matches!(
            complete(request, ACTIVE, 3),
            RequestOutput::ReadAt(Ok(_))
        ));

        // An empty read reaches the end of the file, including after partial progress.
        let request = Request::ReadAt(make_read_request(make_file(), Cache::Enabled));
        assert!(matches!(
            complete(request, ACTIVE, 0),
            RequestOutput::ReadAt(Err((_, Error::BlobInsufficientLength)))
        ));
        let mut request = Request::ReadAt(make_read_request(make_file(), Cache::Enabled));
        assert!(request.on_cqe(ACTIVE, 2).is_none());
        assert!(matches!(
            complete(request, ACTIVE, 0),
            RequestOutput::ReadAt(Err((_, Error::BlobInsufficientLength)))
        ));

        // A kernel error keeps its code, including an unsolicited cancellation.
        for code in [libc::EIO, libc::EBADF, libc::ECANCELED] {
            let request = Request::ReadAt(make_read_request(make_file(), Cache::Enabled));
            let RequestOutput::ReadAt(Err((_, Error::Io(error)))) =
                complete(request, ACTIVE, -code)
            else {
                panic!("expected read I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));
        }

        // An orphaned read may be cancelled while its SQE is still in flight.
        let request = Request::ReadAt(make_read_request(make_file(), Cache::Enabled));
        assert!(matches!(
            complete(request, WaiterState::CancelRequested, -libc::ECANCELED),
            RequestOutput::ReadAt(Err((_, Error::ReadFailed)))
        ));
    }

    #[test]
    fn test_uncached_read_fallback_preserves_progress_and_is_shared_with_writes() {
        let file = make_file();
        let mut read = make_read_request(file.clone(), Cache::Disabled);

        // Preserve completed bytes while retrying without the rejected cache hint.
        assert_eq!(
            read.cache.rw_flag(&file.dont_cache_supported),
            libc::RWF_DONTCACHE
        );
        assert!(read.on_cqe(ACTIVE, 2).is_none());
        assert_eq!(read.read, 2);
        assert_eq!(
            read.cache.rw_flag(&file.dont_cache_supported),
            libc::RWF_DONTCACHE
        );

        assert!(read.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert_eq!(read.read, 2);
        assert!(!file.dont_cache_supported.load(Ordering::Relaxed));
        assert_eq!(read.cache.rw_flag(&file.dont_cache_supported), 0);

        // Capability loss is shared in both directions across sibling requests.
        let mut sibling_write = make_write_request(file, Cache::Disabled);
        assert_eq!(read_fields(&sibling_write.build_sqe()).5, 0);

        // A vectored write carries the hint as a single-buffer write does.
        let mut bufs = IoBufs::from(IoBuf::from(b"abc"));
        bufs.append(IoBuf::from(b"de"));
        let mut vectored = WriteAtRequest::new(
            make_file(),
            0,
            bufs.into(),
            WriteAtState::Writing,
            Cache::Disabled,
        );
        let (opcode, _, _, _, _, flags) = read_fields(&vectored.build_sqe());
        assert_eq!((opcode, flags), (SqueueEntry::WRITEV, libc::RWF_DONTCACHE));

        let file = make_file();
        let mut write = make_write_request(file.clone(), Cache::Disabled);
        assert_eq!(read_fields(&write.build_sqe()).5, libc::RWF_DONTCACHE);
        assert!(write.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        let mut sibling_read = make_read_request(file.clone(), Cache::Disabled);
        assert_eq!(sibling_read.cache.rw_flag(&file.dont_cache_supported), 0);

        // Unrelated I/O failures must not disable the hint for future requests.
        let file = make_file();
        let mut failing_read = make_read_request(file.clone(), Cache::Disabled);
        assert_eq!(
            failing_read.cache.rw_flag(&file.dont_cache_supported),
            libc::RWF_DONTCACHE
        );
        let result = failing_read.on_cqe(ACTIVE, -libc::EIO);
        assert!(file.dont_cache_supported.load(Ordering::Relaxed));
        assert!(matches!(
            result,
            Some(Err(Error::Io(error))) if error.raw_os_error() == Some(libc::EIO)
        ));
    }

    #[test]
    fn test_queued_cache_fallbacks_retry() {
        let file = make_file();
        let mut first = make_read_request(file.clone(), Cache::Disabled);
        let mut second = make_read_request(file.clone(), Cache::Disabled);

        // Requests queued before the shared downgrade must each requeue without the hint.
        assert_eq!(
            first.cache.rw_flag(&file.dont_cache_supported),
            libc::RWF_DONTCACHE
        );
        assert_eq!(
            second.cache.rw_flag(&file.dont_cache_supported),
            libc::RWF_DONTCACHE
        );
        assert!(first.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert!(second.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert!(!file.dont_cache_supported.load(Ordering::Relaxed));
        assert_eq!(first.cache.rw_flag(&file.dont_cache_supported), 0);
        assert_eq!(second.cache.rw_flag(&file.dont_cache_supported), 0);
    }

    /// A direct read covers the aligned superset of its range with an exact-size aligned buffer,
    /// and its first SQE reads that superset through the direct descriptor.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_direct_read_covers_the_aligned_superset() {
        let (file, fd) = make_direct_file();

        // The superset of each (offset, len), as (offset, skip, length). The last ends at the
        // largest aligned file offset.
        let top = (1u64 << 63) - 2 * DIRECT_ALIGN as u64;
        for ((offset, len), (aligned_offset, skip, aligned_len)) in [
            ((4096, 4096), (4096, 0, 4096)),
            ((4103, 10), (4096, 7, 4096)),
            ((8189, 6), (4096, 4093, 8192)),
            ((8192, 1), (8192, 0, 4096)),
            ((8, 4096), (0, 8, 8192)),
            ((top + 10, 4086), (top, 10, 4096)),
        ] {
            // The request starts at the superset, in an exact-size aligned buffer, and records
            // where the range lies in it.
            let mut read = ReadAtRequest::direct(file.clone(), fd, offset, len).unwrap();
            assert_eq!((read.offset, read.read), (aligned_offset, 0));
            assert_eq!(
                (read.buf.len(), read.buf.capacity()),
                (aligned_len, aligned_len)
            );
            let base = read.buf.as_mut_ptr() as u64;
            assert!(base.is_multiple_of(DIRECT_ALIGN as u64));
            assert!(matches!(read.cache, Cache::Disabled));
            let direct = read.direct.unwrap();
            assert_eq!((direct.fd, direct.skip, direct.len), (fd, skip, len));

            // Its first SQE reads the whole superset through the direct descriptor, without RWF
            // flags even though the open supports RWF_DONTCACHE.
            assert_eq!(
                read_fields(&read.build_sqe()),
                (
                    SqueueEntry::READ,
                    fd,
                    aligned_offset,
                    base,
                    aligned_len as u32,
                    0
                )
            );
        }

        // `direct` returns `None` for an empty range, a superset whose length or end overflows,
        // and a superset that crosses the largest file offset while the range does not.
        for (offset, len) in [
            (0, 0),
            (4095, usize::MAX - 4094),
            (0, usize::MAX - 100),
            (u64::MAX - 1, 1),
            (top + DIRECT_ALIGN as u64, 1),
        ] {
            assert!(
                ReadAtRequest::direct(file.clone(), fd, offset, len).is_none(),
                "{offset} {len}"
            );
        }
    }

    /// A superset one blob page longer than a chunk is read in two chunks, without a fallback,
    /// under the kernel's cap on one read for every page size.
    #[test]
    fn test_direct_chunks_progress_under_every_page_cap() {
        // Every chunk is aligned, and its length fits in a CQE result.
        assert_eq!(DIRECT_CHUNK % DIRECT_ALIGN, 0);
        assert!(DIRECT_CHUNK <= i32::MAX as usize);

        // The kernel caps one read at i32::MAX rounded down to its page size, for 4, 16 and 64 KiB
        // pages. The superset's buffer stays demand-paged because simulated completions write
        // nothing.
        let (file, fd) = make_direct_file();
        for page in [4096usize, 16 << 10, 64 << 10] {
            let kernel_cap = i32::MAX as usize & !(page - 1);
            for skip in [0, 100] {
                let len = DIRECT_CHUNK + 1 - skip;
                let mut read = ReadAtRequest::direct(file.clone(), fd, skip as u64, len).unwrap();
                assert_eq!(read.buf.len(), DIRECT_CHUNK + DIRECT_ALIGN);

                let mut chunks = 0;
                loop {
                    // Each SQE submits an aligned chunk at the cursor.
                    let (_, _, offset, _, submitted, _) = read_fields(&read.build_sqe());
                    let submitted = submitted as usize;
                    assert_eq!(offset, read.read as u64);
                    assert!(submitted > 0 && submitted <= DIRECT_CHUNK);
                    assert!(submitted.is_multiple_of(DIRECT_ALIGN));
                    chunks += 1;

                    // The kernel reports at most its cap. Every count it reports is aligned, so the
                    // read continues until it covers the range.
                    let result = i32::try_from(submitted.min(kernel_cap)).unwrap();
                    match read.on_cqe(ACTIVE, result) {
                        None => assert!(read.read.is_multiple_of(DIRECT_ALIGN)),
                        Some(result) => {
                            assert!(result.is_ok());
                            break;
                        }
                    }
                }

                // Two chunks covered the range, and the buffer is narrowed to it.
                assert_eq!(chunks, 2);
                assert_eq!(read.buf.len(), len);
            }
        }
    }

    /// Each sequence of kernel completions ends its direct read with the expected outcome and
    /// exposes exactly the reported bytes of the range. Every SQE uses the descriptor of the read's
    /// current phase.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_direct_read_completion_sequences() {
        /// How a sequence of completions ended.
        #[derive(Debug, PartialEq)]
        enum Served {
            /// Served by direct reads.
            Direct,
            /// Served by a buffered read after a fallback.
            Buffered,
            /// Failed with `Error::ReadFailed` under a cancellation request.
            Failed,
            /// Failed with the kernel's error code.
            Kernel(i32),
            /// Timed out under a cancellation request, without output.
            TimedOut,
            /// Still needs another completion.
            Pending,
        }

        /// Byte at physical offset `offset` of the simulated file.
        const fn byte(offset: u64) -> u8 {
            (offset % 251) as u8
        }

        /// Simulate the kernel completing the first `n` bytes of the next read SQE of `read`.
        fn kernel_read(read: &mut ReadAtRequest, n: usize) {
            let (_, fd, offset, address, len, flags) = read_fields(&read.build_sqe());

            // A direct read goes through the direct descriptor without RWF flags, and its
            // fallback through the open's file with the RWF_DONTCACHE hint.
            let phase = match read.direct {
                Some(direct) => (direct.fd, 0),
                None => (read.file.as_raw_fd(), libc::RWF_DONTCACHE),
            };
            assert_eq!((fd, flags), phase);

            // The SQE targets the unread part of the buffer, and the kernel writes its first `n`
            // bytes there.
            let base = read.buf.as_mut_ptr();
            assert_eq!(address, base as u64 + read.read as u64);
            assert!(n <= len as usize);
            for i in 0..n {
                // SAFETY: The SQE's destination is `read.read` bytes into the buffer and holds
                // `len >= n` bytes.
                unsafe { base.add(read.read + i).write(byte(offset + i as u64)) };
            }
        }

        /// Apply `completions` to a direct read of the `len` bytes at physical `offset`, and
        /// return the outcome with the bytes it exposes. Each positive count writes that many
        /// bytes, a `seed` fills the buffer before the first completion, and completions from
        /// index `cancel_from` on arrive under a cancellation request.
        fn serve(
            offset: u64,
            len: usize,
            seed: Option<u8>,
            completions: &[i32],
            cancel_from: usize,
        ) -> (Served, Option<Vec<u8>>) {
            let (file, fd) = make_direct_file();
            let mut read = ReadAtRequest::direct(file.clone(), fd, offset, len).unwrap();
            if let Some(seed) = seed {
                // SAFETY: The buffer holds `buf.len()` bytes.
                unsafe { std::ptr::write_bytes(read.buf.as_mut_ptr(), seed, read.buf.len()) };
            }

            for (index, &result) in completions.iter().enumerate() {
                if result > 0 {
                    kernel_read(&mut read, result as usize);
                }
                let cancelling = index >= cancel_from;
                let state = if cancelling {
                    WaiterState::CancelRequested
                } else {
                    ACTIVE
                };

                // No direct completion changes the open's RWF_DONTCACHE support.
                let outcome = read.on_cqe(state, result);
                assert!(file.dont_cache_supported.load(Ordering::Relaxed));

                match outcome {
                    Some(Ok(())) => {
                        // The bytes around the range stay unreachable through every conversion.
                        let buf = read.buf.freeze().try_into_mut().unwrap();
                        assert_eq!(buf.len(), len);
                        return (Served::Direct, Some(buf.as_ref().to_vec()));
                    }
                    // A failed read returns its buffer empty.
                    Some(Err(error)) => {
                        let served = match &error {
                            Error::ReadFailed => Served::Failed,
                            Error::Io(error) => Served::Kernel(error.raw_os_error().unwrap()),
                            error => panic!("unexpected direct read error: {error:?}"),
                        };
                        let (output, _) = Request::ReadAt(read).complete(Err(error));
                        let RequestOutput::ReadAt(Err((buf, _))) = output else {
                            panic!("a failed read must return its buffer");
                        };
                        assert_eq!(buf.len(), 0);
                        return (served, None);
                    }
                    // Under a cancellation request, a read that needs another SQE times out without
                    // output, whether or not it fell back.
                    None if cancelling => return (Served::TimedOut, None),
                    // A fallback reads the whole range again into the narrowed buffer.
                    None if read.direct.is_none() => {
                        assert_eq!((read.offset, read.read, read.buf.len()), (offset, 0, len));
                        kernel_read(&mut read, len);
                        let result = i32::try_from(len).unwrap();
                        assert!(matches!(read.on_cqe(ACTIVE, result), Some(Ok(()))));
                        return (Served::Buffered, Some(read.buf.as_ref().to_vec()));
                    }
                    // A retry or aligned progress keeps the read direct.
                    None => assert!(read.read.is_multiple_of(DIRECT_ALIGN)),
                }
            }

            (Served::Pending, None)
        }

        const NEVER: usize = usize::MAX;
        let page = DIRECT_ALIGN as i32;
        let long = 3 * DIRECT_ALIGN - 200;

        // (offset, len, completions, index of the first completion under a cancellation
        // request, outcome)
        let cases: &[(u64, usize, &[i32], usize, Served)] = &[
            // One covering read, aligned or not.
            (0, DIRECT_ALIGN, &[page], NEVER, Served::Direct),
            (4196, 50, &[page], NEVER, Served::Direct),
            (4093, 6, &[2 * page], NEVER, Served::Direct),
            // A short read at the end of the file that still covers the range, and one that
            // ends a byte short of it.
            (8192 + 10, 100, &[200], NEVER, Served::Direct),
            (8192 + 10, 100, &[110], NEVER, Served::Direct),
            (8192 + 10, 100, &[109], NEVER, Served::Buffered),
            // Retries and aligned progress, then a covering read or one that ends a byte short of
            // the range.
            (
                100,
                long,
                &[-libc::EAGAIN, page, -libc::EINTR, 2 * page],
                NEVER,
                Served::Direct,
            ),
            (100, long, &[page, page, page - 100], NEVER, Served::Direct),
            (
                100,
                long,
                &[page, page, page - 101],
                NEVER,
                Served::Buffered,
            ),
            // Fallbacks, with or without a direct prefix, after an empty or unaligned short read or
            // any error except a cancellation.
            (100, long, &[page, 10], NEVER, Served::Buffered),
            (100, long, &[page, 0], NEVER, Served::Buffered),
            (
                100,
                long,
                &[page, -libc::EOPNOTSUPP],
                NEVER,
                Served::Buffered,
            ),
            (7, 10, &[-libc::EINVAL], NEVER, Served::Buffered),
            (7, 10, &[-libc::EOPNOTSUPP], NEVER, Served::Buffered),
            (7, 10, &[-libc::EFAULT], NEVER, Served::Buffered),
            (7, 10, &[-libc::ENOMEM], NEVER, Served::Buffered),
            (4096, 4096, &[-libc::EIO], NEVER, Served::Buffered),
            // An unsolicited kernel cancellation fails the read with its code, and an unfinished
            // read exposes nothing.
            (
                7,
                10,
                &[-libc::ECANCELED],
                NEVER,
                Served::Kernel(libc::ECANCELED),
            ),
            (100, long, &[page, -libc::EAGAIN], NEVER, Served::Pending),
            // Under a cancellation request, a covering completion still exposes exactly the
            // reported bytes, including after an aligned prefix read before the request.
            (4196, 50, &[page], 0, Served::Direct),
            (8192 + 10, 100, &[110], 0, Served::Direct),
            (100, long, &[page, 2 * page], 1, Served::Direct),
            (100, long, &[page, page, page - 100], 2, Served::Direct),
            // Anything else under a cancellation request ends the read without output: a retry,
            // aligned progress, an empty or unaligned short read, or an error.
            (7, 10, &[-libc::EAGAIN], 0, Served::TimedOut),
            (100, long, &[page], 0, Served::TimedOut),
            (100, long, &[page, page - 1], 1, Served::TimedOut),
            (100, long, &[page, page, page - 101], 2, Served::TimedOut),
            (8192 + 10, 100, &[109], 0, Served::TimedOut),
            (100, long, &[page, 0], 1, Served::TimedOut),
            (100, long, &[page, -libc::EAGAIN], 1, Served::TimedOut),
            (7, 10, &[-libc::EINVAL], 0, Served::TimedOut),
            (7, 10, &[-libc::ECANCELED], 0, Served::Failed),
        ];

        // Fresh buffers let Miri catch a read of an unwritten byte, and seeded buffers let the
        // comparison catch a stale one. Bytes are checked before the outcome, so even an unexpected
        // success meets both checks.
        for seed in [None, Some(0xEE), Some(0x00)] {
            for (offset, len, completions, cancel_from, outcome) in cases {
                let (served, bytes) = serve(*offset, *len, seed, completions, *cancel_from);
                if let Some(bytes) = bytes {
                    let expected: Vec<u8> = (*offset..*offset + *len as u64).map(byte).collect();
                    assert_eq!(bytes, expected, "{offset} {len} {completions:?} {seed:?}");
                }
                assert_eq!(
                    &served, outcome,
                    "{offset} {len} {completions:?} {cancel_from}"
                );
            }
        }

        // A completion longer than its submission panics, both for the first chunk and after
        // aligned progress.
        let (file, fd) = make_direct_file();
        for (prefix, result) in [(0, 8193), (4096, 4097)] {
            let mut read = make_direct_request(file.clone(), fd);
            if prefix > 0 {
                assert!(read.on_cqe(ACTIVE, prefix).is_none());
            }
            let overflow = catch_unwind(AssertUnwindSafe(|| read.on_cqe(ACTIVE, result)));
            assert!(overflow.is_err());
        }
    }

    /// A fallback rereads the whole range as a buffered read with the hint, and keeps its own
    /// progress when a buffered rejection of the hint clears the open's RWF_DONTCACHE support.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_direct_fallback_rereads_the_range_and_keeps_buffered_progress() {
        let (file, fd) = make_direct_file();
        let buffered_fd = file.as_raw_fd();
        let mut read = make_direct_request(file.clone(), fd);
        let base = read.buf.as_mut_ptr() as u64;

        // A direct prefix, then a rejected direct read, switches to a buffered read of the
        // whole range with the hint.
        assert!(read.on_cqe(ACTIVE, 4096).is_none());
        assert!(read.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert_eq!(
            read_fields(&read.build_sqe()),
            (
                SqueueEntry::READ,
                buffered_fd,
                4196,
                base + 100,
                4096,
                libc::RWF_DONTCACHE
            )
        );

        // After a buffered prefix, a buffered rejection of the hint clears the open's support, and
        // the retry continues from the prefix without the hint.
        assert!(read.on_cqe(ACTIVE, 3).is_none());
        assert_eq!(read_fields(&read.build_sqe()).2, 4199);
        assert!(read.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert!(!file.dont_cache_supported.load(Ordering::Relaxed));
        assert_eq!(read.read, 3);
        assert_eq!(
            read_fields(&read.build_sqe()),
            (SqueueEntry::READ, buffered_fd, 4199, base + 103, 4093, 0)
        );

        // The rest of the range completes the read in the narrowed buffer.
        assert!(matches!(read.on_cqe(ACTIVE, 4093), Some(Ok(()))));
        assert_eq!(read.buf.len(), 4096);
    }

    #[test]
    fn test_large_single_write_preserves_progress_and_durability() {
        // Keep one demand-paged zero allocation across the durability variants.
        // Simulated CQEs advance cursors without reading the large payload.
        let len = u32::MAX as usize + 1;
        let buf = IoBuf::from(vec![0; len]);
        for state in [WriteAtState::Writing, WriteAtState::WritingBeforeSync] {
            let durable = state == WriteAtState::WritingBeforeSync;
            let mut write = WriteAtRequest::new(
                make_file(),
                17,
                IoBufs::from(buf.clone()).into(),
                state,
                Cache::Enabled,
            );

            // Each write submits at most i32::MAX bytes, then advances to the
            // remaining suffix.
            for _ in 0..2 {
                let sqe = write.build_sqe();
                assert_eq!(
                    (sqe.opcode(), sqe.len()),
                    (SqueueEntry::WRITE, i32::MAX as u32)
                );
                assert!(write.on_cqe(ACTIVE, i32::MAX).is_none());
            }

            assert_eq!(write.write.remaining_len(), 2);
            let sqe = write.build_sqe();
            assert_eq!((sqe.opcode(), sqe.len()), (SqueueEntry::WRITE, 2));
            let mut result = write.on_cqe(ACTIVE, 2);
            assert_eq!(write.offset, 17 + len as u64);
            assert!(write.write.is_complete());

            if durable {
                assert!(result.is_none());
                assert_eq!(write.build_sqe().opcode(), SqueueEntry::FSYNC);
                result = write.on_cqe(ACTIVE, 0);
            }

            assert!(matches!(result, Some(Ok(()))));
        }
    }

    #[test]
    fn test_active_write_at_paths() {
        let mut write = make_write_request(make_file(), Cache::Enabled);
        assert_eq!(read_fields(&write.build_sqe()).5, 0);
        let mut request = Request::WriteAt(write);
        assert!(request.on_cqe(ACTIVE, -libc::EAGAIN).is_none());

        // Single-buffer writes preserve their completed prefix across retries.
        assert!(request.on_cqe(ACTIVE, 2).is_none());
        assert!(matches!(
            complete(request, ACTIVE, 3),
            RequestOutput::WriteAt(Ok(()))
        ));

        // The same completion path handles progress spanning several chunks.
        let mut write = make_write_request(make_file(), Cache::Enabled);
        let mut bufs = IoBufs::from(IoBuf::from(b"abc"));
        bufs.append(IoBuf::from(b"de"));
        write.write = bufs.into();
        let mut request = Request::WriteAt(write);
        assert!(request.on_cqe(ACTIVE, 4).is_none());
        assert!(matches!(
            complete(request, ACTIVE, 1),
            RequestOutput::WriteAt(Ok(()))
        ));

        // A write without progress or a requested cancellation fails without an error code.
        for (state, result) in [
            (ACTIVE, 0),
            (WaiterState::CancelRequested, -libc::ECANCELED),
        ] {
            let request = Request::WriteAt(make_write_request(make_file(), Cache::Enabled));
            assert!(matches!(
                complete(request, state, result),
                RequestOutput::WriteAt(Err(Error::WriteFailed))
            ));
        }

        // A plain write keeps the kernel error code, including an unsolicited cancellation,
        // and records no durability failure.
        for code in [libc::EIO, libc::ENOSPC, libc::EBADF, libc::ECANCELED] {
            let write = make_write_request(make_file(), Cache::Enabled);
            let file = write.file.clone();
            let RequestOutput::WriteAt(Err(Error::Io(error))) =
                complete(Request::WriteAt(write), ACTIVE, -code)
            else {
                panic!("expected write I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));
            assert!(file.tracker.failure().is_none());
        }

        // A durable write that fails before its sync returns the kernel's error and poisons the
        // open under the name later durability requests report.
        let mut write = make_write_request(make_file(), Cache::Enabled);
        write.state = WriteAtState::WritingBeforeSync;
        let file = write.file.clone();
        assert!(matches!(
            complete(Request::WriteAt(write), ACTIVE, -libc::EIO),
            RequestOutput::WriteAt(Err(Error::Io(error)))
                if error.raw_os_error() == Some(libc::EIO)
        ));
        assert!(file.tracker.is_dirty());
        assert!(matches!(
            file.tracker.failure(),
            Some(Error::BlobSyncFailed(_, _, error)) if error.raw_os_error() == Some(libc::EIO)
        ));

        // Without a kernel error, it also dirties and poisons the open.
        for (state, result) in [
            (ACTIVE, 0),
            (WaiterState::CancelRequested, -libc::ECANCELED),
        ] {
            let mut write = make_write_request(make_file(), Cache::Enabled);
            write.state = WriteAtState::WritingBeforeSync;
            let file = write.file.clone();
            assert!(matches!(
                complete(Request::WriteAt(write), state, result),
                RequestOutput::WriteAt(Err(Error::WriteFailed))
            ));
            assert!(file.tracker.is_dirty());
            assert!(matches!(file.tracker.failure(), Some(Error::WriteFailed)));
        }

        // A failed sync retains the kernel errno and poisons the open.
        for code in [libc::EINVAL, libc::ECANCELED] {
            let mut write = make_write_request(make_file(), Cache::Enabled);
            write.state = WriteAtState::Syncing;
            let file = write.file.clone();
            assert!(matches!(
                complete(Request::WriteAt(write), ACTIVE, -code),
                RequestOutput::WriteAt(Err(Error::BlobSyncFailed(_, _, error)))
                    if error.raw_os_error() == Some(code)
            ));
            assert!(file.tracker.is_dirty());
            assert!(matches!(
                file.tracker.failure(),
                Some(Error::BlobSyncFailed(_, _, error))
                    if error.raw_os_error() == Some(code)
            ));
        }
    }

    #[test]
    fn test_uncached_durable_write_retries_without_hint_when_unsupported() {
        let mut request = WriteAtRequest::new(
            make_file(),
            0,
            IoBufs::from(IoBuf::from(b"hello")).into(),
            WriteAtState::WritingBeforeSync,
            Cache::Disabled,
        );

        assert_eq!(read_fields(&request.build_sqe()).5, libc::RWF_DONTCACHE);
        assert!(request.on_cqe(ACTIVE, -libc::EOPNOTSUPP).is_none());
        assert!(!request.file.dont_cache_supported.load(Ordering::Relaxed));
        request.cache = Cache::Disabled;
        assert_eq!(read_fields(&request.build_sqe()).5, 0);
        assert!(
            !request
                .cache
                .fallback(&request.file.dont_cache_supported, -libc::EOPNOTSUPP)
        );
    }

    #[test]
    fn test_active_sync_paths() {
        let mut request = Request::Sync(SyncRequest::new(make_file()));
        assert!(request.on_cqe(ACTIVE, -libc::EINTR).is_none());

        // A failed sync reports the kernel's error as `BlobSyncFailed`, including unsolicited
        // ECANCELED.
        for code in [libc::ECANCELED, libc::EIO] {
            let request = Request::Sync(SyncRequest::new(make_file()));
            let RequestOutput::Sync(Err(Error::BlobSyncFailed(_, _, error))) =
                complete(request, ACTIVE, -code)
            else {
                panic!("expected sync I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));
        }

        for result in [0, 1] {
            let request = Request::Sync(SyncRequest::new(make_file()));
            assert!(matches!(
                complete(request, ACTIVE, result),
                RequestOutput::Sync(Ok(()))
            ));
        }
    }

    #[test]
    fn test_active_resize_paths() {
        let mut request = Request::Resize(ResizeRequest::new(make_file(), 0));
        assert!(request.on_cqe(ACTIVE, -libc::EINTR).is_none());

        // A resize exposes the kernel error code, including unsolicited ECANCELED.
        for code in [libc::ECANCELED, libc::EIO] {
            let file = make_file();
            file.tracker.write();
            let request = Request::Resize(ResizeRequest::new(file.clone(), 0));
            let RequestOutput::Resize(Err(Error::Io(error))) = complete(request, ACTIVE, -code)
            else {
                panic!("expected resize I/O error");
            };
            assert_eq!(error.raw_os_error(), Some(code));

            // The failure is settled at completion: the mutation stays uncovered, and the open
            // is not poisoned.
            assert!(file.tracker.is_dirty());
            assert_eq!(file.tracker.begin_sync(), 0);
            assert!(file.tracker.failure().is_none());
        }

        // Success settles the mutation at completion without poisoning.
        let file = make_file();
        file.tracker.write();
        assert_eq!(file.tracker.begin_sync(), 0);
        let request = Request::Resize(ResizeRequest::new(file.clone(), 0));
        assert!(matches!(
            complete(request, ACTIVE, 0),
            RequestOutput::Resize(Ok(()))
        ));
        assert_eq!(file.tracker.begin_sync(), 1);
        assert!(file.tracker.failure().is_none());
    }

    #[test]
    fn test_sync_completion_credits_only_its_successful_barrier() {
        for write in [false, true] {
            for success in [false, true] {
                for later_write in [false, true] {
                    let file = make_file();
                    file.tracker.write();
                    file.tracker.complete();

                    // A durable write reaches its data sync after its last write.
                    let mut request = if write {
                        Request::WriteAt(WriteAtRequest::new(
                            file.clone(),
                            0,
                            IoBufs::from(IoBuf::from(b"hello")).into(),
                            WriteAtState::WritingBeforeSync,
                            Cache::Enabled,
                        ))
                    } else {
                        Request::Sync(SyncRequest::new(file.clone()))
                    };
                    if write {
                        assert!(request.on_cqe(ACTIVE, 5).is_none());
                    }

                    // A write completing during the barrier stays dirty.
                    if later_write {
                        file.tracker.write();
                        file.tracker.complete();
                    }
                    let result = if success { Ok(()) } else { Err(Error::Timeout) };
                    let (_, retired) = request.complete(result);
                    drop(retired);
                    assert_eq!(file.tracker.is_dirty(), !success || later_write);
                }
            }
        }
    }

    #[test]
    fn test_durability_completion_retains_failure() {
        for write in [false, true] {
            for failure_first in [false, true] {
                let file = make_file();
                file.tracker.write();
                file.tracker.complete();
                let mut failed = Request::Sync(SyncRequest::new(file.clone()));
                let mut successful = if write {
                    Request::WriteAt(WriteAtRequest::new(
                        file.clone(),
                        0,
                        IoBufs::from(IoBuf::from(b"hello")).into(),
                        WriteAtState::WritingBeforeSync,
                        Cache::Enabled,
                    ))
                } else {
                    Request::Sync(SyncRequest::new(file.clone()))
                };
                if write {
                    assert!(successful.on_cqe(ACTIVE, 5).is_none());
                }

                // Exercise terminal accounting directly, independently of driver admission.
                // Discarding the output cannot discard a retained durability failure.
                let finish_failure = || {
                    let result = failed.on_cqe(ACTIVE, -libc::EIO).unwrap();
                    let (output, retired) = failed.complete(result);
                    assert!(matches!(
                        output,
                        RequestOutput::Sync(Err(Error::BlobSyncFailed(..)))
                    ));
                    assert!(matches!(
                        file.tracker.failure(),
                        Some(Error::BlobSyncFailed(_, _, error))
                            if error.raw_os_error() == Some(libc::EIO)
                    ));
                    drop(retired);
                };
                let finish_success = || {
                    let result = successful.on_cqe(ACTIVE, 0).unwrap();
                    let (output, retired) = successful.complete(result);
                    let result = match output {
                        RequestOutput::Sync(result) | RequestOutput::WriteAt(result) => result,
                        _ => unreachable!(),
                    };
                    if failure_first {
                        assert!(
                            matches!(&result, Err(Error::BlobSyncFailed(_, _, error))
                                if error.raw_os_error() == Some(libc::EIO)),
                            "acknowledged after a retained failure: {result:?}"
                        );
                        assert!(file.tracker.is_dirty());
                    } else {
                        result.unwrap();

                        // The whole-file sync credits the write completed before the request.
                        assert!(!file.tracker.is_dirty());
                    }
                    drop(retired);
                };
                if failure_first {
                    finish_failure();
                    finish_success();
                } else {
                    finish_success();
                    finish_failure();
                }
            }
        }
    }

    #[test]
    fn test_complete_preserves_status_and_read_buffers() {
        // Completion can run without any CQE, for example for queued cancellation.
        // It packages the supplied status without changing its error variant.
        let request = Request::Send(make_send_request());
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(output, RequestOutput::Send(Err(Error::Timeout))));
        drop(retired);

        // Both read variants return the original destination even on failure.
        let mut recv = make_recv_request(true);
        let pointer = recv.buf.as_mut_ptr();
        let (output, retired) = Request::Recv(recv).complete(Err(Error::Timeout));
        let RequestOutput::Recv(Err((mut buf, Error::Timeout))) = output else {
            panic!("expected recv timeout and buffer");
        };
        assert_eq!(buf.as_mut_ptr(), pointer);
        drop(retired);

        // A failed positioned read also empties the buffer it returns, keeping its allocation.
        let mut read = make_read_request(make_file(), Cache::Enabled);
        let pointer = read.buf.as_mut_ptr();
        let capacity = read.buf.capacity();
        let (output, retired) = Request::ReadAt(read).complete(Err(Error::Timeout));
        let RequestOutput::ReadAt(Err((mut buf, Error::Timeout))) = output else {
            panic!("expected read timeout and buffer");
        };
        assert_eq!(buf.as_mut_ptr(), pointer);
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.capacity(), capacity);
        drop(retired);

        let request = Request::WriteAt(make_write_request(make_file(), Cache::Enabled));
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(
            output,
            RequestOutput::WriteAt(Err(Error::Timeout))
        ));
        drop(retired);

        let request = Request::Sync(SyncRequest::new(make_file()));
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(output, RequestOutput::Sync(Err(Error::Timeout))));
        drop(retired);

        let request = Request::Resize(ResizeRequest::new(make_file(), 0));
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(output, RequestOutput::Resize(Err(Error::Timeout))));
        drop(retired);

        let request = Request::Connect(make_connect_request("127.0.0.1:1234"));
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(
            output,
            RequestOutput::Connect(Err(Error::Timeout))
        ));
        drop(retired);

        let request = Request::Poll(make_poll_request());
        let (output, retired) = request.complete(Err(Error::Timeout));
        assert!(matches!(output, RequestOutput::Poll(Err(Error::Timeout))));
        drop(retired);
    }
}
