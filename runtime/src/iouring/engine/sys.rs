//! The io_uring kernel interface of a worker's driver.
//!
//! This is not a general io_uring binding. It offers exactly what one
//! [`Driver`](super::driver::Driver) needs: a ring with one fixed
//! configuration, a submission queue writer, a completion queue reader, three
//! ways to enter the kernel, a synchronous cancel, and an [`SqueueEntry`]
//! encoder for each operation the runtime submits. Every pool, dedicated, and
//! blocking worker creates one [`IoUring`] in its driver on its own thread, and
//! no other thread touches it. The driver decides what to submit and when to
//! enter. This module owns the ring memory, the kernel ABI, and the
//! `io_uring_enter` and `io_uring_register` calls.
//!
//! # Configuration
//!
//! [`IoUring::new`] sets up every ring the same way, and the rest of the
//! module is built around these choices:
//!
//! - SINGLE_ISSUER: only the creating thread may submit to the ring or
//!   register resources on it, and the kernel fails other threads with
//!   `EEXIST`. With DEFER_TASKRUN, waits are restricted to that thread too.
//! - Registered ring descriptor: every enter names the ring by its slot in the
//!   calling thread's ring table, which saves a descriptor lookup per enter.
//!   The table holds 16 rings and is shared with every other io_uring user on
//!   the thread, so setup fails with [`io::ErrorKind::ResourceBusy`] when it is
//!   full. The slot names this ring only on the creating thread, which binds
//!   the ring to it (see [Ownership](#ownership)).
//! - DEFER_TASKRUN: a request that does not finish during its own submission
//!   posts its completion through deferred task work, which the owner drives
//!   by entering with GETEVENTS. The owner must keep doing so while it waits
//!   for requests in flight, which two of the three enters do.
//! - NO_SQARRAY and SQ_REWIND: the kernel fetches SQEs straight from the SQE
//!   array, from the first slot on every enter, and neither reads the SQ tail
//!   nor writes the SQ head (see [Submission](#submission)).
//! - The default CQ size: the kernel rounds the SQ size up to a power of two
//!   and doubles it for the CQ. Requests in flight can outnumber the CQ slots,
//!   so completions that do not fit wait in the kernel's overflow backlog.
//!   Every enter with GETEVENTS moves as much of it as fits into the CQ, and
//!   [`IoUring::submit`] asks for events while the backlog exists.
//! - FEAT_SINGLE_MMAP is required: one mapping covers both shared rings and a
//!   second maps the SQE array, both with MAP_POPULATE, as liburing maps them.
//!   Setup checks that every ring word and array it uses lies inside its
//!   mapping and is aligned, and that each queue's size agrees with its mask
//!   and entry count.
//!
//! # Usage
//!
//! 1. Stage SQEs through [`IoUring::submission`], checking
//!    [`SubmissionQueue::is_full`] first. [`SubmissionQueue::push`] is unsafe
//!    because the kernel uses what an entry refers to after the call:
//!    descriptors and memory must stay valid, at stable addresses, and free of
//!    conflicting access until the kernel is done, which the operation's final
//!    completion normally shows.
//! 2. Enter with one of three calls. Each first offers every staged SQE and
//!    returns how many the kernel consumed.
//!    - [`IoUring::submit`] only submits, unless the kernel holds an overflow
//!      backlog, when it also asks for events as the next call does.
//!    - [`IoUring::submit_and_get_events`] also runs a batch of deferred task
//!      work without waiting, so a busy worker keeps completions flowing.
//!    - [`IoUring::submit_and_wait`] also waits until the CQ holds a
//!      completion, bounded by an optional timeout passed in the enter's
//!      extended argument instead of a timeout SQE. A parking worker uses it,
//!      with the ring futex wait from `SqueueEntry::futex_wait` queued so a
//!      notification ends the park through the same CQ.
//!
//!    A short count means the kernel stopped early, for example after an SQE
//!    it rejected, which it counts as consumed and completes with an error,
//!    and then skipped GETEVENTS. A positive count also hides a failed or
//!    timed-out wait, so `Ok` promises neither an empty SQ nor a posted
//!    completion.
//! 3. Reap through [`IoUring::completion`], a [`CompletionQueue`] view that
//!    yields each posted [`CqueueEntry`] by value and returns the yielded
//!    slots to the kernel when it drops.
//! 4. Check [`IoUring::has_dropped_completions`] after every enter. A dropped
//!    completion is one the kernel could not even queue in the backlog, so its
//!    request will never complete. An enter reports a drop with `EBADR` only
//!    when it submits nothing and then has to wait, and only once, so the
//!    kernel's mapped count of drops is the only dependable signal.
//!
//! [`IoUring::register_sync_cancel`] cancels one request by `user_data`
//! through a register call instead of an SQE. The driver's drop uses it to
//! remove a ring futex wait that may still be queued.
//!
//! # Entries
//!
//! [`SqueueEntry`] mirrors the 64-byte `struct io_uring_sqe` and
//! [`CqueueEntry`] the 16-byte `struct io_uring_cqe`. There is one encoder per
//! operation the runtime submits and no generic builder. Each starts from an
//! all-zero entry and sets only the fields its opcode reads, and the flags stay
//! zero unless [`SqueueEntry::with_flags`] sets [`SqueueFlags::SKIP_SUCCESS`],
//! the only flag offered. The encoders also carry the kernel limits the runtime
//! relies on: read, write, send, and receive lengths are capped at `i32::MAX`,
//! which the caller sees as a short transfer, and
//! [`SqueueEntry::send_vectored`] is a socket write with `RWF_NOSIGNAL`, so a
//! write to a closed peer does not raise `SIGPIPE`, as the kernel already
//! ensures for every send. Encoding stores pointers as addresses, dereferences
//! nothing, and performs no I/O.
//!
//! # Submission
//!
//! A push writes a whole SQE into the slot after those already staged from the
//! first slot. Each enter asks the kernel to submit exactly the staged SQEs,
//! which it fetches in slot order from the first slot during the call. For
//! this ring (no SQPOLL, no SQ resize, and one submitter), the kernel reads
//! SQEs only inside the owner's enter, after the SQE writes that precede the
//! call on the same thread, so a push needs no fence and no shared index. The
//! SQ flags are the only shared SQ word the writer reads. An enter returns the
//! number of SQEs it fetched when that is positive, and a negative result
//! consumes none. After a short submission, the writer moves the unconsumed
//! SQEs to the first slots, in order, so the next enter offers them first,
//! ahead of later pushes.
//!
//! # Memory Access
//!
//! Shared ring words are accessed only through atomics. SQE slots are written
//! whole through raw pointers and CQEs are copied out by value, so no
//! reference to a kernel-owned entry is ever formed. The CQ reader takes one
//! acquire load of the CQ tail per view and consumes each CQE as it yields
//! it. If any CQEs were consumed since the head was last returned to the
//! kernel, the view returns exactly their slots with one release store of
//! the head when it drops. The queue views borrow the ring, so safe code
//! cannot keep one past the mappings it points into.
//!
//! # Ownership
//!
//! A ring and its registered slot belong to the thread that creates them, so
//! [`IoUring`] is neither `Send` nor `Sync` and drops on that thread, the only
//! one that can release the slot. Dropping it tries to release the slot, then
//! unmaps the mappings, then closes the descriptor. It does not wait for
//! requests in flight, so the owner first retires every request whose memory
//! the kernel may still access. The descriptor is `O_CLOEXEC`, so `exec` drops
//! the ring. A child that forks and keeps running shares the ring memory with
//! its parent. It cannot enter the ring or register on it, since the registered
//! slot does not carry over and SINGLE_ISSUER rejects any other task. It must
//! still not touch the queues: reaping a completion view would move the
//! parent's CQ head, which loses those completions, and pushing would overwrite
//! SQEs the parent has staged. The rings are not marked `MADV_DONTFORK`, which
//! liburing also leaves opt-in.
//!
//! # Scope
//!
//! SQPOLL, IOPOLL, multishot requests, fixed files, registered and provided
//! buffers, linked SQEs, and larger SQEs or CQEs are deliberately absent, and
//! the rules above rely on several of those absences. SQ_REWIND needs Linux
//! 7.0 or newer.

use std::{
    ffi::{c_long, c_void},
    io,
    marker::PhantomData,
    mem,
    ops::BitOrAssign,
    os::fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd},
    ptr::{self, NonNull},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

/// Makes the kernel accept submissions and register calls only from the
/// thread that created the ring.
const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
/// Defers completion task work to the owner, which runs it by entering with
/// GETEVENTS.
const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;
/// Indexes SQEs directly by the SQ head instead of through an index array.
const IORING_SETUP_NO_SQARRAY: u32 = 1 << 16;
/// Starts every submission at the first SQE slot, so submission neither reads
/// the SQ tail nor writes the SQ head. Requires NO_SQARRAY and Linux 7.0.
const IORING_SETUP_SQ_REWIND: u32 = 1 << 20;

/// One mapping at the SQ ring offset covers both rings. Every kernel that
/// accepts SQ_REWIND reports it.
const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;

/// Mapping offset of the shared rings.
const IORING_OFF_SQ_RING: libc::off_t = 0;
/// Mapping offset of the SQE array.
const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

/// SQ flag set while the kernel holds completions that did not fit in the CQ.
const IORING_SQ_CQ_OVERFLOW: u32 = 1 << 1;

/// Fsync flag that syncs data and only the metadata needed to read it back.
const IORING_FSYNC_DATASYNC: u32 = 1;

/// Write flag that keeps a write to a socket whose peer has closed from raising
/// `SIGPIPE` (Linux 6.18).
const RWF_NOSIGNAL: i32 = 0x100;

/// The largest length a read, write, send, or receive entry carries.
///
/// Sends and receives store the length as a signed `int` and reject larger
/// values with `EINVAL`, and reads and writes transfer at most `MAX_RW_COUNT`,
/// which is below `i32::MAX`, per call anyway.
const MAX_LEN: usize = i32::MAX as usize;

/// Return `len` capped at [`MAX_LEN`]. The caller sees the rest as a short
/// transfer.
#[inline]
const fn capped_len(len: usize) -> u32 {
    if len > MAX_LEN {
        MAX_LEN as u32
    } else {
        len as u32
    }
}

/// Register opcode that adds ring descriptors to the calling thread's table.
const IORING_REGISTER_RING_FDS: c_long = 20;
/// Register opcode that removes ring descriptors from the calling thread's
/// table.
const IORING_UNREGISTER_RING_FDS: c_long = 21;
/// Register opcode that cancels requests synchronously.
const IORING_REGISTER_SYNC_CANCEL: c_long = 24;

/// Flags of `io_uring_enter`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EnterFlags(u32);

impl EnterFlags {
    /// Run deferred task work and wait for `min_complete` completions.
    const GETEVENTS: Self = Self(1 << 0);
    /// The argument is an `io_uring_getevents_arg` instead of a signal mask.
    const EXT_ARG: Self = Self(1 << 3);
    /// The descriptor argument is a slot in the calling thread's ring table.
    const REGISTERED_RING: Self = Self(1 << 4);
    /// A blocking wait does not count as iowait.
    const NO_IOWAIT: Self = Self(1 << 7);

    /// No flags.
    #[inline]
    const fn empty() -> Self {
        Self(0)
    }
}

impl BitOrAssign for EnterFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// The largest seconds field of a timeout passed to the kernel (about 136
/// years).
///
/// The kernel turns a relative timeout into nanoseconds and adds the current
/// time of a boot-relative clock without an overflow check. A larger timeout
/// could wrap into a deadline that has already passed, which would end the
/// wait at once. This bound leaves over 150 years of uptime below `i64::MAX`
/// nanoseconds.
const MAX_TIMEOUT_SECS: u64 = 1 << 32;

/// Convert `duration` to a kernel timeout, capping its seconds at
/// [`MAX_TIMEOUT_SECS`].
fn timespec(duration: Duration) -> libc::timespec {
    let secs = duration.as_secs().min(MAX_TIMEOUT_SECS);
    libc::timespec {
        tv_sec: secs.cast_signed(),
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// The kernel's `io_uring_getevents_arg`, passed with EXT_ARG.
#[repr(C)]
struct GeteventsArg {
    /// Signal mask pointer, zero for none.
    sigmask: u64,
    /// Signal mask size.
    sigmask_sz: u32,
    /// Minimum wait in microseconds before returning fewer completions.
    min_wait_usec: u32,
    /// Pointer to the wait's timeout.
    ts: u64,
}

/// The kernel's `io_sqring_offsets`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SqringOffsets {
    /// Offset of the SQ head.
    head: u32,
    /// Offset of the SQ tail.
    tail: u32,
    /// Offset of the SQ ring mask.
    ring_mask: u32,
    /// Offset of the SQ entry count.
    ring_entries: u32,
    /// Offset of the SQ flags.
    flags: u32,
    /// Offset of the count of invalid SQ array indices, unused with NO_SQARRAY.
    dropped: u32,
    /// Offset of the SQ index array, absent with NO_SQARRAY.
    array: u32,
    /// Reserved.
    resv1: u32,
    /// User address of the SQE array, unused without user-provided memory.
    user_addr: u64,
}

/// The kernel's `io_cqring_offsets`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CqringOffsets {
    /// Offset of the CQ head.
    head: u32,
    /// Offset of the CQ tail.
    tail: u32,
    /// Offset of the CQ ring mask.
    ring_mask: u32,
    /// Offset of the CQ entry count.
    ring_entries: u32,
    /// Offset of the count of completions the kernel dropped.
    overflow: u32,
    /// Offset of the CQE array.
    cqes: u32,
    /// Offset of the CQ flags.
    flags: u32,
    /// Reserved.
    resv1: u32,
    /// User address of the rings, unused without user-provided memory.
    user_addr: u64,
}

/// The kernel's `io_uring_params`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Parameters {
    /// SQ size, rounded up by the kernel.
    sq_entries: u32,
    /// CQ size, chosen by the kernel without CQSIZE.
    cq_entries: u32,
    /// Setup flags.
    flags: u32,
    /// SQPOLL thread CPU, unused.
    sq_thread_cpu: u32,
    /// SQPOLL idle time, unused.
    sq_thread_idle: u32,
    /// Features the kernel reports.
    features: u32,
    /// Ring whose io-wq to share, unused.
    wq_fd: u32,
    /// Reserved.
    resv: [u32; 3],
    /// SQ word offsets in the rings mapping.
    sq_off: SqringOffsets,
    /// CQ word offsets in the rings mapping.
    cq_off: CqringOffsets,
}

/// One submission queue entry, laid out exactly as the kernel's
/// `io_uring_sqe`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SqueueEntry {
    /// Operation code.
    opcode: u8,
    /// `IOSQE_*` flags.
    flags: u8,
    /// Request priority, always zero.
    ioprio: u16,
    /// File descriptor, or the futex2 flags of a futex wait.
    fd: i32,
    /// File offset, length, address length, or expected futex value.
    off: u64,
    /// Buffer, address, futex word, or cancellation target.
    addr: u64,
    /// Buffer length or iovec count.
    len: u32,
    /// Per-opcode flags (`rw_flags`, `fsync_flags`, `poll32_events`,
    /// `msg_flags`, `futex_flags`, or `cancel_flags`).
    op_flags: u32,
    /// Value the kernel echoes in the completion.
    user_data: u64,
    /// Buffer index or group, always zero.
    buf_index: u16,
    /// Credentials personality, always zero.
    personality: u16,
    /// The `splice_fd_in`, `file_index`, or `addr_len` union, always zero.
    file_index: u32,
    /// Third address, the bitset of a futex wait.
    addr3: u64,
    /// Trailing word, always zero.
    pad: u64,
}

/// `IOSQE_*` flags of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqueueFlags(u8);

impl SqueueFlags {
    /// `IOSQE_CQE_SKIP_SUCCESS`, which posts no completion when the request
    /// succeeds.
    pub const SKIP_SUCCESS: Self = Self(1 << 6);
}

/// Return `events` as the kernel reads `poll32_events`, with the two 16-bit
/// halves swapped on big-endian targets as liburing does.
#[inline]
const fn poll32_events(events: u32, big_endian: bool) -> u32 {
    if big_endian {
        events.rotate_left(16)
    } else {
        events
    }
}

impl SqueueEntry {
    /// `IORING_OP_WRITEV`.
    pub const WRITEV: u8 = 2;
    /// `IORING_OP_FSYNC`.
    pub const FSYNC: u8 = 3;
    /// `IORING_OP_POLL_ADD`.
    pub const POLL_ADD: u8 = 6;
    /// `IORING_OP_ASYNC_CANCEL`.
    pub const ASYNC_CANCEL: u8 = 14;
    /// `IORING_OP_CONNECT`.
    pub const CONNECT: u8 = 16;
    /// `IORING_OP_READ`.
    pub const READ: u8 = 22;
    /// `IORING_OP_WRITE`.
    pub const WRITE: u8 = 23;
    /// `IORING_OP_SEND`.
    pub const SEND: u8 = 26;
    /// `IORING_OP_RECV`.
    pub const RECV: u8 = 27;
    /// `IORING_OP_FUTEX_WAIT`.
    #[cfg(any(test, not(feature = "loom")))]
    pub const FUTEX_WAIT: u8 = 51;
    /// `IORING_OP_FTRUNCATE`.
    pub const FTRUNCATE: u8 = 55;

    /// An all-zero entry of `opcode` on `fd`.
    #[inline]
    const fn zeroed(opcode: u8, fd: i32) -> Self {
        Self {
            opcode,
            flags: 0,
            ioprio: 0,
            fd,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data: 0,
            buf_index: 0,
            personality: 0,
            file_index: 0,
            addr3: 0,
            pad: 0,
        }
    }

    /// Encode a read of up to `len` bytes at `offset` of `fd` into `buf`, with
    /// `RWF_*` flags. Lengths above [`MAX_LEN`] read at most [`MAX_LEN`] bytes.
    #[inline]
    pub fn read(fd: RawFd, buf: *mut u8, len: usize, offset: u64, rw_flags: i32) -> Self {
        let mut sqe = Self::zeroed(Self::READ, fd);
        sqe.off = offset;
        sqe.addr = buf as usize as u64;
        sqe.len = capped_len(len);
        sqe.op_flags = rw_flags.cast_unsigned();
        sqe
    }

    /// Encode a write of up to `len` bytes from `buf` at `offset` of `fd`,
    /// with `RWF_*` flags. Lengths above [`MAX_LEN`] write at most [`MAX_LEN`]
    /// bytes.
    #[inline]
    pub fn write(fd: RawFd, buf: *const u8, len: usize, offset: u64, rw_flags: i32) -> Self {
        let mut sqe = Self::zeroed(Self::WRITE, fd);
        sqe.off = offset;
        sqe.addr = buf as usize as u64;
        sqe.len = capped_len(len);
        sqe.op_flags = rw_flags.cast_unsigned();
        sqe
    }

    /// Encode a vectored write of `count` iovecs at `offset` of `fd`, with
    /// `RWF_*` flags.
    #[inline]
    pub fn writev(
        fd: RawFd,
        iovecs: *const libc::iovec,
        count: u32,
        offset: u64,
        rw_flags: i32,
    ) -> Self {
        let mut sqe = Self::zeroed(Self::WRITEV, fd);
        sqe.off = offset;
        sqe.addr = iovecs as usize as u64;
        sqe.len = count;
        sqe.op_flags = rw_flags.cast_unsigned();
        sqe
    }

    /// Encode a vectored send of `count` iovecs on the connected socket `fd`.
    ///
    /// This is a socket write with `RWF_NOSIGNAL`, so a write to a peer that
    /// has closed does not raise `SIGPIPE`, as the kernel already ensures for
    /// every [`send`](Self::send).
    #[inline]
    pub fn send_vectored(fd: RawFd, iovecs: *const libc::iovec, count: u32) -> Self {
        Self::writev(fd, iovecs, count, 0, RWF_NOSIGNAL)
    }

    /// Encode a send of up to `len` bytes from `buf` on the connected socket
    /// `fd`. Lengths above [`MAX_LEN`] send at most [`MAX_LEN`] bytes.
    #[inline]
    pub fn send(fd: RawFd, buf: *const u8, len: usize) -> Self {
        let mut sqe = Self::zeroed(Self::SEND, fd);
        sqe.addr = buf as usize as u64;
        sqe.len = capped_len(len);
        sqe
    }

    /// Encode a receive of at most `len` bytes into `buf` from the socket
    /// `fd`. Lengths above [`MAX_LEN`] receive at most [`MAX_LEN`] bytes.
    #[inline]
    pub fn recv(fd: RawFd, buf: *mut u8, len: usize) -> Self {
        let mut sqe = Self::zeroed(Self::RECV, fd);
        sqe.addr = buf as usize as u64;
        sqe.len = capped_len(len);
        sqe
    }

    /// Encode a data sync of `fd`.
    #[inline]
    pub const fn fdatasync(fd: RawFd) -> Self {
        let mut sqe = Self::zeroed(Self::FSYNC, fd);
        sqe.op_flags = IORING_FSYNC_DATASYNC;
        sqe
    }

    /// Encode a truncation or extension of `fd` to `len` bytes.
    #[inline]
    pub const fn ftruncate(fd: RawFd, len: u64) -> Self {
        let mut sqe = Self::zeroed(Self::FTRUNCATE, fd);
        sqe.off = len;
        sqe
    }

    /// Encode a connect of the socket `fd` to the `addr_len`-byte address at
    /// `addr`.
    #[inline]
    pub fn connect(fd: RawFd, addr: *const libc::sockaddr, addr_len: libc::socklen_t) -> Self {
        let mut sqe = Self::zeroed(Self::CONNECT, fd);
        sqe.off = u64::from(addr_len);
        sqe.addr = addr as usize as u64;
        sqe
    }

    /// Encode a one-shot poll of `fd` for the `POLL*` `events`.
    #[inline]
    pub const fn poll_add(fd: RawFd, events: u32) -> Self {
        let mut sqe = Self::zeroed(Self::POLL_ADD, fd);
        sqe.op_flags = poll32_events(events, cfg!(target_endian = "big"));
        sqe
    }

    /// Encode a wait on the futex2 word at `futex`, with the `FUTEX2_*` flags
    /// `futex2_flags`.
    ///
    /// The kernel checks the word once, when it queues the wait, and fails
    /// the wait with `EAGAIN` unless the word equals `expected`. A queued wait
    /// lasts until a wake whose bitset intersects `mask`, or a cancel.
    /// Changing the word does not end it.
    #[cfg(any(test, not(feature = "loom")))]
    #[inline]
    pub fn futex_wait(futex: *const u32, expected: u64, mask: u64, futex2_flags: u32) -> Self {
        let mut sqe = Self::zeroed(Self::FUTEX_WAIT, futex2_flags.cast_signed());
        sqe.off = expected;
        sqe.addr = futex as usize as u64;
        sqe.addr3 = mask;
        sqe
    }

    /// Encode a cancellation of the in-flight request whose `user_data` is
    /// `target`.
    #[inline]
    pub const fn async_cancel(target: u64) -> Self {
        let mut sqe = Self::zeroed(Self::ASYNC_CANCEL, -1);
        sqe.addr = target;
        sqe
    }

    /// Set the entry's `IOSQE_*` flags.
    #[inline]
    #[must_use]
    pub const fn with_flags(mut self, flags: SqueueFlags) -> Self {
        self.flags = flags.0;
        self
    }

    /// Set the `user_data` the kernel echoes in the entry's completion.
    #[inline]
    #[must_use]
    pub const fn with_user_data(mut self, user_data: u64) -> Self {
        self.user_data = user_data;
        self
    }
}

/// The kernel's standard 16-byte `io_uring_cqe`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqueueEntry {
    /// Value of the completed SQE's `user_data`.
    user_data: u64,
    /// Result, a negated errno on failure.
    res: i32,
    /// Completion flags.
    flags: u32,
}

impl CqueueEntry {
    /// Value of the completed SQE's `user_data`.
    #[inline]
    pub const fn user_data(&self) -> u64 {
        self.user_data
    }

    /// Result, a negated errno on failure.
    #[inline]
    pub const fn result(&self) -> i32 {
        self.res
    }
}

/// The kernel's `io_uring_rsrc_update`, one ring descriptor table update.
#[repr(C)]
struct RsrcUpdate {
    /// Slot in the thread's table, or all ones to let the kernel choose.
    offset: u32,
    /// Must be zero.
    resv: u32,
    /// Descriptor to register, zero when unregistering.
    data: u64,
}

/// The kernel's `io_uring_sync_cancel_reg`.
#[repr(C)]
struct SyncCancelReg {
    /// `user_data` of the requests to cancel.
    addr: u64,
    /// Descriptor to match, unused without the matching cancel flag.
    fd: i32,
    /// Cancel flags, zero to match by `user_data`.
    flags: u32,
    /// How long to wait for the cancelled requests, all ones for no limit.
    timeout: libc::timespec,
    /// Opcode to match, unused without the matching cancel flag.
    opcode: u8,
    /// Must be zero.
    pad: [u8; 7],
    /// Must be zero.
    pad2: [u64; 3],
}

/// Build the error for ring parameters this module refuses to use.
///
/// Setup trusts nothing the kernel reports about the memory the queues
/// access: a ring word or the CQE array outside its mapping, a misaligned word
/// or array, a ring size that disagrees with the ring's own mask and entry
/// count, or a kernel that cannot map both rings at once all fail setup with
/// `InvalidData` instead of letting the queues touch memory they do not own. A
/// correct Linux 7.0 kernel never triggers it.
fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("io_uring {what}"))
}

/// A shared mapping of the ring descriptor, unmapped on drop.
struct Mmap {
    /// Start of the mapping.
    ptr: NonNull<u8>,
    /// Length of the mapping in bytes.
    len: usize,
}

impl Mmap {
    /// Map `len` bytes of `fd` at the kernel-defined `offset`.
    fn new(fd: &OwnedFd, len: usize, offset: libc::off_t) -> io::Result<Self> {
        #[cfg(test)]
        tests::before_map(offset)?;

        // SAFETY: A new shared mapping placed by the kernel overlaps no
        // existing memory.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd.as_raw_fd(),
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(ptr) = NonNull::new(ptr.cast::<u8>()) else {
            // SAFETY: The mapping was just created with this address and
            // length, and nothing refers to it.
            unsafe { libc::munmap(ptr, len) };
            return Err(invalid("mapping at address zero"));
        };

        Ok(Self { ptr, len })
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        // A failure only leaks the mapping, and a drop that panics while
        // unwinding aborts, so the result is ignored.
        //
        // SAFETY: The mapping was created with this address and length, and
        // nothing accesses it after the queues that point into it are gone.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

/// One 32-bit field of the shared ring header: a queue head or tail, a ring
/// mask or entry count, the SQ flags, or the dropped-completion counter.
///
/// The kernel reads and writes these fields concurrently, from other threads
/// and CPUs, so every access goes through an atomic and no plain reference to
/// the field is ever formed. [`Word::new`] checks that the field lies inside
/// its mapping and is aligned, so a word stays valid for as long as the
/// mapping it points into.
#[derive(Clone, Copy)]
struct Word(NonNull<AtomicU32>);

impl Word {
    /// Locate the word at `offset` within the `len` bytes at `base`.
    ///
    /// # Safety
    ///
    /// `base` must be valid for atomic reads and writes of `len` bytes for
    /// as long as the returned word is used.
    unsafe fn new(base: NonNull<u8>, len: usize, offset: u32) -> io::Result<Self> {
        let offset = offset as usize;
        if offset
            .checked_add(mem::size_of::<AtomicU32>())
            .is_none_or(|end| end > len)
        {
            return Err(invalid("ring word outside its mapping"));
        }

        // SAFETY: The word ends within the `len` bytes at `base`.
        let word = unsafe { base.add(offset) }.cast::<AtomicU32>();
        if !word.is_aligned() {
            return Err(invalid("ring word misaligned"));
        }
        Ok(Self(word))
    }

    /// Load the word.
    #[inline]
    fn load(self, order: Ordering) -> u32 {
        // SAFETY: `Word::new` checked that the word is aligned and inside its
        // mapping, and its caller keeps that mapping valid while the word is
        // used.
        unsafe { self.0.as_ref() }.load(order)
    }

    /// Store the word.
    #[inline]
    fn store(self, value: u32, order: Ordering) {
        // SAFETY: `Word::new` checked that the word is aligned and inside its
        // mapping, and its caller keeps that mapping valid while the word is
        // used.
        unsafe { self.0.as_ref() }.store(value, order);
    }
}

/// The submission queue writer's state.
struct SubmissionQueueInner {
    /// First SQE slot.
    sqes: NonNull<SqueueEntry>,
    /// The SQ flags the kernel sets.
    kflags: Word,
    /// Number of slots.
    entries: u32,
    /// Number of SQEs staged from the first slot, which the next enter asks
    /// the kernel to submit.
    staged: u32,
}

impl SubmissionQueueInner {
    /// Build the SQ writer over ring memory laid out as `params` describes.
    ///
    /// # Safety
    ///
    /// `rings` must be valid for atomic reads and writes of `rings_len`
    /// bytes, and `sqes` for reads and writes of `params.sq_entries` SQEs, as
    /// long as the writer is used. The ring must use SQ_REWIND without SQPOLL,
    /// so the kernel reads SQEs only during an enter on this thread, and no
    /// other user-side code may read or write the SQE slots.
    unsafe fn new(
        params: &Parameters,
        rings: NonNull<u8>,
        rings_len: usize,
        sqes: NonNull<SqueueEntry>,
    ) -> io::Result<Self> {
        let off = &params.sq_off;
        let entries = params.sq_entries;

        // SAFETY: The caller guarantees `rings_len` bytes at `rings`, and each
        // word is checked against them.
        let word = |offset| unsafe { Word::new(rings, rings_len, offset) };

        // The ring's own mask and entry count must agree with the size the
        // kernel reported.
        if !entries.is_power_of_two()
            || word(off.ring_mask)?.load(Ordering::Relaxed) != entries - 1
            || word(off.ring_entries)?.load(Ordering::Relaxed) != entries
        {
            return Err(invalid("SQ size mismatch"));
        }

        // Entries are written whole through this pointer.
        if !sqes.is_aligned() {
            return Err(invalid("SQEs misaligned"));
        }

        Ok(Self {
            sqes,
            kflags: word(off.flags)?,
            entries,
            staged: 0,
        })
    }

    /// Whether the kernel holds completions that did not fit in the CQ.
    #[inline]
    fn has_overflowed_completions(&self) -> bool {
        // The flag only decides whether a submit also asks for events, and no
        // data is read through it, so a relaxed load suffices, as in liburing.
        self.kflags.load(Ordering::Relaxed) & IORING_SQ_CQ_OVERFLOW != 0
    }

    /// Drop the first `consumed` staged SQEs, which an enter consumed, and
    /// move the rest to the first slots in order.
    #[inline]
    fn consume(&mut self, consumed: u32) {
        assert!(
            consumed <= self.staged,
            "the kernel must consume at most the {} staged SQEs, not {consumed}",
            self.staged
        );
        let rest = self.staged - consumed;
        if consumed != 0 && rest != 0 {
            // SAFETY: Both ranges lie within the staged slots. The kernel
            // reads SQEs only during an enter, so none of them is in use.
            unsafe {
                ptr::copy(
                    self.sqes.add(consumed as usize).as_ptr(),
                    self.sqes.as_ptr(),
                    rest as usize,
                );
            }
        }
        self.staged = rest;
    }
}

/// The submission queue writer, borrowed from its ring.
pub struct SubmissionQueue<'a> {
    /// Writer state, borrowed for the view's lifetime.
    sq: &'a mut SubmissionQueueInner,
}

impl SubmissionQueue<'_> {
    /// Number of SQEs pushed but not yet consumed by the kernel.
    #[inline]
    pub const fn len(&self) -> usize {
        self.sq.staged as usize
    }

    /// Whether no slot is free for another SQE.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.sq.staged == self.sq.entries
    }

    /// Write `sqe` into the next free slot. The next enter offers it to the
    /// kernel.
    ///
    /// # Safety
    ///
    /// Every descriptor `sqe` refers to must stay valid until the kernel is
    /// done with it. Every memory region it refers to, including an iovec
    /// array and each buffer the array refers to, must stay at a stable
    /// address and valid for the full extent and access the entry encodes
    /// until then, and nothing may access it in conflict with the kernel's
    /// reads or writes. The operation's final completion shows when the
    /// kernel is done. An entry whose successful completion is skipped needs
    /// another guarantee specific to its operation.
    ///
    /// # Panics
    ///
    /// Panics if the queue is full.
    #[inline]
    pub unsafe fn push(&mut self, sqe: &SqueueEntry) {
        let sq = &mut *self.sq;

        // The bound also shows the increment below cannot overflow.
        assert!(
            sq.staged < sq.entries,
            "the submission queue must have a free slot"
        );

        // SAFETY: The slot after the staged SQEs is below the slot count. The
        // kernel reads SQEs only during an enter, so it is not in use.
        unsafe { sq.sqes.add(sq.staged as usize).write(*sqe) };
        sq.staged += 1;
    }
}

/// The completion queue reader's state.
struct CompletionQueueInner {
    /// First CQE slot.
    cqes: NonNull<CqueueEntry>,
    /// The CQ head the kernel reads.
    khead: Word,
    /// The CQ tail the kernel writes.
    ktail: Word,
    /// The count of completions the kernel dropped.
    kdropped: Word,
    /// Number of slots minus one.
    mask: u32,
    /// Count of CQEs consumed.
    head: u32,
    /// The head last stored for the kernel, which lags `head` until a view
    /// drops.
    published: u32,
}

impl CompletionQueueInner {
    /// Build the CQ reader over ring memory laid out as `params` describes.
    ///
    /// # Safety
    ///
    /// `rings` must map a new ring, whose shared CQ head is still zero, and be
    /// valid for atomic reads and writes of `rings_len` bytes as long as the
    /// reader is used. The kernel must post only standard 16-byte CQEs, and no
    /// other user-side code may consume from the queue.
    unsafe fn new(params: &Parameters, rings: NonNull<u8>, rings_len: usize) -> io::Result<Self> {
        let off = &params.cq_off;
        let entries = params.cq_entries;

        // SAFETY: The caller guarantees `rings_len` bytes at `rings`, and each
        // word is checked against them.
        let word = |offset| unsafe { Word::new(rings, rings_len, offset) };

        // The ring's own mask and entry count must agree with the size the
        // kernel reported.
        if !entries.is_power_of_two()
            || word(off.ring_mask)?.load(Ordering::Relaxed) != entries - 1
            || word(off.ring_entries)?.load(Ordering::Relaxed) != entries
        {
            return Err(invalid("CQ size mismatch"));
        }

        // The CQE array must end inside the mapping.
        let cqes_offset = off.cqes as usize;
        if (entries as usize)
            .checked_mul(mem::size_of::<CqueueEntry>())
            .and_then(|size| size.checked_add(cqes_offset))
            .is_none_or(|end| end > rings_len)
        {
            return Err(invalid("CQEs outside their mapping"));
        }

        // SAFETY: The CQE array ends within the `rings_len` bytes at `rings`.
        let cqes = unsafe { rings.add(cqes_offset) }.cast::<CqueueEntry>();
        if !cqes.is_aligned() {
            return Err(invalid("CQEs misaligned"));
        }

        Ok(Self {
            cqes,
            khead: word(off.head)?,
            ktail: word(off.tail)?,
            kdropped: word(off.overflow)?,
            mask: entries - 1,
            head: 0,
            published: 0,
        })
    }

    /// A view of the CQEs posted so far.
    #[inline]
    fn completion(&mut self) -> CompletionQueue<'_> {
        // The acquire load orders the kernel's writes of every CQE before the
        // tail ahead of reading them.
        let tail = self.ktail.load(Ordering::Acquire);
        CompletionQueue { tail, cq: self }
    }

    /// Whether the kernel dropped a completion because it could not hold it.
    #[inline]
    fn has_dropped(&self) -> bool {
        // A count checked after an enter, which no data is read through, so a
        // relaxed load suffices.
        self.kdropped.load(Ordering::Relaxed) != 0
    }
}

/// A view of the CQEs posted when it was created.
///
/// Iterating copies each CQE out and consumes it, so no later view yields it
/// again, even if this one is leaked. Dropping the view returns the slots of
/// every CQE consumed since the head was last returned to the kernel.
pub struct CompletionQueue<'a> {
    /// Reader state, borrowed for the view's lifetime.
    cq: &'a mut CompletionQueueInner,
    /// Count past the last CQE posted when the view was created.
    tail: u32,
}

impl CompletionQueue<'_> {
    /// Number of CQEs left in the view.
    #[inline]
    pub const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.cq.head) as usize
    }
}

impl Iterator for CompletionQueue<'_> {
    type Item = CqueueEntry;

    #[inline]
    fn next(&mut self) -> Option<CqueueEntry> {
        let cq = &mut *self.cq;
        if cq.head == self.tail {
            return None;
        }
        let index = (cq.head & cq.mask) as usize;

        // SAFETY: `index` is below the slot count. The acquire load of the
        // tail ordered the kernel's write of this CQE before this read, and
        // the kernel does not reuse the slot until a later head store.
        let cqe = unsafe { cq.cqes.add(index).read() };
        cq.head = cq.head.wrapping_add(1);

        Some(cqe)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.len(), Some(self.len()))
    }
}

impl Drop for CompletionQueue<'_> {
    #[inline]
    fn drop(&mut self) {
        let cq = &mut *self.cq;
        if cq.head != cq.published {
            // The release store orders every CQE read before it ahead of the
            // kernel's reuse of the slot.
            cq.khead.store(cq.head, Ordering::Release);
            cq.published = cq.head;
        }
    }
}

/// An io_uring instance and its shared memory, owned by the creating thread.
pub struct IoUring {
    /// SQ writer over the mappings.
    sq: SubmissionQueueInner,
    /// CQ reader over the rings mapping.
    cq: CompletionQueueInner,
    /// The ring's slot in the owner thread's ring table, which enters name
    /// the ring by. The ring's drop releases it.
    slot: u32,
    /// SQE array mapping, unmapped after the queues are gone.
    _sqes: Mmap,
    /// Shared rings mapping, unmapped after the queues are gone.
    _rings: Mmap,
    /// The ring descriptor, closed after the mappings.
    fd: OwnedFd,
    /// Makes the ring neither `Send` nor `Sync`.
    ///
    /// Enters name the ring by a slot in the calling thread's ring table. On
    /// another thread the same slot names that thread's ring, if any, so an
    /// enter there would submit that ring's stale SQEs. SINGLE_ISSUER also
    /// makes the kernel reject this ring's submissions and register calls from
    /// any other thread. So the ring must be used, and dropped, on the thread
    /// that created it.
    _owner: PhantomData<*const ()>,
}

impl IoUring {
    /// Create a ring of at least `entries` SQ slots, map its memory, and
    /// register its descriptor with the calling thread.
    ///
    /// The kernel rounds the SQ size up to a power of two and sizes the CQ at
    /// twice that. Every enter names the ring by its registered slot.
    ///
    /// # Errors
    ///
    /// Fails with `EINVAL` when `entries` is zero or above 32768, or when the
    /// kernel predates Linux 7.0. Fails with [`io::ErrorKind::ResourceBusy`]
    /// when the calling thread's ring table, which its other io_uring users
    /// share, already holds 16 rings, and with [`io::ErrorKind::InvalidData`]
    /// when the kernel reports a ring layout the queues cannot use.
    pub fn new(entries: u32) -> io::Result<Self> {
        let mut params = Parameters {
            flags: IORING_SETUP_SINGLE_ISSUER
                | IORING_SETUP_DEFER_TASKRUN
                | IORING_SETUP_NO_SQARRAY
                | IORING_SETUP_SQ_REWIND,
            ..Parameters::default()
        };

        // SAFETY: `params` is a writable `io_uring_params`, which the kernel
        // reads and fills during the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                c_long::from(entries.cast_signed()),
                &raw mut params,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: The kernel returned a new descriptor that nothing else
        // owns. Adopting it at once closes it on every later failure.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        if params.features & IORING_FEAT_SINGLE_MMAP == 0 {
            return Err(invalid("rings need separate mappings"));
        }

        // With NO_SQARRAY and 16-byte CQEs, the CQE array ends the shared
        // rings, so one mapping of this length covers both rings.
        let rings_len = (params.cq_entries as usize)
            .checked_mul(mem::size_of::<CqueueEntry>())
            .and_then(|size| size.checked_add(params.cq_off.cqes as usize))
            .ok_or_else(|| invalid("rings size overflow"))?;
        let sqes_len = (params.sq_entries as usize)
            .checked_mul(mem::size_of::<SqueueEntry>())
            .ok_or_else(|| invalid("SQE array size overflow"))?;

        // Each mapping owns itself at once, so a failure or an unwind unmaps
        // it before the descriptor closes.
        let rings = Mmap::new(&fd, rings_len, IORING_OFF_SQ_RING)?;
        let sqes = Mmap::new(&fd, sqes_len, IORING_OFF_SQES)?;

        // SAFETY: Both mappings span the lengths passed and are unmapped only
        // after the queues, which the ring owns alongside them. The ring uses
        // SQ_REWIND without SQPOLL and is the only user-side writer.
        let sq =
            unsafe { SubmissionQueueInner::new(&params, rings.ptr, rings.len, sqes.ptr.cast()) }?;
        // SAFETY: As for the SQ, over the rings mapping alone. The ring is new,
        // so its CQ head is still zero, it posts standard CQEs, and it is the
        // only user-side reader.
        let cq = unsafe { CompletionQueueInner::new(&params, rings.ptr, rings.len) }?;

        // Register last, so a failure leaves nothing registered, and nothing
        // can fail between the registration and the ring owning its slot.
        let slot = Self::register_ring_fd(&fd)?;
        Ok(Self {
            sq,
            cq,
            slot,
            _sqes: sqes,
            _rings: rings,
            fd,
            _owner: PhantomData,
        })
    }

    /// The submission queue writer.
    #[inline]
    pub const fn submission(&mut self) -> SubmissionQueue<'_> {
        SubmissionQueue { sq: &mut self.sq }
    }

    /// A view of the CQEs posted so far.
    #[inline]
    pub fn completion(&mut self) -> CompletionQueue<'_> {
        self.cq.completion()
    }

    /// Whether the kernel dropped a completion because it could not hold it.
    /// A dropped completion is lost for good.
    #[inline]
    pub fn has_dropped_completions(&self) -> bool {
        self.cq.has_dropped()
    }

    /// Whether the kernel holds completions that did not fit the CQ, which
    /// a GETEVENTS enter moves into the space that reaping frees.
    #[inline]
    pub fn has_overflowed_completions(&self) -> bool {
        self.sq.has_overflowed_completions()
    }

    /// Submit every staged SQE.
    ///
    /// While the kernel holds an overflow backlog, the enter also passes
    /// GETEVENTS, so the kernel runs a batch of deferred task work and moves
    /// as much of the backlog as fits into the CQ. Returns the number of SQEs
    /// the kernel consumed.
    #[inline]
    pub fn submit(&mut self) -> io::Result<u32> {
        let flags = if self.sq.has_overflowed_completions() {
            EnterFlags::GETEVENTS
        } else {
            EnterFlags::empty()
        };
        self.enter(self.sq.staged, 0, flags, None)
    }

    /// Submit every staged SQE, then run a batch of deferred task work, which
    /// posts the completions it finishes, without waiting, as liburing's
    /// `io_uring_submit_and_get_events` does.
    ///
    /// Returns the number of SQEs the kernel consumed. The kernel bounds the
    /// batch and leaves the rest of the task work for a later enter.
    #[inline]
    pub fn submit_and_get_events(&mut self) -> io::Result<u32> {
        self.enter(self.sq.staged, 0, EnterFlags::GETEVENTS, None)
    }

    /// Submit every staged SQE, then wait until the CQ holds at least one
    /// completion, for at most `timeout` when given. A completion that is
    /// already posted but not yet reaped ends the wait at once.
    ///
    /// The wait counts as iowait only when `iowait` is set. Returns the
    /// number of SQEs the kernel consumed. If that falls short of the staged
    /// count, the call returns without waiting. A wait that ends with the CQ
    /// still empty fails the call (`ETIME` on a timeout, `EINTR` on a signal,
    /// `EBADR` after a dropped completion) only when the enter submitted no
    /// SQE. Otherwise the enter returns the count, so `Ok` does not mean a
    /// completion was posted. The seconds of `timeout` are capped at
    /// [`MAX_TIMEOUT_SECS`].
    #[inline]
    pub fn submit_and_wait(&mut self, timeout: Option<Duration>, iowait: bool) -> io::Result<u32> {
        let mut flags = EnterFlags::GETEVENTS;
        if !iowait {
            flags |= EnterFlags::NO_IOWAIT;
        }

        self.enter(self.sq.staged, 1, flags, timeout)
    }

    /// Submit the first `to_submit` staged SQEs, which is all of them or
    /// none, and then do what `flags` ask.
    ///
    /// `timeout`, when present, bounds a wait for `min_complete` completions
    /// through EXT_ARG. Returns the number of SQEs the kernel consumed, which
    /// falls short of the staged count when the kernel stopped early.
    fn enter(
        &mut self,
        to_submit: u32,
        min_complete: u32,
        mut flags: EnterFlags,
        timeout: Option<Duration>,
    ) -> io::Result<u32> {
        let get_events = flags.0 & EnterFlags::GETEVENTS.0 != 0;

        // A timeout travels in an `io_uring_getevents_arg` with no signal
        // mask, which EXT_ARG tells the kernel to expect. It bounds the wait
        // without a timeout SQE. Both values live on this stack frame until
        // the syscall returns.
        let timeout = timeout.map(timespec);
        let arg = timeout.as_ref().map(|timeout| GeteventsArg {
            sigmask: 0,
            sigmask_sz: 0,
            min_wait_usec: 0,
            ts: ptr::from_ref(timeout) as usize as u64,
        });
        let (arg_ptr, arg_size) = arg.as_ref().map_or((ptr::null(), 0), |arg| {
            flags |= EnterFlags::EXT_ARG;
            (
                ptr::from_ref(arg).cast::<c_void>(),
                mem::size_of::<GeteventsArg>(),
            )
        });

        // Name the ring by its slot in this thread's table, which skips the
        // descriptor lookup on every enter.
        flags |= EnterFlags::REGISTERED_RING;

        #[cfg(test)]
        {
            tests::record_enter(min_complete, flags);
            if let Some(error) = tests::enter_failure() {
                return Err(error);
            }
        }

        // SAFETY: The slot names this ring in this thread's table, as
        // REGISTERED_RING tells the kernel. Pushing guaranteed that the staged
        // SQEs' resources stay valid until the kernel is done with them.
        // `arg_ptr` is null exactly when EXT_ARG is unset, and otherwise points
        // to an `io_uring_getevents_arg` of `arg_size` bytes whose timespec
        // pointer refers to `timeout`. Both outlive the call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_io_uring_enter,
                c_long::from(self.slot.cast_signed()),
                c_long::from(to_submit.cast_signed()),
                c_long::from(min_complete.cast_signed()),
                c_long::from(flags.0.cast_signed()),
                arg_ptr,
                arg_size,
            )
        };

        let result = if result < 0 {
            // A negative result consumed no SQE.
            Err(io::Error::last_os_error())
        } else {
            // A positive result counts the SQEs the kernel consumed, even when
            // a wait after the submission failed. Drop them from the queue and
            // move the rest to the front for the next enter.
            let consumed = u32::try_from(result).unwrap_or(u32::MAX);
            self.sq.consume(consumed);
            Ok(consumed)
        };

        // The kernel skips GETEVENTS when it submits fewer SQEs than asked,
        // as when it cannot allocate requests at its memory cgroup's limit
        // (`EAGAIN`). The deferred task work it skipped posts completions
        // that return requests to its caches, so without it every later enter
        // could fall short the same way. Run that task work now, without
        // submitting or waiting. That enter submits nothing, so it never
        // repeats this, and its own result adds nothing, since a failure it
        // meets recurs at the next enter.
        let short = match &result {
            Ok(consumed) => *consumed < to_submit,
            Err(err) => err.raw_os_error() == Some(libc::EAGAIN),
        };

        if short && to_submit != 0 && get_events {
            let _ = self.enter(0, 0, EnterFlags::GETEVENTS, None);
        }

        result
    }

    /// Register the ring descriptor `fd` with the calling thread and return
    /// its slot.
    fn register_ring_fd(fd: &OwnedFd) -> io::Result<u32> {
        let mut update = RsrcUpdate {
            offset: u32::MAX,
            resv: 0,
            data: u64::from(fd.as_raw_fd().cast_unsigned()),
        };

        // SAFETY: `update` is one writable `io_uring_rsrc_update`, which the
        // kernel reads and fills with the chosen slot during the call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                c_long::from(fd.as_raw_fd()),
                IORING_REGISTER_RING_FDS,
                &raw mut update,
                1 as c_long,
            )
        };

        match result {
            1 => Ok(update.offset),
            result if result < 0 => {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EBUSY) {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        "this thread already registers 16 io_uring rings",
                    ));
                }
                Err(error)
            }
            _ => Err(io::Error::other(
                "ring descriptor registration was not applied",
            )),
        }
    }

    /// Synchronously cancel a request with `user_data`.
    ///
    /// Without cancel flags, the kernel cancels only the first submitted
    /// match. On success the request can no longer start, and its own
    /// completion, if posted, reports how it ended: `ECANCELED` for a queued
    /// request the cancel removed, such as a ring futex wait, or its own result
    /// if it finished first. While a running target finishes, the call runs
    /// deferred task work, so that and other completions may already be posted
    /// when it returns. Fails with `ENOENT` when no live request with
    /// `user_data` can still be cancelled, for example because it completed, a
    /// wake already claimed it, or its SQE is still only staged, and with
    /// `EINTR` when a signal interrupts the wait for a running target.
    ///
    /// The call waits without a timeout until the target can no longer run,
    /// so it suits targets the kernel removes without running them, such as a
    /// queued ring futex wait. A target already running, for example on an
    /// io-wq worker, keeps the call waiting until it finishes, which a
    /// blocking operation may never do.
    pub fn register_sync_cancel(&self, user_data: u64) -> io::Result<()> {
        let cancel = SyncCancelReg {
            addr: user_data,
            fd: -1,
            flags: 0,
            timeout: libc::timespec {
                tv_sec: -1,
                tv_nsec: -1,
            },
            opcode: 0,
            pad: [0; 7],
            pad2: [0; 3],
        };

        // SAFETY: `cancel` is one `io_uring_sync_cancel_reg`, which the kernel
        // reads during the call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                c_long::from(self.as_raw_fd()),
                IORING_REGISTER_SYNC_CANCEL,
                &raw const cancel,
                1 as c_long,
            )
        };

        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl AsRawFd for IoUring {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Drop for IoUring {
    /// Release the ring's slot through the raw descriptor, before the
    /// mappings and the descriptor go.
    ///
    /// The slot holds a reference that keeps the ring open, so a failed
    /// release keeps the ring, and the requests it still holds, alive until
    /// the owner thread exits.
    fn drop(&mut self) {
        let update = RsrcUpdate {
            offset: self.slot,
            resv: 0,
            data: 0,
        };

        // SAFETY: `update` is one `io_uring_rsrc_update`, which the kernel
        // reads during the call.
        unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                c_long::from(self.fd.as_raw_fd()),
                IORING_UNREGISTER_RING_FDS,
                &raw const update,
                1 as c_long,
            )
        };
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::{cell::Cell, sync::atomic::AtomicU8};

    thread_local! {
        /// What this thread's latest enter asked of the kernel.
        static LAST_ENTER: Cell<Option<EnterRecord>> = const { Cell::new(None) };

        /// Error the next enter on this thread returns instead of entering.
        static FAIL_ENTER: Cell<Option<i32>> = const { Cell::new(None) };

        /// Mapping offset whose next mapping on this thread fails.
        static FAIL_MAP: Cell<Option<libc::off_t>> = const { Cell::new(None) };
    }

    impl SqueueEntry {
        /// `IORING_OP_NOP`.
        pub const NOP: u8 = 0;

        /// Encode a no-op.
        pub const fn nop() -> Self {
            Self::zeroed(Self::NOP, -1)
        }

        /// Operation code.
        pub const fn opcode(&self) -> u8 {
            self.opcode
        }

        /// File descriptor field.
        pub const fn fd(&self) -> i32 {
            self.fd
        }

        /// The `off` field.
        pub const fn off(&self) -> u64 {
            self.off
        }

        /// The `addr` field.
        pub const fn addr(&self) -> u64 {
            self.addr
        }

        /// The `len` field.
        pub const fn len(&self) -> u32 {
            self.len
        }

        /// Per-opcode flags field.
        pub const fn op_flags(&self) -> u32 {
            self.op_flags
        }

        /// The `user_data` field.
        pub const fn user_data(&self) -> u64 {
            self.user_data
        }
    }

    impl SubmissionQueue<'_> {
        /// Whether the kernel has consumed every pushed SQE.
        pub const fn is_empty(&self) -> bool {
            self.sq.staged == 0
        }
    }

    #[cfg(not(feature = "loom"))]
    impl CqueueEntry {
        /// Whether the kernel will post another CQE for the same SQE
        /// (`IORING_CQE_F_MORE`).
        pub const fn more(&self) -> bool {
            self.flags & (1 << 1) != 0
        }
    }

    impl CompletionQueue<'_> {
        /// Whether the view has no CQEs left.
        pub const fn is_empty(&self) -> bool {
            self.tail == self.cq.head
        }
    }

    impl IoUring {
        /// The ring's slot in the owner thread's ring table.
        pub const fn slot(&self) -> u32 {
            self.slot
        }
    }

    /// Remember an enter's arguments for assertions on the calling thread.
    ///
    /// The flags decode from the kernel's `IORING_ENTER_*` values rather than
    /// from [`EnterFlags`], so a wrong constant there fails the tests.
    pub(super) fn record_enter(min_complete: u32, flags: EnterFlags) {
        let set = |bit: u32| flags.0 & bit != 0;
        LAST_ENTER.set(Some(EnterRecord {
            min_complete,
            getevents: set(1 << 0),
            no_iowait: set(1 << 7),
            timed: set(1 << 3),
        }));
    }

    /// What an enter asked of the kernel.
    #[derive(Clone, Copy, Debug)]
    pub struct EnterRecord {
        /// Minimum completion count to wait for.
        pub min_complete: u32,
        /// Whether it ran task work and posted completions (GETEVENTS).
        pub getevents: bool,
        /// Whether a blocking wait would not count as iowait (NO_IOWAIT).
        pub no_iowait: bool,
        /// Whether a timeout bounded the wait (EXT_ARG).
        pub timed: bool,
    }

    /// What this thread's latest enter asked of the kernel.
    pub fn last_enter() -> Option<EnterRecord> {
        LAST_ENTER.get()
    }

    /// Fail this thread's next enter with `errno`, as a kernel that rejects
    /// the enter before submitting does.
    pub fn fail_next_enter(errno: i32) {
        FAIL_ENTER.set(Some(errno));
    }

    /// Take the injected failure of this enter, if any.
    pub(super) fn enter_failure() -> Option<io::Error> {
        FAIL_ENTER.take().map(io::Error::from_raw_os_error)
    }

    /// Number of CQ slots of `ring`.
    pub const fn cq_entries(ring: &IoUring) -> u32 {
        ring.cq.mask + 1
    }

    /// Mark `ring` as having `dropped` completions, as a kernel that dropped
    /// one does through its mapped counter.
    pub fn set_dropped_completions(ring: &IoUring, dropped: bool) {
        ring.cq
            .kdropped
            .store(u32::from(dropped), Ordering::Relaxed);
    }

    /// The shared SQ head and tail of `ring`.
    fn sq_cursors(ring: &IoUring) -> (u32, u32) {
        // Every ring reports the same SQ word offsets, so a scratch setup
        // gives this ring's.
        let mut params = Parameters::default();
        // SAFETY: `params` is a writable `io_uring_params`, which the kernel
        // reads and fills during the call.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1 as c_long, &raw mut params) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: The kernel returned a new descriptor that nothing else owns.
        drop(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });

        // SAFETY: The rings mapping spans `len` bytes for as long as `ring`
        // is borrowed.
        let word = |offset| unsafe { Word::new(ring._rings.ptr, ring._rings.len, offset) };
        (
            word(params.sq_off.head).unwrap().load(Ordering::Relaxed),
            word(params.sq_off.tail).unwrap().load(Ordering::Relaxed),
        )
    }

    /// Fail the next mapping at `offset` on this thread.
    fn fail_map(offset: libc::off_t) {
        FAIL_MAP.set(Some(offset));
    }

    /// Apply an injected mapping failure.
    pub(super) fn before_map(offset: libc::off_t) -> io::Result<()> {
        if FAIL_MAP.get() != Some(offset) {
            return Ok(());
        }
        FAIL_MAP.set(None);
        Err(io::Error::from_raw_os_error(libc::ENOMEM))
    }

    /// Slots in the fake ring's SQ.
    const SQ_ENTRIES: u32 = 4;
    /// Slots in the fake ring's CQ.
    const CQ_ENTRIES: u32 = 8;
    /// Offset of the fake ring's CQEs.
    const CQES: u32 = 128;
    /// Length of the fake ring's shared rings.
    const RINGS_LEN: usize = CQES as usize + CQ_ENTRIES as usize * mem::size_of::<CqueueEntry>();

    /// Ring parameters describing the fake ring's layout.
    fn fake_params() -> Parameters {
        Parameters {
            sq_entries: SQ_ENTRIES,
            cq_entries: CQ_ENTRIES,
            sq_off: SqringOffsets {
                ring_mask: 8,
                ring_entries: 12,
                flags: 16,
                ..SqringOffsets::default()
            },
            cq_off: CqringOffsets {
                head: 64,
                tail: 68,
                ring_mask: 72,
                ring_entries: 76,
                overflow: 80,
                cqes: CQES,
                ..CqringOffsets::default()
            },
            ..Parameters::default()
        }
    }

    /// The kernel's side of a fake ring's memory.
    ///
    /// Every access goes through the pointers taken once at creation, so
    /// none invalidates the queues' pointers.
    struct FakeKernel {
        /// Shared rings.
        rings: NonNull<u8>,
        /// SQE slots.
        sqes: NonNull<SqueueEntry>,
    }

    impl FakeKernel {
        /// The header word at `offset` of the shared rings.
        ///
        /// # Panics
        ///
        /// Panics if the word is misaligned or outside the header, which ends
        /// where the CQEs start.
        fn word(&self, offset: u32) -> &AtomicU32 {
            // SAFETY: The shared rings span `RINGS_LEN` bytes, more than the
            // header, for as long as the fake kernel is borrowed.
            let word = unsafe { Word::new(self.rings, CQES as usize, offset) }
                .expect("fake ring header word");
            // SAFETY: `Word::new` checked the word, and the memory outlives
            // the returned reference.
            unsafe { word.0.as_ref() }
        }

        /// Move the CQ's counters to `start`, as if that many CQEs had
        /// passed through it.
        fn wind_cq(&self, cq: &mut CompletionQueueInner, start: u32) {
            let params = fake_params();
            self.word(params.cq_off.head)
                .store(start, Ordering::Relaxed);
            self.word(params.cq_off.tail)
                .store(start, Ordering::Relaxed);
            (cq.head, cq.published) = (start, start);
        }

        /// Fetch `count` SQEs from the first slot, as the kernel does on a
        /// rewinding ring, and return their `user_data`.
        fn fetch(&self, count: u32) -> Vec<u64> {
            assert!(count <= SQ_ENTRIES, "fetched past the SQE slots");
            (0..count as usize)
                .map(|slot| {
                    // SAFETY: The slot is within the SQE slots, and the queue
                    // does not write it during a fetch.
                    unsafe { self.sqes.add(slot).read() }.user_data()
                })
                .collect()
        }

        /// Post a CQE as the kernel does.
        fn post(&self, user_data: u64, res: i32) {
            let tail_word = self.word(fake_params().cq_off.tail);
            let tail = tail_word.load(Ordering::Relaxed);
            let slot = (tail & (CQ_ENTRIES - 1)) as usize;
            let cqe = CqueueEntry {
                user_data,
                res,
                flags: 0,
            };
            // SAFETY: The slot is within the CQEs, and the reader does not
            // read it before the tail store that follows.
            unsafe {
                self.rings
                    .add(CQES as usize)
                    .cast::<CqueueEntry>()
                    .add(slot)
                    .write(cqe)
            };
            tail_word.store(tail.wrapping_add(1), Ordering::Release);
        }

        /// The CQ head the reader returned to the kernel.
        fn cq_head(&self) -> u32 {
            self.word(fake_params().cq_off.head).load(Ordering::Acquire)
        }
    }

    /// The queues over heap memory standing in for a ring's mappings, and the
    /// kernel's side of that memory.
    ///
    /// The queues live in the value that frees the memory, whose drop forbids
    /// moving them out, so they cannot outlive the memory.
    struct FakeRing {
        /// SQ writer state.
        sq: SubmissionQueueInner,
        /// CQ reader state.
        cq: CompletionQueueInner,
        /// The kernel's side of the memory.
        kernel: FakeKernel,
        /// Owner of the shared rings.
        rings_alloc: *mut [u64],
        /// Owner of the SQE slots.
        sqes_alloc: *mut [[u64; 8]],
    }

    impl FakeRing {
        /// Allocate a fake ring, fill in the words a kernel writes at setup,
        /// and build the queues over it.
        fn new() -> Self {
            let rings_alloc = Box::into_raw(vec![0u64; RINGS_LEN / 8].into_boxed_slice());
            let sqes_alloc = Box::into_raw(vec![[0u64; 8]; SQ_ENTRIES as usize].into_boxed_slice());
            let kernel = FakeKernel {
                rings: NonNull::new(rings_alloc.cast()).unwrap(),
                sqes: NonNull::new(sqes_alloc.cast()).unwrap(),
            };
            let params = fake_params();
            kernel
                .word(params.sq_off.ring_mask)
                .store(SQ_ENTRIES - 1, Ordering::Relaxed);
            kernel
                .word(params.sq_off.ring_entries)
                .store(SQ_ENTRIES, Ordering::Relaxed);
            kernel
                .word(params.cq_off.ring_mask)
                .store(CQ_ENTRIES - 1, Ordering::Relaxed);
            kernel
                .word(params.cq_off.ring_entries)
                .store(CQ_ENTRIES, Ordering::Relaxed);

            // SAFETY: The allocations span `RINGS_LEN` bytes and
            // `SQ_ENTRIES` SQEs, and the returned value frees them only
            // when it drops along with the queues.
            let sq =
                unsafe { SubmissionQueueInner::new(&params, kernel.rings, RINGS_LEN, kernel.sqes) }
                    .unwrap();
            // SAFETY: As for the SQ.
            let cq =
                unsafe { CompletionQueueInner::new(&params, kernel.rings, RINGS_LEN) }.unwrap();
            Self {
                sq,
                cq,
                kernel,
                rings_alloc,
                sqes_alloc,
            }
        }
    }

    impl Drop for FakeRing {
        fn drop(&mut self) {
            // SAFETY: Both allocations came from `Box::into_raw` and are freed
            // once, and the queues over them go with this value.
            unsafe {
                drop(Box::from_raw(self.rings_alloc));
                drop(Box::from_raw(self.sqes_alloc));
            }
        }
    }

    /// A NOP SQE carrying `user_data`.
    fn nop(user_data: u64) -> SqueueEntry {
        SqueueEntry::nop().with_user_data(user_data)
    }

    /// The writer over `sq`, as `IoUring::submission` creates it.
    const fn writer(sq: &mut SubmissionQueueInner) -> SubmissionQueue<'_> {
        SubmissionQueue { sq }
    }

    /// Push SQEs carrying each `user_data`.
    fn push(sq: &mut SubmissionQueueInner, user_data: impl IntoIterator<Item = u64>) {
        let mut writer = writer(sq);
        for user_data in user_data {
            // SAFETY: A NOP refers to no resources.
            unsafe { writer.push(&nop(user_data)) };
        }
    }

    /// The writer stages SQEs from the first slot. Consuming all or none of
    /// them moves nothing, and consuming some moves the rest to the first
    /// slots, in order and ahead of later pushes, overlapping their old slots
    /// when the rest outnumbers the consumed SQEs.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_sq_moves_unconsumed_entries_to_the_front() {
        let mut fake = FakeRing::new();
        let (sq, ring) = (&mut fake.sq, &fake.kernel);

        // Consuming every staged SQE empties the queue.
        push(sq, [1, 2]);
        assert_eq!(ring.fetch(2), [1, 2]);
        sq.consume(2);
        assert!(writer(sq).is_empty());

        // Consuming none keeps every SQE in place.
        push(sq, [3, 4, 5, 6]);
        assert!(writer(sq).is_full());
        sq.consume(0);
        assert_eq!(ring.fetch(4), [3, 4, 5, 6]);

        // Consuming one moves the overlapping rest to the front.
        sq.consume(1);
        assert_eq!(writer(sq).len(), 3);
        assert_eq!(ring.fetch(3), [4, 5, 6]);

        // A push follows the moved SQEs, which a later partial consumption
        // moves to the front again, ahead of the push.
        push(sq, [7]);
        assert!(writer(sq).is_full());
        sq.consume(3);
        assert_eq!(ring.fetch(1), [7]);
        push(sq, [8]);
        assert_eq!(ring.fetch(2), [7, 8]);
        sq.consume(2);
        assert!(writer(sq).is_empty());
    }

    /// Pushing into a full queue panics instead of overwriting an unconsumed
    /// slot.
    #[commonware_macros::test_group("miri")]
    #[test]
    #[should_panic(expected = "the submission queue must have a free slot")]
    fn test_sq_push_rejects_a_full_queue() {
        let mut fake = FakeRing::new();
        push(&mut fake.sq, 0..=u64::from(SQ_ENTRIES));
    }

    /// A kernel that reports consuming more SQEs than were submitted panics
    /// before the writer can reuse a staged slot.
    #[commonware_macros::test_group("miri")]
    #[test]
    #[should_panic(expected = "must consume at most the 1 staged SQEs, not 2")]
    fn test_sq_rejects_overconsumption() {
        let mut fake = FakeRing::new();
        push(&mut fake.sq, [1]);
        fake.sq.consume(2);
    }

    /// A view yields the CQEs posted before it was created, no later view
    /// yields them again, and the slots of every consumed CQE return to the
    /// kernel when a view drops, also after a leaked view. The reader reports
    /// the kernel's count of dropped completions.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_cq_returns_the_consumed_prefix() {
        let mut fake = FakeRing::new();
        let (cq, ring) = (&mut fake.cq, &fake.kernel);
        ring.wind_cq(cq, u32::MAX - 2);

        // A view that yields nothing returns nothing.
        for user_data in 1..=4 {
            ring.post(user_data, 0);
        }
        drop(cq.completion());
        assert_eq!(ring.cq_head(), u32::MAX - 2);

        // A partly read view returns only the CQEs it yielded, and a CQE
        // posted after the view was created waits for the next one.
        let mut view = cq.completion();
        ring.post(5, -libc::EAGAIN);
        assert_eq!(view.len(), 4);
        let first: Vec<_> = view.by_ref().take(3).map(|cqe| cqe.user_data()).collect();
        assert_eq!(first, [1, 2, 3]);
        assert_eq!(view.len(), 1);
        drop(view);
        assert_eq!(ring.cq_head(), (u32::MAX - 2).wrapping_add(3));

        // The next view continues across the wrap.
        let rest: Vec<_> = cq
            .completion()
            .map(|cqe| (cqe.user_data(), cqe.result()))
            .collect();
        assert_eq!(rest, [(4, 0), (5, -libc::EAGAIN)]);
        assert_eq!(ring.cq_head(), 2);
        assert!(cq.completion().is_empty());

        // A leaked view still consumes what it yielded, and the next view
        // returns those slots along with its own.
        for user_data in 6..=8 {
            ring.post(user_data, 0);
        }
        let mut view = cq.completion();
        assert_eq!(view.next().map(|cqe| cqe.user_data()), Some(6));
        mem::forget(view);
        assert_eq!(ring.cq_head(), 2);
        let rest: Vec<_> = cq.completion().map(|cqe| cqe.user_data()).collect();
        assert_eq!(rest, [7, 8]);
        assert_eq!(ring.cq_head(), 5);

        // A view that yields nothing still returns a leaked view's slots.
        ring.post(9, 0);
        let mut view = cq.completion();
        view.next();
        mem::forget(view);
        drop(cq.completion());
        assert_eq!(ring.cq_head(), 6);

        // A dropped completion is reported through the counter word the
        // layout names.
        assert!(!cq.has_dropped());
        ring.word(fake_params().cq_off.overflow)
            .store(1, Ordering::Release);
        assert!(cq.has_dropped());
    }

    /// Ring memory whose layout does not fit its mapping is rejected.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_queues_reject_invalid_layouts() {
        let fake = FakeRing::new();
        let ring = &fake.kernel;
        let check = |params: Parameters| {
            // SAFETY: The fake ring's memory outlives the calls, and no queue
            // is used.
            let result = unsafe {
                SubmissionQueueInner::new(&params, ring.rings, RINGS_LEN, ring.sqes)
                    .and(CompletionQueueInner::new(&params, ring.rings, RINGS_LEN).map(drop))
            };
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
        };
        // A word past the end of the mapping, and a misaligned word.
        let mut params = fake_params();
        params.sq_off.flags = RINGS_LEN as u32;
        check(params);
        let mut params = fake_params();
        params.cq_off.head = 66;
        check(params);

        // CQEs past the end of the mapping, and misaligned CQEs.
        let mut params = fake_params();
        params.cq_off.cqes = CQES + 8;
        check(params);
        let mut params = fake_params();
        params.cq_off.cqes = CQES - 1;
        check(params);

        // Misaligned SQEs, in an array one slot longer, so the shifted slots
        // stay inside it.
        let params = fake_params();
        let mut slots = vec![[0u64; 8]; SQ_ENTRIES as usize + 1];
        let sqes = NonNull::new(slots.as_mut_ptr())
            .unwrap()
            .cast::<SqueueEntry>();
        // SAFETY: The rings and `slots` outlive the call, `SQ_ENTRIES`
        // slots from the shifted pointer end within `slots`, and no queue is
        // returned.
        let result =
            unsafe { SubmissionQueueInner::new(&params, ring.rings, RINGS_LEN, sqes.byte_add(4)) };
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);

        // Ring sizes that disagree with the kernel's words: the entry count
        // and the mask of each ring, and an entry count that is not a power
        // of two even though both words agree with it.
        let params = fake_params();
        for (offset, value) in [
            (params.sq_off.ring_entries, SQ_ENTRIES / 2),
            (params.sq_off.ring_mask, SQ_ENTRIES / 2 - 1),
            (params.cq_off.ring_entries, CQ_ENTRIES / 2),
            (params.cq_off.ring_mask, CQ_ENTRIES / 2 - 1),
        ] {
            let word = ring.word(offset);
            let correct = word.swap(value, Ordering::Relaxed);
            check(fake_params());
            word.store(correct, Ordering::Relaxed);
        }
        let mut params = fake_params();
        params.sq_entries = 3;
        ring.word(params.sq_off.ring_entries)
            .store(3, Ordering::Relaxed);
        ring.word(params.sq_off.ring_mask)
            .store(2, Ordering::Relaxed);
        check(params);

        // The same for the CQ, with the SQ words restored so only the CQ's
        // check can reject the layout.
        let mut params = fake_params();
        ring.word(params.sq_off.ring_entries)
            .store(SQ_ENTRIES, Ordering::Relaxed);
        ring.word(params.sq_off.ring_mask)
            .store(SQ_ENTRIES - 1, Ordering::Relaxed);
        params.cq_entries = 3;
        ring.word(params.cq_off.ring_entries)
            .store(3, Ordering::Relaxed);
        ring.word(params.cq_off.ring_mask)
            .store(2, Ordering::Relaxed);
        check(params);
    }

    /// A setup the kernel rejects returns its error.
    #[test]
    fn test_ring_setup_reports_the_kernels_error() {
        let error = IoUring::new(0).err().expect("a zero-entry ring was set up");
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    }

    /// A mapping the kernel refuses fails instead of yielding the failure
    /// address, and a dropped mapping is gone.
    #[test]
    fn test_mmap_reports_failure_and_unmaps_on_drop() {
        // A mapping the kernel refuses fails.
        let null = std::fs::File::open("/dev/null").unwrap().into();
        assert!(Mmap::new(&null, 4096, 0).is_err());

        // A memfd that only this test maps.
        let name = c"commonware_iouring_mmap_test";
        // SAFETY: The name is a valid C string, and the call creates a new
        // descriptor that nothing else owns.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: `fd` is an open memfd.
        assert_eq!(unsafe { libc::ftruncate(fd.as_raw_fd(), 4096) }, 0);

        // Only this mapping maps the memfd, whatever else the process maps.
        let mapped = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .contains(name.to_str().unwrap())
        };

        // The mapping is visible while it lives and gone once dropped.
        let mapping = Mmap::new(&fd, 4096, 0).unwrap();
        assert!(mapped());
        drop(mapping);
        assert!(!mapped());
    }

    /// A setup whose SQE mapping fails returns the error and leaves no slot
    /// registered.
    #[test]
    fn test_failed_setup_leaves_no_slot() {
        // The lowest free slot, which the kernel gives the next ring.
        let slot = IoUring::new(8).unwrap().slot();

        // The second mapping fails, after the first succeeded.
        fail_map(IORING_OFF_SQES);
        let error = IoUring::new(8).err().unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));

        // The next ring takes the same slot.
        let ring = IoUring::new(8).unwrap();
        assert_eq!(ring.slot(), slot, "a failed setup left a slot registered");
    }

    /// A timeout converts field by field and clamps at [`MAX_TIMEOUT_SECS`].
    #[test]
    fn test_timespec_clamps() {
        // Seconds and nanoseconds carry over unchanged.
        let ts = timespec(Duration::new(3, 999_999_999));
        assert_eq!((ts.tv_sec, ts.tv_nsec), (3, 999_999_999));

        // The bound itself still fits.
        let max = MAX_TIMEOUT_SECS.cast_signed();
        let ts = timespec(Duration::new(MAX_TIMEOUT_SECS, 1));
        assert_eq!((ts.tv_sec, ts.tv_nsec), (max, 1));

        // Longer durations clamp the seconds and keep the nanoseconds.
        let ts = timespec(Duration::new(MAX_TIMEOUT_SECS + 1, 7));
        assert_eq!((ts.tv_sec, ts.tv_nsec), (max, 7));
        let ts = timespec(Duration::MAX);
        assert_eq!((ts.tv_sec, ts.tv_nsec), (max, 999_999_999));

        // The kernel can add the longest timeout to a clock that has run as
        // long again without overflowing its nanosecond count.
        let nanos = max * 1_000_000_000 + 999_999_999;
        assert!(nanos.checked_mul(2).is_some());
    }

    /// A submission that stops at an SQE the kernel rejects consumes exactly
    /// the SQEs up to and including that one. The next enter submits the rest
    /// and a later push, and each completes once.
    #[test]
    fn test_ring_resubmits_the_unconsumed_suffix() {
        let mut ring = IoUring::new(4).unwrap();
        let word = AtomicU32::new(0);
        for rejected in [0u32, 1] {
            // Invalid futex2 flags fail the wait's preparation, which ends the
            // submission after it.
            let invalid = SqueueEntry::futex_wait(word.as_ptr(), 0, u64::MAX, u32::MAX);
            let mut sq = ring.submission();
            for user_data in 1..=4 {
                let sqe = if user_data == u64::from(rejected) + 1 {
                    invalid.with_user_data(user_data)
                } else {
                    nop(user_data)
                };
                // SAFETY: NOPs refer to no resources, and the kernel rejects
                // the wait before it reads the word.
                unsafe { sq.push(&sqe) };
            }

            // The kernel stops after the rejected SQE, which it completes with
            // an error, and the rest stay staged.
            let consumed = rejected + 1;
            assert_eq!(ring.submit().unwrap(), consumed);
            assert_eq!(ring.submission().len(), 4 - consumed as usize);

            // With SQ_REWIND, neither the kernel nor the writer moved the
            // shared SQ head or tail.
            assert_eq!(sq_cursors(&ring), (0, 0));
            let mut completed: Vec<_> = ring
                .completion()
                .map(|cqe| (cqe.user_data(), cqe.result()))
                .collect();
            completed.sort_unstable();
            let mut expected: Vec<_> = (1..u64::from(consumed)).map(|nop| (nop, 0)).collect();
            expected.push((u64::from(consumed), -libc::EINVAL));
            assert_eq!(completed, expected);

            // The next enter submits the rest and a later push.
            // SAFETY: A NOP refers to no resources.
            unsafe { ring.submission().push(&nop(5)) };
            assert_eq!(ring.submit().unwrap(), 5 - consumed);
            assert!(ring.submission().is_empty());
            assert_eq!(sq_cursors(&ring), (0, 0));

            // Each of them completes once.
            let mut completed: Vec<_> = ring.completion().map(|cqe| cqe.user_data()).collect();
            completed.sort_unstable();
            assert_eq!(completed, (u64::from(consumed) + 1..=5).collect::<Vec<_>>());
        }
    }

    /// A submission the kernel cuts short skips GETEVENTS, so the ring runs
    /// the skipped task work itself, and a completion that waited for it is
    /// posted.
    #[test]
    fn test_short_submission_still_runs_task_work() {
        // The receive's buffer outlives any receive the test leaves pending.
        static BYTE: AtomicU8 = AtomicU8::new(0);

        let mut ring = IoUring::new(4).unwrap();

        // A receive arms its poll on a socket without data.
        let (socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let recv = SqueueEntry::recv(socket.as_raw_fd(), BYTE.as_ptr(), 1);
        // SAFETY: The buffer is one static, writable byte that nothing else
        // reads or writes while the receive is pending, and the kernel holds
        // its own reference to the socket once it accepts the receive.
        unsafe { ring.submission().push(&recv.with_user_data(1)) };
        assert_eq!(ring.submit().unwrap(), 1);

        // Data arrives, which queues the receive's completion as deferred task
        // work.
        std::io::Write::write_all(&mut peer, b"x").unwrap();
        assert!(ring.completion().is_empty());

        // A rejected wait ends the next submission before a NOP behind it.
        let word = AtomicU32::new(0);
        let invalid = SqueueEntry::futex_wait(word.as_ptr(), 0, u64::MAX, u32::MAX);
        // SAFETY: The kernel rejects the wait before it reads the word, and a
        // NOP refers to no resources.
        unsafe {
            let mut sq = ring.submission();
            sq.push(&invalid.with_user_data(2));
            sq.push(&nop(3));
        }
        assert_eq!(ring.submit_and_get_events().unwrap(), 1);

        // The receive completed anyway, beside the rejected wait, and the NOP
        // stays staged.
        let mut completed: Vec<_> = ring
            .completion()
            .map(|cqe| (cqe.user_data(), cqe.result()))
            .collect();
        completed.sort_unstable();
        assert_eq!(completed, [(1, 1), (2, -libc::EINVAL)]);
        assert_eq!(ring.submission().len(), 1);
    }

    /// A vectored send to a socket whose peer has closed fails with `EPIPE`
    /// and raises no `SIGPIPE`.
    #[test]
    fn test_send_vectored_to_a_closed_peer_raises_no_sigpipe() {
        // Block SIGPIPE on this thread, which submits the send, so the kernel
        // queues a raised SIGPIPE here instead of discarding it as ignored.
        let mut set = mem::MaybeUninit::<libc::sigset_t>::zeroed();
        let mut old = mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: Both pointers refer to signal sets owned by this frame, and
        // `set` starts zeroed because `sigemptyset` may write only its
        // leading words.
        let set = unsafe {
            assert_eq!(libc::sigemptyset(set.as_mut_ptr()), 0);
            assert_eq!(libc::sigaddset(set.as_mut_ptr(), libc::SIGPIPE), 0);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), old.as_mut_ptr()),
                0
            );
            set.assume_init()
        };

        // Close the peer, then send two buffers to it.
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(right);
        let (first, second) = (*b"abc", *b"de");
        let iovecs = [
            libc::iovec {
                iov_base: first.as_ptr().cast_mut().cast(),
                iov_len: first.len(),
            },
            libc::iovec {
                iov_base: second.as_ptr().cast_mut().cast(),
                iov_len: second.len(),
            },
        ];
        let mut ring = IoUring::new(4).unwrap();
        let send = SqueueEntry::send_vectored(left.as_raw_fd(), iovecs.as_ptr(), 2);
        // SAFETY: The socket, the iovecs, and the buffers outlive the wait for
        // the send's completion below.
        unsafe { ring.submission().push(&send.with_user_data(1)) };
        assert_eq!(ring.submit_and_wait(None, true).unwrap(), 1);
        let results: Vec<_> = ring.completion().map(|cqe| cqe.result()).collect();

        // Take a pending SIGPIPE, if any, before restoring the mask, so a
        // failure cannot kill the test process.
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `set` and `timeout` are valid, the null info pointer is
        // allowed, and `old` was filled by the first `pthread_sigmask`.
        let raised = unsafe {
            let raised = libc::sigtimedwait(&raw const set, ptr::null_mut(), &raw const timeout);
            libc::pthread_sigmask(libc::SIG_SETMASK, old.as_ptr(), ptr::null_mut());
            raised == libc::SIGPIPE
        };

        // The kernel accepted the flag and ran the write, which found the
        // peer gone without raising SIGPIPE.
        assert_eq!(results, [-libc::EPIPE]);
        assert!(!raised, "the send raised SIGPIPE");
    }

    /// A wait that times out after a positive submission reports the
    /// submission instead of the timeout, so the submitted SQE leaves the
    /// queue.
    #[test]
    fn test_ring_counts_a_submission_whose_wait_fails() {
        // The wait's futex key outlives any wait the test leaves queued.
        static WORD: AtomicU32 = AtomicU32::new(0);
        const FUTEX2_PRIVATE_U32: u32 = 0x02 | libc::FUTEX_PRIVATE_FLAG as u32;

        // Stage a futex wait that nothing will wake.
        let mut ring = IoUring::new(4).unwrap();
        let wait =
            SqueueEntry::futex_wait(WORD.as_ptr(), 0, u64::from(u32::MAX), FUTEX2_PRIVATE_U32);
        // SAFETY: The word is static.
        unsafe { ring.submission().push(&wait.with_user_data(7)) };

        // The enter submits it and then times out waiting.
        let submitted = ring.submit_and_wait(Some(Duration::from_millis(1)), true);

        // It reports the submission, the SQE left the queue, and no CQE was
        // posted.
        assert_eq!(submitted.unwrap(), 1);
        assert!(ring.submission().is_empty());
        assert!(ring.completion().is_empty());
    }

    /// An enter that fails before submitting keeps every staged SQE, and the
    /// next enter submits each once.
    #[test]
    fn test_ring_keeps_staged_entries_when_enter_fails() {
        let mut ring = IoUring::new(4).unwrap();
        // SAFETY: NOPs refer to no resources.
        unsafe {
            let mut sq = ring.submission();
            sq.push(&nop(1));
            sq.push(&nop(2));
        }

        // An enter through a slot that names no ring fails before
        // submission. This thread holds one ring, so slot 15 is empty.
        let slot = mem::replace(&mut ring.slot, 15);
        let error = ring.submit().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        assert_eq!(ring.submission().len(), 2);
        assert!(ring.completion().is_empty());

        // Through its own slot again, the next enter submits both.
        ring.slot = slot;
        assert_eq!(ring.submit().unwrap(), 2);
        let mut completed: Vec<_> = ring.completion().map(|cqe| cqe.user_data()).collect();
        completed.sort_unstable();
        assert_eq!(completed, [1, 2]);
    }

    /// A ring is neither `Send` nor `Sync`, so it stays on the thread whose
    /// ring table names it.
    #[test]
    fn test_ring_stays_on_its_thread() {
        /// Resolving the check is ambiguous exactly when the type is `Send`,
        /// since both implementations then match.
        trait AmbiguousIfSend<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSend<()> for T {}
        struct SendMarker;
        impl<T: ?Sized + Send> AmbiguousIfSend<SendMarker> for T {}

        /// Resolving the check is ambiguous exactly when the type is `Sync`.
        trait AmbiguousIfSync<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSync<()> for T {}
        struct SyncMarker;
        impl<T: ?Sized + Sync> AmbiguousIfSync<SyncMarker> for T {}

        // These resolve only because the ring is neither Send nor Sync.
        let _ = <IoUring as AmbiguousIfSend<_>>::check;
        let _ = <IoUring as AmbiguousIfSync<_>>::check;
    }

    /// A thread registers at most sixteen rings, so a seventeenth fails to
    /// set up. A dropped ring frees only its own slot, which the next ring
    /// takes, and the others keep entering through theirs.
    #[test]
    fn test_seventeenth_ring_on_a_thread_fails() {
        // Sixteen rings fill the thread's table.
        let mut rings: Vec<_> = (0..16).map(|_| IoUring::new(1).unwrap()).collect();

        // A seventeenth fails to register.
        let error = IoUring::new(1)
            .err()
            .expect("a seventeenth ring registered");
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert!(error.to_string().contains("16 io_uring rings"), "{error}");

        // Dropping one ring frees its slot, which the next ring takes.
        let freed = rings.remove(5);
        let slot = freed.slot();
        drop(freed);
        rings.push(IoUring::new(1).unwrap());
        assert_eq!(rings.last().unwrap().slot(), slot);

        // Every ring still enters through its own slot.
        for ring in &mut rings {
            // SAFETY: A NOP refers to no resources.
            unsafe { ring.submission().push(&nop(1)) };
            assert_eq!(ring.submit_and_wait(None, true).unwrap(), 1);
            assert_eq!(ring.completion().count(), 1);
        }
    }

    /// A timed wait on an empty ring times out after its timeout.
    #[test]
    fn test_ring_timed_wait_times_out() {
        // Nothing is staged or in flight, so no completion can arrive.
        let mut ring = IoUring::new(4).unwrap();
        let timeout = Duration::from_millis(20);
        let start = std::time::Instant::now();

        // The wait fails with ETIME once the timeout passes.
        let error = ring.submit_and_wait(Some(timeout), false).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ETIME));
        assert!(start.elapsed() >= timeout);

        // It was bounded through EXT_ARG and did not count as iowait.
        let enter = last_enter().unwrap();
        assert!(enter.timed && enter.no_iowait);
    }

    /// Golden tests of the SQE encoders, which touch no kernel state.
    #[commonware_macros::test_group("miri")]
    mod squeue_entry {
        use super::*;

        /// Distinctive descriptor.
        const FD: RawFd = 0x0102_0304;
        /// Distinctive `user_data`.
        const USER_DATA: u64 = 0xA1A2_A3A4_A5A6_A7A8;
        /// Distinctive length.
        const LEN: u32 = 0x1112_1314;

        /// [`LEN`] as an encoder argument.
        const LEN_ARG: usize = LEN as usize;
        /// Distinctive offset.
        const OFFSET: u64 = 0x2122_2324_2526_2728;
        /// Distinctive `RWF_*` flags.
        const RW_FLAGS: i32 = 0x31;
        /// Distinctive address, cut to the pointer width, never dereferenced.
        const ADDR: usize = 0x4142_4344_4546_4748_u64 as usize;

        /// A pointer to `ADDR`, which no test dereferences.
        const fn ptr<T>() -> *mut T {
            std::ptr::without_provenance_mut(ADDR)
        }

        /// The 64 bytes of `sqe`.
        fn image(sqe: SqueueEntry) -> [u8; 64] {
            // SAFETY: `SqueueEntry` is `repr(C)` and 64 bytes, made only of integer fields
            // whose offsets leave no padding, so every byte is initialized.
            unsafe { mem::transmute::<SqueueEntry, [u8; 64]>(sqe) }
        }

        /// The uapi image of an entry, built from the kernel's field offsets
        /// independently of [`SqueueEntry`].
        struct Expected([u8; 64]);

        impl Expected {
            /// An image with `opcode` at 0, `fd` at 4, `user_data` at 32, and every
            /// other byte zero.
            fn new(opcode: u8, fd: i32, user_data: u64) -> Self {
                let mut expected = Self([0; 64]);
                expected.0[0] = opcode;
                expected
                    .put(4, &fd.to_ne_bytes())
                    .put(32, &user_data.to_ne_bytes())
            }

            /// Write `bytes` at `offset`.
            fn put(mut self, offset: usize, bytes: &[u8]) -> Self {
                self.0[offset..offset + bytes.len()].copy_from_slice(bytes);
                self
            }

            /// Write `off` at 8.
            fn off(self, off: u64) -> Self {
                self.put(8, &off.to_ne_bytes())
            }

            /// Write `addr` at 16.
            fn addr(self, addr: u64) -> Self {
                self.put(16, &addr.to_ne_bytes())
            }

            /// Write `len` at 24.
            fn len(self, len: u32) -> Self {
                self.put(24, &len.to_ne_bytes())
            }

            /// Write the per-opcode flags at 28.
            fn op_flags(self, flags: u32) -> Self {
                self.put(28, &flags.to_ne_bytes())
            }

            /// Write `addr3` at 48.
            fn addr3(self, addr3: u64) -> Self {
                self.put(48, &addr3.to_ne_bytes())
            }

            /// Assert that `sqe` has exactly this image.
            #[track_caller]
            fn check(self, sqe: SqueueEntry) {
                assert_eq!(image(sqe), self.0);
            }
        }

        #[test]
        fn test_read() {
            Expected::new(22, FD, USER_DATA)
                .off(OFFSET)
                .addr(ADDR as u64)
                .len(LEN)
                .op_flags(0x31)
                .check(
                    SqueueEntry::read(FD, ptr(), LEN_ARG, OFFSET, RW_FLAGS)
                        .with_user_data(USER_DATA),
                );
        }

        #[test]
        fn test_write() {
            Expected::new(23, FD, USER_DATA)
                .off(OFFSET)
                .addr(ADDR as u64)
                .len(LEN)
                .op_flags(0x31)
                .check(
                    SqueueEntry::write(FD, ptr(), LEN_ARG, OFFSET, RW_FLAGS)
                        .with_user_data(USER_DATA),
                );
        }

        #[test]
        fn test_writev() {
            Expected::new(2, FD, USER_DATA)
                .off(OFFSET)
                .addr(ADDR as u64)
                .len(7)
                .op_flags(0x31)
                .check(
                    SqueueEntry::writev(FD, ptr(), 7, OFFSET, RW_FLAGS).with_user_data(USER_DATA),
                );
        }

        #[test]
        fn test_send_vectored() {
            // A socket write at offset zero with RWF_NOSIGNAL.
            Expected::new(2, FD, USER_DATA)
                .addr(ADDR as u64)
                .len(7)
                .op_flags(0x100)
                .check(SqueueEntry::send_vectored(FD, ptr(), 7).with_user_data(USER_DATA));
        }

        /// Reads, writes, sends, and receives carry at most `i32::MAX` bytes,
        /// since sends and receives reject larger lengths.
        #[test]
        fn test_lengths_are_capped() {
            // Each requested length and the length the entry carries.
            let max = i32::MAX as usize;
            for (len, encoded) in [
                (max - 1, i32::MAX as u32 - 1),
                (max, i32::MAX as u32),
                (max + 1, i32::MAX as u32),
                (u32::MAX as usize, i32::MAX as u32),
                ((u32::MAX as usize).saturating_add(1), i32::MAX as u32),
                (usize::MAX, i32::MAX as u32),
            ] {
                for sqe in [
                    SqueueEntry::read(FD, ptr(), len, 0, 0),
                    SqueueEntry::write(FD, ptr(), len, 0, 0),
                    SqueueEntry::send(FD, ptr(), len),
                    SqueueEntry::recv(FD, ptr(), len),
                ] {
                    assert_eq!(sqe.len(), encoded, "length {len}");
                }
            }
        }

        #[test]
        fn test_send() {
            Expected::new(26, FD, USER_DATA)
                .addr(ADDR as u64)
                .len(LEN)
                .check(SqueueEntry::send(FD, ptr(), LEN_ARG).with_user_data(USER_DATA));
        }

        #[test]
        fn test_recv() {
            Expected::new(27, FD, USER_DATA)
                .addr(ADDR as u64)
                .len(LEN)
                .check(SqueueEntry::recv(FD, ptr(), LEN_ARG).with_user_data(USER_DATA));
        }

        #[test]
        fn test_fdatasync() {
            Expected::new(3, FD, USER_DATA)
                .op_flags(1)
                .check(SqueueEntry::fdatasync(FD).with_user_data(USER_DATA));
        }

        #[test]
        fn test_ftruncate() {
            Expected::new(55, FD, USER_DATA)
                .off(OFFSET)
                .check(SqueueEntry::ftruncate(FD, OFFSET).with_user_data(USER_DATA));
        }

        #[test]
        fn test_connect() {
            Expected::new(16, FD, USER_DATA)
                .off(28)
                .addr(ADDR as u64)
                .check(SqueueEntry::connect(FD, ptr(), 28).with_user_data(USER_DATA));
        }

        #[test]
        fn test_poll_add() {
            let events = if cfg!(target_endian = "big") {
                0x0002_0001
            } else {
                0x0001_0002
            };
            Expected::new(6, FD, USER_DATA)
                .op_flags(events)
                .check(SqueueEntry::poll_add(FD, 0x0001_0002).with_user_data(USER_DATA));
        }

        #[test]
        fn test_poll32_events_swaps_halves_only_on_big_endian() {
            assert_eq!(poll32_events(0x0001_0002, false), 0x0001_0002);
            assert_eq!(poll32_events(0x0001_0002, true), 0x0002_0001);
            assert_eq!(poll32_events(libc::POLLIN as u32, true), 0x0001_0000);
        }

        #[test]
        fn test_futex_wait() {
            // A mask other than all ones reaches addr3 unchanged, and the futex2
            // flags fill the descriptor field.
            for mask in [0b10, u64::from(u32::MAX)] {
                Expected::new(51, 0x82, USER_DATA)
                    .off(0x5152_5354)
                    .addr(ADDR as u64)
                    .addr3(mask)
                    .check(
                        SqueueEntry::futex_wait(ptr(), 0x5152_5354, mask, 0x82)
                            .with_user_data(USER_DATA),
                    );
            }
        }

        #[test]
        fn test_async_cancel() {
            Expected::new(14, -1, USER_DATA)
                .addr(OFFSET)
                .check(SqueueEntry::async_cancel(OFFSET).with_user_data(USER_DATA));

            // CQE_SKIP_SUCCESS is bit 6 of the flags byte at offset 1.
            Expected::new(14, -1, USER_DATA)
                .put(1, &[1 << 6])
                .addr(OFFSET)
                .check(
                    SqueueEntry::async_cancel(OFFSET)
                        .with_flags(SqueueFlags::SKIP_SUCCESS)
                        .with_user_data(USER_DATA),
                );
        }
    }
}
