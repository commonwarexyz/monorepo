//! Operating system services for reserving, committing and discarding address space.
//!
//! The allocator manages one large mapping that it reserves at start-up. Everything it needs from
//! the OS is a handful of calls on that mapping, and Linux and macOS differ in only a few of them.
//!
//! | Operation        | Linux                               | macOS                            |
//! | ---------------- | ----------------------------------- | -------------------------------- |
//! | [`reserve`]      | `mmap`, `PROT_NONE`, `MAP_NORESERVE` | `mmap` with `MAP_NORESERVE`      |
//! | [`commit`]       | `mprotect` to read-write            | not needed                       |
//! | [`advise_huge`]  | `madvise(MADV_HUGEPAGE)`            | nothing, there is no THP         |
//! | [`advise_small`] | `madvise(MADV_NOHUGEPAGE)`          | nothing                          |
//! | [`populate`]     | `MADV_POPULATE_WRITE`, else touch   | touch every page                 |
//! | [`lock`]         | `mlock`                             | `mlock`                          |
//! | [`discard`]      | `MADV_DONTNEED`, reads as zeros     | `MADV_FREE_REUSABLE`, not zeroed |
//! | [`reuse`]        | nothing                             | `MADV_FREE_REUSE`                |
//!
//! A reservation is anonymous memory that the kernel only backs with physical pages when they are
//! first touched, so it costs address space and nothing else. On Linux it starts out inaccessible
//! and is committed in steps, as the `frontier` module describes, and elsewhere it is read-write
//! from the start. A region that is backed up front is read-write from the start everywhere.
//! Under Miri only the reservation exists, it is always read-write, and every hint does nothing.

use core::ptr::NonNull;

#[cfg(not(unix))]
compile_error!("bcmalloc supports Linux and macOS only");

/// Reserves `len` bytes of zeroed, lazily backed memory, which is read-write if `accessible` and
/// otherwise cannot be read or written until it is [committed](commit).
///
/// The mapping is page aligned. If the kernel refuses, for example because the address space or
/// a limit on locked memory is exhausted, the error is its `errno`.
pub(crate) fn reserve(len: usize, accessible: bool) -> Result<NonNull<u8>, libc::c_int> {
    #[allow(unused_mut)]
    let mut flags = libc::MAP_PRIVATE | libc::MAP_ANON;
    // The kernel must not charge the whole reservation against the commit limit. Under the
    // heuristic overcommit mode the flag also lets a single step be larger than the memory
    // there is, as one mapping of that size always could.
    #[cfg(not(miri))]
    {
        flags |= libc::MAP_NORESERVE;
    }
    // Miri has no memory protection, so its reservations are always accessible.
    let protection = if accessible || cfg!(miri) {
        libc::PROT_READ | libc::PROT_WRITE
    } else {
        libc::PROT_NONE
    };
    // SAFETY: an anonymous mapping at a kernel-chosen address cannot alias existing memory.
    let ptr = unsafe { libc::mmap(core::ptr::null_mut(), len, protection, flags, -1, 0) };
    if ptr == libc::MAP_FAILED {
        return Err(errno());
    }
    NonNull::new(ptr.cast()).ok_or(libc::ENOMEM)
}

/// Makes `len` bytes at `ptr` of a reservation readable and writable, and returns whether the
/// kernel agreed. It refuses when the memory would exceed a commit or data limit. Memory that is
/// accessible already keeps its contents, so committing a range twice, or from two threads at
/// once, is harmless.
///
/// # Safety
///
/// The range must lie within a live reservation and be page aligned.
pub(crate) unsafe fn commit(ptr: *mut u8, len: usize) -> bool {
    #[cfg(not(miri))]
    {
        // SAFETY: forwarded from the caller, and making memory accessible changes no contents.
        unsafe { libc::mprotect(ptr.cast(), len, libc::PROT_READ | libc::PROT_WRITE) == 0 }
    }
    #[cfg(miri)]
    {
        let _ = (ptr, len);
        true
    }
}

/// Whether the page at `ptr` is backed by physical memory right now. Where the system cannot
/// say, it is not.
///
/// # Safety
///
/// The page must lie within a live reservation, and `ptr` must be page aligned.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
pub(crate) unsafe fn resident(ptr: *mut u8) -> bool {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let mut status = 0_u8;
        // SAFETY: forwarded from the caller, and the status has room for the one page asked about.
        let known = unsafe { libc::mincore(ptr.cast(), 1, &raw mut status) == 0 };
        known && status & 1 == 1
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        let _ = ptr;
        false
    }
}

/// The size of a page of memory in bytes.
pub(crate) fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page).unwrap_or(4096).max(4096)
}

/// The calling thread's `errno`.
fn errno() -> libc::c_int {
    // SAFETY: the location is the calling thread's errno, valid for as long as the thread lives.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location()
    }
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error()
    }
}

/// Sets the calling thread's `errno` to `value`.
fn set_errno(value: libc::c_int) {
    // SAFETY: the location is the calling thread's errno, valid for as long as the thread lives.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = value;
    }
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = value;
    }
}

/// Puts the calling thread's `errno` back as it was when made, once dropped.
///
/// A free through a heap or through the global allocator must leave the caller's errno as it was,
/// so every path of such a free that can reach the operating system holds one, made directly or by
/// [`keeping_errno`]. The wrappers of system calls in this module do not save errno themselves.
pub(crate) struct KeepErrno(libc::c_int);

impl KeepErrno {
    pub(crate) fn new() -> Self {
        Self(errno())
    }
}

impl Drop for KeepErrno {
    fn drop(&mut self) {
        set_errno(self.0);
    }
}

/// Runs `op` while holding a [`KeepErrno`]. It is out of line, so a caller that runs `op` on only
/// some of its paths keeps no register for errno on the others.
#[inline(never)]
pub(crate) fn keeping_errno<T>(op: impl FnOnce() -> T) -> T {
    let _errno = KeepErrno::new();
    op()
}

/// Returns a reservation to the OS.
///
/// # Safety
///
/// `ptr` and `len` must be exactly the pair returned by and passed to [`reserve`], and nothing
/// may use the memory afterwards.
pub(crate) unsafe fn release(ptr: NonNull<u8>, len: usize) {
    // SAFETY: forwarded from the caller.
    let result = unsafe { libc::munmap(ptr.as_ptr().cast(), len) };
    debug_assert_eq!(result, 0, "munmap failed");
}

/// Asks the kernel to back the range with transparent huge pages where it can.
///
/// # Safety
///
/// The range must lie within a live reservation.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux makes a system call here"
    )
)]
pub(crate) unsafe fn advise_huge(ptr: NonNull<u8>, len: usize) {
    #[cfg(all(target_os = "linux", not(miri)))]
    // SAFETY: forwarded from the caller, and the advice never changes memory contents.
    unsafe {
        libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_HUGEPAGE);
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    let _ = (ptr, len);
}

/// Asks the kernel not to back the range with transparent huge pages of any size.
///
/// # Safety
///
/// The range must lie within a live reservation.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux makes a system call here"
    )
)]
pub(crate) unsafe fn advise_small(ptr: NonNull<u8>, len: usize) {
    #[cfg(all(target_os = "linux", not(miri)))]
    // SAFETY: forwarded from the caller, and the advice never changes memory contents.
    unsafe {
        libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_NOHUGEPAGE);
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    let _ = (ptr, len);
}

/// Whether the system backs ordinary memory with 2 MiB transparent huge pages without being
/// asked, which is what the setting `always` means. It reads one small file and allocates
/// nothing.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux reads the system here"
    )
)]
pub(crate) fn huge_pages_always() -> bool {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let mut buffer = [0_u8; 64];
        let read = read_file(c"/sys/kernel/mm/transparent_hugepage/enabled", &mut buffer);
        // The file lists every setting with the current one in brackets.
        buffer[..read]
            .windows(8)
            .any(|window| window == b"[always]")
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        false
    }
}

/// Reads the start of the file at `path` into `buffer` and returns how many bytes it read, or
/// zero if the file cannot be read. It allocates nothing.
#[cfg(all(target_os = "linux", not(miri)))]
fn read_file(path: &core::ffi::CStr, buffer: &mut [u8]) -> usize {
    // SAFETY: the path is a valid C string and the buffer is ours.
    let read = unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return 0;
        }
        let read = libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len());
        libc::close(fd);
        read
    };
    usize::try_from(read).unwrap_or(0)
}

/// Backs every page of the range with physical memory now instead of on first touch, and leaves
/// its contents as they are. Returns whether the range was populated.
///
/// On Linux, falls back to touching every page only when the kernel rejects
/// `MADV_POPULATE_WRITE` with `EINVAL` (kernels before 5.14). Any other error (such as `ENOMEM`
/// or `EACCES`) stops without touching pages and leaves `errno` unchanged.
///
/// # Safety
///
/// The range must lie within a live reservation, be accessible, and have no other thread using
/// it, because the fallback path reads and rewrites the first byte of every page.
#[cfg(not(miri))]
pub(crate) unsafe fn populate(ptr: NonNull<u8>, len: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        let saved = errno();
        // SAFETY: forwarded from the caller. The kernel rejects the advice with EINVAL before
        // Linux 5.14; other failures mean the kernel could not back the pages.
        if unsafe { libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_POPULATE_WRITE) } == 0 {
            return true;
        }
        let err = errno();
        set_errno(saved);
        if err != libc::EINVAL {
            return false;
        }
    }
    for offset in (0..len).step_by(page_size()) {
        // SAFETY: the offset is inside the reservation, which is writable and ours alone.
        unsafe {
            let byte = ptr.as_ptr().add(offset);
            byte.write_volatile(byte.read_volatile());
        }
    }
    true
}

/// Backs every page of the range with physical memory now. Miri has no paging, so this does
/// nothing.
///
/// # Safety
///
/// Same contract as the non-Miri version.
#[cfg(miri)]
pub(crate) unsafe fn populate(_ptr: NonNull<u8>, _len: usize) -> bool {
    true
}

/// Pins the range in RAM so it is never swapped out. Returns whether the kernel agreed, which
/// depends on `RLIMIT_MEMLOCK`.
///
/// # Safety
///
/// The range must lie within a live reservation.
pub(crate) unsafe fn lock(ptr: NonNull<u8>, len: usize) -> bool {
    #[cfg(not(miri))]
    {
        // SAFETY: forwarded from the caller.
        unsafe { libc::mlock(ptr.as_ptr().cast(), len) == 0 }
    }
    #[cfg(miri)]
    {
        let _ = (ptr, len);
        false
    }
}

/// What the kernel did with the pages of a [`discard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Discard {
    /// The pages went back.
    Done,
    /// The pages are locked in memory, so they stay, and asking again would be refused again.
    Locked,
    /// The pages stay for a reason that may pass, such as a kernel that is short of memory.
    Busy,
}

#[cfg(test)]
std::thread_local! {
    /// What the calling thread's next [`discard`] reports instead of asking the kernel.
    pub(crate) static NEXT_DISCARD: core::cell::Cell<Option<Discard>> =
        const { core::cell::Cell::new(None) };
}

/// Whether pages that [`discard`] gave back read as zeros when next touched.
pub(crate) const DISCARD_ZEROES: bool = cfg!(all(target_os = "linux", not(miri)));

/// Tells the kernel the contents of the range are no longer needed, so it may reclaim the physical
/// pages. The range stays mapped and usable. Reading it afterwards returns zeros on Linux and
/// either the old contents or zeros on macOS. Returns what the kernel did. Pages that stay keep
/// their contents.
///
/// # Safety
///
/// The range must lie within a live reservation, start on a page and be whole pages, since the
/// kernel acts on whole pages, and no live allocation may overlap it.
#[must_use]
pub(crate) unsafe fn discard(ptr: NonNull<u8>, len: usize) -> Discard {
    #[cfg(test)]
    if let Some(injected) = NEXT_DISCARD.with(core::cell::Cell::take) {
        return injected;
    }
    #[cfg(not(miri))]
    {
        #[cfg(target_os = "linux")]
        const ADVICE: libc::c_int = libc::MADV_DONTNEED;
        // The reusable advice takes the pages out of the process's footprint at once, where the
        // plain free advice waits for memory pressure. It must be undone by [`reuse`].
        #[cfg(target_os = "macos")]
        const ADVICE: libc::c_int = libc::MADV_FREE_REUSABLE;
        // SAFETY: forwarded from the caller.
        if unsafe { libc::madvise(ptr.as_ptr().cast(), len, ADVICE) } == 0 {
            return Discard::Done;
        }
        // The kernel answers EINVAL for pages that are locked in memory, and nothing else can
        // make whole pages of a live reservation invalid.
        if errno() == libc::EINVAL {
            Discard::Locked
        } else {
            Discard::Busy
        }
    }
    // Miri has no pages to give back, and does not take discarded memory for zeros.
    #[cfg(miri)]
    {
        let _ = (ptr, len);
        Discard::Done
    }
}

/// Prepares pages that [`discard`] gave back for use again. Linux needs nothing, because the pages
/// come back zeroed on first touch. On macOS this restores the accounting of the pages.
///
/// # Safety
///
/// The range must lie within a live reservation and belong to the caller.
#[cfg_attr(
    not(all(target_os = "macos", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only macOS makes a system call here"
    )
)]
pub(crate) unsafe fn reuse(ptr: NonNull<u8>, len: usize) {
    #[cfg(all(target_os = "macos", not(miri)))]
    // SAFETY: forwarded from the caller.
    unsafe {
        libc::madvise(ptr.as_ptr().cast(), len, libc::MADV_FREE_REUSE);
    }
    #[cfg(not(all(target_os = "macos", not(miri))))]
    let _ = (ptr, len);
}

/// A monotonic clock in milliseconds, cheap enough to read on the paths that free chunks.
///
/// On aarch64 it reads the architected counter, which takes no system call and ticks at a fixed
/// rate on both supported systems. Elsewhere it asks for the coarse clock where there is one.
pub(crate) fn monotonic_ms() -> u64 {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        let (ticks, frequency): (u64, u64);
        // SAFETY: both registers are readable from user space and reading them has no effects.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) ticks,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) frequency,
                options(nomem, nostack, preserves_flags)
            );
        }
        ticks / (frequency / 1000).max(1)
    }
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    {
        #[cfg(target_os = "linux")]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_COARSE;
        #[cfg(not(target_os = "linux"))]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the pointer is valid for the call.
        unsafe { libc::clock_gettime(CLOCK, &raw mut now) };
        now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
    }
}

/// A monotonic clock in nanoseconds, for bounding how long a piece of work takes.
pub(crate) fn monotonic_ns() -> u64 {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        let (ticks, frequency): (u64, u64);
        // SAFETY: both registers are readable from user space and reading them has no effects.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) ticks,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) frequency,
                options(nomem, nostack, preserves_flags)
            );
        }
        (u128::from(ticks) * 1_000_000_000 / u128::from(frequency.max(1))) as u64
    }
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the pointer is valid for the call.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
        now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
    }
}

/// How many bits the addresses that the system hands to this process have, judged from the
/// higher of two addresses: a variable on the calling thread's stack, and the random bytes that
/// the kernel put on the first stack of the process. Linux places that stack at the top of the
/// address space, which has 47 bits on x86-64 and from 39 to 48 on aarch64. A thread can run on
/// a stack that the program placed lower.
#[cfg(target_os = "linux")]
pub(crate) fn address_bits() -> u32 {
    let probe = 0_u8;
    let high = (&raw const probe).addr();
    // SAFETY: getauxval has no preconditions and answers zero for an entry that is not there.
    // Only the address of the bytes is used.
    #[cfg(not(miri))]
    let high = high.max(unsafe { libc::getauxval(libc::AT_RANDOM) } as usize);
    usize::BITS - high.leading_zeros()
}

/// How much more address space a limit on it leaves this process, or None if there is no limit.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn address_space_left() -> Option<usize> {
    let limit = soft_limit(libc::RLIMIT_AS as libc::c_int)?;
    // The first number of the file is the size of the address space in use, in pages.
    let mut buffer = [0_u8; 32];
    let read = read_file(c"/proc/self/statm", &mut buffer);
    let used = first_number(&buffer[..read]).saturating_mul(page_size());
    Some(limit.saturating_sub(used))
}

/// How much more memory this process may lock, or None if there is no limit or the system does
/// not say. What it has locked is read from the first 2048 bytes of its status. A process in
/// hundreds of groups has the line further down, and then counts as having locked nothing, which
/// is at worst too much.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
pub(crate) fn lockable_left() -> Option<usize> {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let limit = soft_limit(libc::RLIMIT_MEMLOCK as libc::c_int)?;
        let mut buffer = [0_u8; 2048];
        let read = read_file(c"/proc/self/status", &mut buffer);
        let locked = status_kilobytes(&buffer[..read], b"VmLck:").saturating_mul(1024);
        Some(limit.saturating_sub(locked))
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        None
    }
}

/// The soft limit on `resource` in bytes, or None if there is none. glibc gives resources a type
/// of their own and musl gives them `c_int`, so they come in as `c_int` and go out as either.
#[cfg(all(target_os = "linux", not(miri)))]
fn soft_limit(resource: libc::c_int) -> Option<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: the pointer is valid for the call.
    let known = unsafe { libc::getrlimit(resource as _, &raw mut limit) } == 0;
    (known && limit.rlim_cur != libc::RLIM_INFINITY)
        .then(|| usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX))
}

/// Whether the system counts memory against the program when it is committed, and not only when
/// it is touched, read from what `/proc/sys/vm/overcommit_memory` holds: only the strict mode 2
/// does. Anything but the two other modes counts as strict, which costs speed and no memory.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
const fn is_strict(overcommit: &[u8]) -> bool {
    !matches!(overcommit, b"0" | b"1" | b"0\n" | b"1\n")
}

/// Whether memory that is committed and never touched costs the program anything: whether the
/// system counts commits (strict overcommit). Where the system cannot say, it does.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux reads the system here"
    )
)]
pub(crate) fn counts_commit() -> bool {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let mut buffer = [0_u8; 8];
        let read = read_file(c"/proc/sys/vm/overcommit_memory", &mut buffer);
        is_strict(&buffer[..read])
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        true
    }
}

/// Whether a limit on the data of this process (`RLIMIT_DATA`) is set, which counts every
/// private mapping that can be written, touched or not.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
pub(crate) fn data_is_limited() -> bool {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        soft_limit(libc::RLIMIT_DATA as libc::c_int).is_some()
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        false
    }
}

/// The number that `text` starts with, or zero if it starts with none.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
fn first_number(text: &[u8]) -> usize {
    text.iter()
        .take_while(|byte| byte.is_ascii_digit())
        .fold(0_usize, |number, digit| {
            number
                .saturating_mul(10)
                .saturating_add(usize::from(digit - b'0'))
        })
}

/// The number of kilobytes on the line of a `/proc/self/status` that starts with `key`, or zero
/// if there is no such line.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
fn status_kilobytes(status: &[u8], key: &[u8]) -> usize {
    status
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(key))
        .map_or(0, |value| first_number(value.trim_ascii_start()))
}

/// How many CPUs are online, or 1 if the system does not say. It allocates nothing, so the
/// allocator can ask while it sets itself up.
#[cfg(not(feature = "loom"))]
pub(crate) fn online_cpus() -> usize {
    // SAFETY: sysconf has no preconditions.
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(cpus).unwrap_or(1).max(1)
}

/// How many NUMA nodes the machine has, counting from node 0. It is 1 where the system does not
/// say, the list of nodes has gaps, or the platform has no NUMA support to speak of.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux reads the system here"
    )
)]
pub(crate) fn numa_nodes() -> usize {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        // The kernel lists online nodes as ranges such as "0-3". Reading the file needs no
        // allocation, which matters because this runs inside the first allocation.
        let mut buffer = [0_u8; 64];
        let read = read_file(c"/sys/devices/system/node/online", &mut buffer);
        parse_node_list(&buffer[..read])
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        1
    }
}

/// The node count in a list like "0" or "0-3". Anything else, such as a list with gaps, counts as
/// one node, so that the allocator never binds memory to a node that may not exist.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
fn parse_node_list(list: &[u8]) -> usize {
    let list = list.strip_suffix(b"\n").unwrap_or(list);
    let count = match list {
        b"0" => 1,
        [b'0', b'-', last @ ..]
            if (1..=4).contains(&last.len()) && last.iter().all(u8::is_ascii_digit) =>
        {
            last.iter()
                .fold(0_usize, |n, digit| n * 10 + usize::from(digit - b'0'))
                + 1
        }
        _ => 1,
    };
    if count > MAX_NODES { 1 } else { count }
}

/// The most NUMA nodes the allocator splits a region between. Machines with more are treated as
/// one node.
pub(crate) const MAX_NODES: usize = 1024;

/// Formats `/sys/devices/system/node/node<node>/cpulist\0` into `buf` without allocating.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
fn node_cpulist_path(node: usize, buf: &mut [u8; 64]) -> Option<&core::ffi::CStr> {
    const PREFIX: &[u8] = b"/sys/devices/system/node/node";
    const SUFFIX: &[u8] = b"/cpulist\0";
    let mut digits = [0_u8; 20];
    let mut n = node;
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let num = &digits[start..];
    let total = PREFIX.len() + num.len() + SUFFIX.len();
    if total > buf.len() {
        return None;
    }
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    buf[PREFIX.len()..PREFIX.len() + num.len()].copy_from_slice(num);
    buf[PREFIX.len() + num.len()..total].copy_from_slice(SUFFIX);
    core::ffi::CStr::from_bytes_with_nul(&buf[..total]).ok()
}

/// Whether a Linux CPU list such as `0-3,8-11\n` contains any CPU accepted by `has_cpu`.
/// Returns `false` for an empty list (a memory-only node with no CPUs) and `true` conservatively
/// on malformed input or CPUs beyond `max_cpu`.
#[cfg(any(test, all(target_os = "linux", not(miri))))]
fn cpu_list_intersects(
    list: &[u8],
    max_cpu: usize,
    mut has_cpu: impl FnMut(usize) -> bool,
) -> bool {
    let parse_num = |s: &[u8]| -> Option<usize> {
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        s.iter().try_fold(0_usize, |acc, &d| {
            acc.checked_mul(10)?.checked_add(usize::from(d - b'0'))
        })
    };
    let list = list.strip_suffix(b"\n").unwrap_or(list);
    if list.is_empty() {
        return false;
    }
    for part in list.split(|&b| b == b',') {
        let (lo, hi) = if let Some(dash) = part.iter().position(|&b| b == b'-') {
            let (Some(a), Some(b)) = (parse_num(&part[..dash]), parse_num(&part[dash + 1..]))
            else {
                return true;
            };
            if a > b {
                return true;
            }
            (a, b)
        } else {
            let Some(a) = parse_num(part) else {
                return true;
            };
            (a, a)
        };
        if hi >= max_cpu {
            return true;
        }
        for cpu in lo..=hi {
            if has_cpu(cpu) {
                return true;
            }
        }
    }
    false
}

/// Whether the calling thread's CPU affinity includes any CPU of NUMA `node`. Returns `true`
/// when the system cannot say, so callers fall back to treating every node as usable.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
pub(crate) fn node_allowed(node: usize) -> bool {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        if node >= MAX_NODES {
            return false;
        }
        // SAFETY: an all-zero cpu_set_t is valid and overwritten by sched_getaffinity.
        let mut set: libc::cpu_set_t = unsafe { core::mem::zeroed() };
        // SAFETY: `set` has size `size_of::<libc::cpu_set_t>()` and pid 0 names this thread.
        if unsafe {
            libc::sched_getaffinity(0, core::mem::size_of::<libc::cpu_set_t>(), &raw mut set)
        } != 0
        {
            return true;
        }
        let mut path = [0_u8; 64];
        let Some(cpath) = node_cpulist_path(node, &mut path) else {
            return true;
        };
        let mut buffer = [0_u8; 1024];
        let read = read_file(cpath, &mut buffer);
        if read == 0 || read == buffer.len() {
            return true;
        }
        // SAFETY: `set` was initialized by `sched_getaffinity` and `cpu < CPU_SETSIZE`.
        cpu_list_intersects(&buffer[..read], libc::CPU_SETSIZE as usize, |cpu| unsafe {
            libc::CPU_ISSET(cpu, &set)
        })
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        let _ = node;
        true
    }
}

/// The NUMA node of the CPU the calling thread runs on, or 0 where the system does not say.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
pub(crate) fn current_node() -> usize {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let (mut cpu, mut node) = (0_u32, 0_u32);
        // SAFETY: both pointers are valid for the call, and the third argument is unused.
        let result = unsafe {
            libc::syscall(
                libc::SYS_getcpu,
                &raw mut cpu,
                &raw mut node,
                core::ptr::null_mut::<u8>(),
            )
        };
        if result == 0 { node as usize } else { 0 }
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        0
    }
}

/// Asks the kernel to back the range with memory of `node` where it can, and elsewhere when that
/// node is out of memory.
///
/// # Safety
///
/// The range must lie within a live reservation.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux makes a system call here"
    )
)]
pub(crate) unsafe fn prefer_node(ptr: NonNull<u8>, len: usize, node: usize) {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        /// The memory policy that prefers one node and falls back to the others.
        const MPOL_PREFERRED: libc::c_long = 1;
        let mut mask = [0_u64; MAX_NODES / 64];
        if node >= MAX_NODES {
            return;
        }
        mask[node / 64] = 1 << (node % 64);
        // SAFETY: the range is inside a reservation, and the mask outlives the call.
        unsafe {
            libc::syscall(
                libc::SYS_mbind,
                ptr.as_ptr(),
                len,
                MPOL_PREFERRED,
                mask.as_ptr(),
                // The kernel reads one bit fewer than this.
                (MAX_NODES + 1) as libc::c_ulong,
                0 as libc::c_uint,
            );
        }
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    let _ = (ptr, len, node);
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists_and_paths_are_parsed_conservatively() {
        let mut buf = [0_u8; 64];
        assert_eq!(
            node_cpulist_path(0, &mut buf).unwrap().to_bytes(),
            b"/sys/devices/system/node/node0/cpulist"
        );
        assert_eq!(
            node_cpulist_path(12, &mut buf).unwrap().to_bytes(),
            b"/sys/devices/system/node/node12/cpulist"
        );
        assert!(!cpu_list_intersects(b"\n", 1024, |_| true));
        assert!(!cpu_list_intersects(b"", 1024, |_| true));
        assert!(cpu_list_intersects(b"0-3,8-11\n", 1024, |c| c == 9));
        assert!(!cpu_list_intersects(b"0-3,8-11\n", 1024, |c| c == 5));
        assert!(cpu_list_intersects(b"7\n", 1024, |c| c == 7));
        // Malformed or out-of-range lists fall back conservatively to true.
        assert!(cpu_list_intersects(b"bad\n", 1024, |_| false));
        assert!(cpu_list_intersects(b"4-2\n", 1024, |_| false));
        assert!(cpu_list_intersects(b"0-1024\n", 1024, |_| false));
        assert!(node_allowed(current_node()));
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn populate_returns_false_on_enomem_without_touching_pages_and_preserves_errno() {
        let page = page_size();
        let mapping = reserve(2 * page, true).expect("reservation");
        // Unmap the second page so MADV_POPULATE_WRITE fails with ENOMEM across the 2-page span.
        // SAFETY: the second page is a valid page-aligned subrange of our reservation.
        let unmapped = unsafe { libc::munmap(mapping.as_ptr().add(page).cast(), page) };
        assert_eq!(unmapped, 0);
        set_errno(libc::EDOM);
        // SAFETY: MADV_POPULATE_WRITE returns ENOMEM (not EINVAL) for an unmapped hole, so
        // populate returns false without touching the unmapped page.
        let ok = unsafe { populate(mapping, 2 * page) };
        assert!(!ok, "populate must report failure on ENOMEM");
        assert_eq!(errno(), libc::EDOM, "populate must preserve errno");
        // The first page is still mapped and writable, so populating it succeeds.
        // SAFETY: the first page is a live writable mapping of length `page`.
        unsafe {
            assert!(populate(mapping, page));
            release(mapping, page);
        }
        assert_eq!(errno(), libc::EDOM);
    }

    #[test]
    fn errno_is_put_back_when_the_guard_is_dropped() {
        set_errno(libc::EDOM);
        {
            let _errno = KeepErrno::new();
            set_errno(libc::EINVAL);
            assert_eq!(errno(), libc::EINVAL);
        }
        assert_eq!(errno(), libc::EDOM);
    }

    #[test]
    fn node_lists_are_parsed_conservatively() {
        assert_eq!(parse_node_list(b"0\n"), 1);
        assert_eq!(parse_node_list(b"0-3\n"), 4);
        assert_eq!(parse_node_list(b"0-15"), 16);
        assert_eq!(
            parse_node_list(b"0,2-3\n"),
            1,
            "a list with gaps binds nothing"
        );
        assert_eq!(parse_node_list(b""), 1);
        assert_eq!(
            parse_node_list(b"0-4095\n"),
            1,
            "more nodes than the masks hold"
        );
        assert_eq!(parse_node_list(b"0-99999999999999999999"), 1);
        assert!(numa_nodes() >= 1);
        assert!(current_node() < 1024);
    }

    #[test]
    fn the_files_that_tell_what_a_process_uses_are_parsed_conservatively() {
        assert_eq!(first_number(b"26514 301 255 1 0 190 0\n"), 26514);
        assert_eq!(first_number(b""), 0);
        assert_eq!(first_number(b"kB"), 0);
        assert_eq!(first_number(b"99999999999999999999999999"), usize::MAX);
        let status = b"Name:\tcat\nVmPeak:\t    5820 kB\nVmLck:\t      64 kB\nVmPin:\t 0 kB\n";
        assert_eq!(status_kilobytes(status, b"VmLck:"), 64);
        assert_eq!(status_kilobytes(status, b"VmPeak:"), 5820);
        assert_eq!(status_kilobytes(status, b"VmSwap:"), 0);
        assert_eq!(status_kilobytes(b"VmLck:", b"VmLck:"), 0);
    }

    #[test]
    fn only_the_two_overcommitting_modes_make_untouched_memory_free() {
        assert!(!is_strict(b"0\n") && !is_strict(b"1\n"));
        assert!(is_strict(b"2\n"));
        // A file that cannot be read, or says something new, is taken for the strict mode.
        assert!(is_strict(b"") && is_strict(b"3\n") && is_strict(b"\n"));
        assert!(is_strict(b"10\n") && is_strict(b"1 \n") && is_strict(b"02"));
    }

    // Miri gives the stack a made-up address.
    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn addresses_are_as_wide_as_the_systems_user_space() {
        assert!((39..=57).contains(&address_bits()), "{}", address_bits());
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn a_thread_on_a_low_stack_sees_as_many_address_bits_as_any_other() {
        extern "C" fn bits(_: *mut libc::c_void) -> *mut libc::c_void {
            core::ptr::without_provenance_mut(address_bits() as usize)
        }
        const LOW: usize = 0x4000_0000;
        // SAFETY: a fixed mapping that may not replace another one touches no memory in use.
        let stack = unsafe {
            libc::mmap(
                core::ptr::without_provenance_mut(LOW),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        // The system may have something there already, or not know the flag and map elsewhere.
        if stack.addr() != LOW {
            if stack != libc::MAP_FAILED {
                // SAFETY: the mapping was made above and nothing uses it.
                unsafe { libc::munmap(stack, LEN) };
            }
            return;
        }
        let mut attr = core::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
        let mut result = core::ptr::null_mut();
        // SAFETY: the attributes are initialized before use, the stack is a live writable
        // mapping of `LEN` bytes that outlives the thread, and the thread is joined.
        unsafe {
            assert_eq!(libc::pthread_attr_init(attr.as_mut_ptr()), 0);
            assert_eq!(
                libc::pthread_attr_setstack(attr.as_mut_ptr(), stack, LEN),
                0
            );
            let mut thread = core::mem::zeroed();
            assert_eq!(
                libc::pthread_create(&raw mut thread, attr.as_ptr(), bits, core::ptr::null_mut()),
                0
            );
            assert_eq!(libc::pthread_join(thread, &raw mut result), 0);
            libc::pthread_attr_destroy(attr.as_mut_ptr());
            libc::munmap(stack, LEN);
        }
        assert_eq!(result.addr() as u32, address_bits());
    }

    const LEN: usize = 1 << 20;

    fn reservation() -> NonNull<u8> {
        reserve(LEN, true).expect("a 1 MiB reservation always succeeds")
    }

    #[test]
    #[cfg(not(miri))]
    fn memory_is_committed_in_steps_that_keep_what_was_written() {
        let ptr = reserve(LEN, false).expect("a 1 MiB reservation always succeeds");
        let half = LEN / 2;
        // SAFETY: the ranges are inside the live reservation and page aligned, and only
        // committed memory is touched.
        unsafe {
            assert!(!resident(ptr.as_ptr()));
            assert!(commit(ptr.as_ptr(), half));
            assert_eq!(ptr.as_ptr().read(), 0, "committed memory reads as zeros");
            ptr.as_ptr().write(7);
            assert!(resident(ptr.as_ptr()) || !cfg!(target_os = "linux"));
            // A step that overlaps one that was committed before changes nothing in it.
            assert!(commit(ptr.as_ptr(), LEN));
            assert_eq!(ptr.as_ptr().read(), 7);
            assert_eq!(ptr.as_ptr().add(LEN - 1).read(), 0);
            release(ptr, LEN);
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn a_reservation_the_kernel_refuses_reports_why() {
        let refused = reserve(usize::MAX & !0xffff, false).unwrap_err();
        assert!(
            refused == libc::ENOMEM || refused == libc::EINVAL,
            "errno {refused}"
        );
    }

    #[test]
    fn reservations_are_zeroed_and_writable() {
        let ptr = reservation();
        // SAFETY: the offsets are inside the live reservation.
        unsafe {
            assert_eq!(ptr.as_ptr().read(), 0);
            assert_eq!(ptr.as_ptr().add(LEN - 1).read(), 0);
            ptr.as_ptr().add(LEN / 2).write(7);
            assert_eq!(ptr.as_ptr().add(LEN / 2).read(), 7);
            release(ptr, LEN);
        }
    }

    #[test]
    fn populate_and_hints_leave_the_reservation_usable() {
        let ptr = reservation();
        // SAFETY: the range is a live, empty reservation.
        unsafe {
            advise_huge(ptr, LEN);
            populate(ptr, LEN);
            ptr.as_ptr().write(1);
            assert_eq!(ptr.as_ptr().read(), 1);
            release(ptr, LEN);
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn discard_zero_fills_on_linux() {
        let ptr = reservation();
        // SAFETY: the range is a live reservation with no other users.
        unsafe {
            ptr.as_ptr().write(9);
            assert_eq!(discard(ptr, LEN), Discard::Done);
            assert_eq!(ptr.as_ptr().read(), 0);
            release(ptr, LEN);
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn discard_keeps_the_range_writable() {
        let ptr = reservation();
        // SAFETY: the range is a live reservation with no other users.
        unsafe {
            ptr.as_ptr().write(9);
            assert_eq!(discard(ptr, LEN), Discard::Done);
            ptr.as_ptr().write(3);
            assert_eq!(ptr.as_ptr().read(), 3);
            release(ptr, LEN);
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn discarding_locked_pages_is_refused_for_good() {
        let ptr = reservation();
        // SAFETY: the range is a live reservation with no other users.
        unsafe {
            // Pinning memory needs a high enough RLIMIT_MEMLOCK, which CI cannot promise.
            if lock(ptr, LEN) {
                let refused = discard(ptr, LEN);
                // macOS takes the advice for wired pages and leaves them resident.
                assert!(
                    refused == Discard::Locked || cfg!(target_os = "macos"),
                    "{refused:?}"
                );
            }
            release(ptr, LEN);
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn the_clock_never_runs_backwards_and_keeps_real_time() {
        let before = monotonic_ms();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let after = monotonic_ms();
        assert!(
            after >= before + 25 && after <= before + 1000,
            "{before} then {after}"
        );
        let fine = monotonic_ns();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let elapsed = monotonic_ns() - fine;
        assert!(
            (2_000_000..1_000_000_000).contains(&elapsed),
            "{elapsed} ns"
        );
    }
}
