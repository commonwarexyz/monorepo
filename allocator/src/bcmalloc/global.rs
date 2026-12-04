//! The `#[global_allocator]` front end.
//!
//! [`Bcmalloc`] is a `static` that creates its [`Region`] the first time anything allocates, and
//! gives every thread a [`Heap`](crate::bcmalloc::Heap) of its own. After that a call looks like this.
//!
//! ```text
//!    alloc(layout)
//!         |
//!         v
//!    read this thread's heap from its slot (see the tls module)
//!         |
//!         +-- found ---> table lookup, then pop the hot list ... the fast path, no atomics
//!         |
//!         +-- empty ---> reserve the region if this is the first call, claim a heap,
//!                        bind it to the thread, and allocate from it
//! ```
//!
//! # Thread start-up and teardown
//!
//! A thread binds its heap on its first allocation or free, and a key destructor releases the
//! heap when the thread exits. Other destructors may still allocate or free after that one has
//! run. At that point the slot is empty and the thread is marked as gone, so it has no heap of its
//! own, as described next.
//!
//! # Threads without a heap
//!
//! The region has a few spare heaps past `max_heaps` that no thread binds. A thread that finds
//! every heap taken, or that gave its heap back at exit, borrows a spare for each allocation with
//! one compare-and-swap and gives it back when the call returns. Its frees go home through
//! [`Region::dealloc`], which needs no heap. Such a thread binds a heap of its own on a call that
//! finds one free. The spares are shared, so these threads allocate more slowly than
//! threads with a heap, but they do not fail for want of one.
//!
//! # Failure
//!
//! A failed allocation returns null, and the standard library turns that into an abort. That
//! happens when the region is full or when the alignment is above
//! [`MAX_ALIGN`](crate::bcmalloc::MAX_ALIGN).

use crate::bcmalloc::{
    chunks::CHUNK_SHIFT,
    config::Config,
    heap::{HeapData, ZERO_CHECK_MIN},
    region::{Entry, Error, Forks, Mapping, Region, Stats},
    size_class::{MAX_SMALL, MIN_ALIGN, TABLE_MAX},
    sync::{AtomicPtr, AtomicU64, AtomicUsize, Ordering, yield_now},
    sys, tls,
};
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::{self, NonNull},
};

/// The forks of this process and the regions of every allocator in it. See [`Forks`].
static FORKS: Forks = Forks::new();

/// Runs before a fork, in the thread that forks.
extern "C" fn before_fork() {
    FORKS.before();
}

/// Runs after a fork, in the process that forked and in the child.
extern "C" fn after_fork() {
    FORKS.after();
}

/// Registers the fork handlers. The loader calls this before the program starts and nothing
/// else does: `pthread_atfork` may allocate, and it must not be called from a fork handler,
/// which is where the first allocation of an allocator may come from. Handlers that are
/// registered this early also run last before a fork and first after it, so the handlers of
/// the program run while no fork is held.
#[cfg_attr(miri, allow(dead_code, reason = "Miri runs no program that forks"))]
extern "C" fn register() {
    // SAFETY: the handlers are plain functions that only touch statics and leaked regions. If
    // the system has no room for them, forks go on as they did without.
    unsafe { libc::pthread_atfork(Some(before_fork), Some(after_fork), Some(after_fork)) };
}

/// Has the loader call [`register`]: a pointer to it among the functions to run when the
/// program or the library that holds the allocator is loaded.
#[cfg(all(not(miri), not(target_vendor = "apple")))]
#[used]
#[unsafe(link_section = ".init_array")]
static REGISTER: extern "C" fn() = register;

// The same for Apple's loader. The pointer is written in assembly because a sanitizer pads
// every static with memory that must not be touched, and the linker takes the padding in
// this section for pointers to nothing. The sanitizers know to leave `.init_array` alone.
#[cfg(all(not(miri), target_vendor = "apple"))]
core::arch::global_asm!(
    ".section __DATA,__mod_init_func,mod_init_funcs",
    ".p2align 3",
    ".quad {register}",
    ".text",
    register = sym register,
);

/// How many spare heaps the region has for threads without a heap of their own, per online CPU.
/// With one per CPU, the threads that run at once often found every spare held and had to yield,
/// and 64 threads on 32 CPUs allocated six times slower than with four.
const SPARE_HEAPS_PER_CPU: usize = 4;

/// The bounds on the number of spare heaps. Each costs as much address space as a heap slot, and
/// memory only once a thread uses it.
const MIN_SPARE_HEAPS: usize = 8;
const MAX_SPARE_HEAPS: usize = 1024;

/// The value of [`Bcmalloc::creating`] while no thread is creating a region.
const NOBODY: usize = 0;

/// The value of [`Bcmalloc::creating`] once the configuration has been refused. No later attempt
/// can do better, so none is made.
const REFUSED: usize = 1;

// `calloc` takes requests below this off the bins, which end at `TABLE_MAX`.
const _: () = assert!(ZERO_CHECK_MIN <= TABLE_MAX);

/// Sets the calling thread's `errno` to `ENOMEM`, as C's allocation functions do when they fail.
fn set_out_of_memory() {
    // SAFETY: the location is the calling thread's errno, valid for as long as the thread lives.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = libc::ENOMEM;
    }
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = libc::ENOMEM;
    }
}

/// A global allocator that keeps all its memory in one reservation.
///
/// Declare one as the program's allocator and everything else follows.
///
/// ```
/// use commonware_allocator::bcmalloc::Bcmalloc;
///
/// #[global_allocator]
/// static GLOBAL: Bcmalloc = Bcmalloc::new();
///
/// let numbers: Vec<u64> = (0..1000).collect();
/// assert_eq!(numbers.iter().sum::<u64>(), 499_500);
/// ```
///
/// The region is reserved on first use with the default [`Config`], whose capacity the allocator
/// picks so that the program does not run out of it. Use [`Bcmalloc::with_config`] to give the
/// program a hard ceiling. Threads that start together wait for one of them to create the region.
/// A `Bcmalloc` that is not a `static` keeps its region and its thread-specific key for the
/// life of the process when it is dropped.
///
/// ```
/// use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Config};
///
/// #[global_allocator]
/// static GLOBAL: Bcmalloc =
///     Bcmalloc::with_config(Config::new().capacity(Capacity::Fixed(8 << 30)).max_heaps(256));
///
/// let text = String::from("allocated from an 8 GiB region");
/// assert_eq!(GLOBAL.stats().unwrap().heaps_in_use, 1);
/// # drop(text);
/// ```
///
/// # As an `Allocator`
///
/// With the `bcmalloc-allocator-api` feature, a `Bcmalloc` can also serve a single collection through
/// the standard library's [`Allocator`](core::alloc::Allocator) trait, whether or not it is the
/// global allocator.
///
/// ```
/// # #[cfg(feature = "bcmalloc-allocator-api")] {
/// use commonware_allocator::bcmalloc::Bcmalloc;
///
/// static ALLOCATOR: Bcmalloc = Bcmalloc::new();
///
/// let mut numbers = Vec::new_in(&ALLOCATOR);
/// numbers.extend(0..1000_u32);
/// assert_eq!(numbers.iter().sum::<u32>(), 499_500);
///
/// let boxed = Box::new_in([7_u8; 100], &ALLOCATOR);
/// assert_eq!(boxed[99], 7);
/// # }
/// ```
///
/// A zero-sized request never reaches the allocator. A block is exactly as long as it was asked to
/// be, zeroed requests clear all of it, and a resize that changes the alignment moves the block.
#[derive(Debug)]
pub struct Bcmalloc {
    config: Config,
    region: AtomicPtr<Region<'static>>,
    /// [`NOBODY`], [`REFUSED`], or two more than the id of the process whose thread is creating
    /// a region before it publishes it. See [`Bcmalloc::create`].
    creating: AtomicUsize,
    /// How many times a thread marked as creating a region got a reservation to back.
    #[cfg(test)]
    backings: AtomicUsize,
    /// How many times a region was asked for.
    #[cfg(test)]
    reserves: AtomicUsize,
    /// The thread-specific key under which threads keep their heap, or `tls::NO_KEY`.
    key: AtomicUsize,
    directory: Directory,
}

/// Where the chunk map entry of a block is, copied out of the region.
///
/// A free reads the entry of its block's chunk. Found through the thread's heap, that load waits
/// for the thread-local load and then for the heap's fields. Kept in the allocator, which is a
/// `static`, the loads it needs depend on nothing and run alongside the thread-local one, which
/// takes a step off the longest chain of loads in every free.
///
/// Every thread that binds a heap writes the fields first, all from the one published region, so
/// the values never differ and a thread with a heap always sees them.
#[derive(Debug)]
struct Directory {
    /// The address of the region's first chunk.
    base: AtomicUsize,
    /// The length of the managed memory in bytes.
    span: AtomicUsize,
    /// The region's chunk map.
    map: AtomicPtr<AtomicU64>,
}

impl Directory {
    const fn new() -> Self {
        Self {
            base: AtomicUsize::new(0),
            span: AtomicUsize::new(0),
            map: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// Records where `region`'s chunks and chunk map are.
    fn publish(&self, region: &Region<'_>) {
        self.base
            .store(region.chunk_ptr(0).addr(), Ordering::Relaxed);
        self.span.store(region.span(), Ordering::Relaxed);
        self.map
            .store(region.map_ptr().cast_mut(), Ordering::Relaxed);
    }

    /// The chunk map entry of the block at `ptr`.
    ///
    /// # Safety
    ///
    /// The calling thread must have published the directory, and `ptr` must lie in a chunk of the
    /// region that is in use. The map entry of a chunk that was never used may be in memory that
    /// was never committed, which cannot be read.
    #[inline(always)]
    unsafe fn entry(&self, ptr: *const u8) -> Entry {
        // SAFETY: forwarded.
        unsafe { self.entry_at(ptr.addr() - self.base.load(Ordering::Relaxed)) }
    }

    /// The chunk map entry of the block at `ptr`, or `None` if `ptr` is not in the region.
    ///
    /// # Safety
    ///
    /// The calling thread must have published the directory, and a pointer in the region must lie
    /// in a chunk that is in use, as for [`entry`](Self::entry).
    #[inline(always)]
    unsafe fn entry_in_region(&self, ptr: *const u8) -> Option<Entry> {
        let offset = ptr.addr().wrapping_sub(self.base.load(Ordering::Relaxed));
        // SAFETY: the offset shows that the pointer lies in the region, and the caller vouches
        // for the chunk.
        (offset < self.span.load(Ordering::Relaxed)).then(|| unsafe { self.entry_at(offset) })
    }

    /// The chunk map entry of the chunk `offset` bytes into the managed memory.
    ///
    /// # Safety
    ///
    /// As for [`entry`](Self::entry), and the offset must be inside a chunk that is in use.
    #[inline(always)]
    unsafe fn entry_at(&self, offset: usize) -> Entry {
        // SAFETY: the offset is inside a chunk in use, whose map entry is committed.
        let slot = unsafe { &*self.map.load(Ordering::Relaxed).add(offset >> CHUNK_SHIFT) };
        Entry(slot.load(Ordering::Relaxed))
    }
}

impl Bcmalloc {
    /// An allocator with the default [`Config`].
    pub const fn new() -> Self {
        Self::with_config(Config::new())
    }

    /// An allocator with the given configuration.
    pub const fn with_config(config: Config) -> Self {
        Self {
            config,
            region: AtomicPtr::new(ptr::null_mut()),
            creating: AtomicUsize::new(NOBODY),
            #[cfg(test)]
            backings: AtomicUsize::new(0),
            #[cfg(test)]
            reserves: AtomicUsize::new(0),
            key: AtomicUsize::new(tls::NO_KEY),
            directory: Directory::new(),
        }
    }

    /// The configuration the region was or will be created with.
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Returns the region of the process's global allocator if it is a `Bcmalloc`, installed
    /// directly or wrapped by another allocator. It looks for a probe allocation among the regions
    /// of every `Bcmalloc` in the process.
    pub fn global() -> Option<&'static Region<'static>> {
        let probe = core::hint::black_box(Box::new(0_u8));
        FORKS.containing(ptr::from_ref::<u8>(&probe))
    }

    /// A snapshot of the region, or `None` if nothing has been allocated yet.
    pub fn stats(&self) -> Option<Stats> {
        self.existing().map(Region::stats)
    }

    /// A snapshot of the allocator's metrics, or `None` if nothing has been allocated yet. See
    /// [`Region::metrics`].
    #[cfg(feature = "bcmalloc-metrics")]
    pub fn metrics(&self) -> Option<crate::bcmalloc::Metrics> {
        self.existing().map(Region::metrics)
    }

    /// Returns the memory of heaps that no thread holds and of free chunks to the operating
    /// system. See [`Region::trim`] for what that costs.
    pub fn trim(&self) {
        if let Some(region) = self.existing() {
            region.trim();
        }
    }

    /// Gives the pages of chunks that have been free for a while back to the operating system,
    /// and returns whether free chunks are still waiting for their turn. See
    /// [`Region::maintain`]. It returns false if nothing has been allocated yet.
    pub fn maintain(&self) -> bool {
        self.existing().is_some_and(Region::maintain)
    }

    /// The layout of the whole block that `ptr` points to: its full usable size, and an alignment
    /// of 16, or of 8 if the size is not a multiple of 16. It is None if `ptr` is not in this
    /// allocator's region, or is in memory of it that the allocator has never made usable.
    ///
    /// The answer is only meaningful when `ptr` is the start of a live block from this allocator.
    /// It is what a C interface needs to implement `free` and `malloc_usable_size`, which get no
    /// size, and the layout it returns is a valid one to free or reallocate the block with.
    pub fn block_layout(&self, ptr: NonNull<u8>) -> Option<Layout> {
        self.existing()?.block_layout(ptr.as_ptr())
    }

    /// Allocates `size` bytes aligned to 16, as C's `malloc` does, or returns null and sets `errno`
    /// to `ENOMEM` if there is no room. A size of zero gets a block of its own.
    #[inline]
    pub fn malloc(&self, size: usize) -> *mut u8 {
        if size <= TABLE_MAX
            && let Some(data) = self.thread_heap()
            && let Some(block) = data.pop_table(size, true)
        {
            return block;
        }
        self.malloc_slow(size)
    }

    /// Allocates what [`malloc`](Self::malloc) does not take off a bin: a size the table does not
    /// cover, an empty bin, or a thread without a heap. Failure sets `errno` here, so that the
    /// fast path ends in a jump to this function and needs no stack frame of its own.
    #[cold]
    #[inline(never)]
    fn malloc_slow(&self, size: usize) -> *mut u8 {
        let block = match self.thread_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone, and the table covers
            // the size.
            Some(data) if size <= TABLE_MAX => unsafe { data.alloc_table(size, true) },
            _ => {
                Layout::from_size_align(size.max(1), MIN_ALIGN).map_or(ptr::null_mut(), |layout| {
                    // SAFETY: the layout has a non-zero size.
                    unsafe { GlobalAlloc::alloc(self, layout) }
                })
            }
        };
        if block.is_null() {
            set_out_of_memory();
        }
        block
    }

    /// Allocates zeroed memory for `count` items of `size` bytes, aligned to 16, as C's `calloc`
    /// does, or returns null and sets `errno` to `ENOMEM` if there is no room or the size
    /// overflows.
    #[inline]
    pub fn calloc(&self, count: usize, size: usize) -> *mut u8 {
        // Small blocks are cleared without asking whether they are fresh, which costs less than
        // finding out, so they come straight off a bin.
        if let Some(bytes) = count.checked_mul(size)
            && bytes < ZERO_CHECK_MIN
            && let Some(data) = self.thread_heap()
            && let Some(block) = data.pop_table(bytes, true)
        {
            // SAFETY: the block holds at least `bytes` bytes and is ours.
            unsafe { block.write_bytes(0, bytes) };
            return block;
        }
        self.calloc_slow(count, size)
    }

    /// Allocates what [`calloc`](Self::calloc) does not take off a bin, and sets `errno` when it
    /// fails.
    #[cold]
    #[inline(never)]
    fn calloc_slow(&self, count: usize, size: usize) -> *mut u8 {
        let layout = count
            .checked_mul(size)
            .and_then(|bytes| Layout::from_size_align(bytes.max(1), MIN_ALIGN).ok());
        // SAFETY: the layout has a non-zero size.
        let block = layout.map_or(ptr::null_mut(), |layout| unsafe {
            GlobalAlloc::alloc_zeroed(self, layout)
        });
        if block.is_null() {
            set_out_of_memory();
        }
        block
    }

    /// How many bytes the block that `ptr` points to holds, as C's `malloc_usable_size` tells, or
    /// `None` if `ptr` is not in this allocator's region. [`block_layout`](Self::block_layout)
    /// answers the same for any pointer, at the cost of looking whether the pointer lies in memory
    /// that the allocator has made usable.
    ///
    /// # Safety
    ///
    /// A pointer inside the region must be the start of a live block from this allocator. What
    /// describes a block is only readable where blocks are.
    #[inline]
    pub unsafe fn usable_size(&self, ptr: NonNull<u8>) -> Option<usize> {
        self.thread_heap().map_or_else(
            || self.block_layout(ptr).map(|layout| layout.size()),
            |data| data.usable_size(ptr),
        )
    }

    /// Resizes the block that `ptr` points to without its layout, as C's `realloc` does, and
    /// returns a block aligned to 16. A block aligned to less, which only a layout asking for less
    /// gets, moves. Returns null, and leaves the block as it was, if there is no room or the size
    /// is too large, or if `ptr` is not in this allocator's region.
    ///
    /// # Safety
    ///
    /// `ptr` must be the start of a live block from this allocator, and `new_size` must not be
    /// zero.
    pub unsafe fn realloc_unsized(&self, ptr: NonNull<u8>, new_size: usize) -> *mut u8 {
        // SAFETY: the caller vouches for the block.
        let Some(size) = (unsafe { self.usable_size(ptr) }) else {
            return ptr::null_mut();
        };
        if Layout::from_size_align(new_size, MIN_ALIGN).is_err() {
            return ptr::null_mut();
        }
        if size.is_multiple_of(MIN_ALIGN) {
            // SAFETY: the block holds `size` bytes, and a block whose size is a multiple of 16 is
            // aligned to 16, so that is a layout it can be freed and resized with. The new size is
            // valid for that alignment.
            return unsafe {
                let old = Layout::from_size_align_unchecked(size, MIN_ALIGN);
                GlobalAlloc::realloc(self, ptr.as_ptr(), old, new_size)
            };
        }
        // A block aligned to 8 moves to one that `malloc` would give.
        // SAFETY: the new size is not zero and is valid for an alignment of 16.
        let block = unsafe {
            GlobalAlloc::alloc(self, Layout::from_size_align_unchecked(new_size, MIN_ALIGN))
        };
        if !block.is_null() {
            // SAFETY: both blocks are live and distinct, the smaller size fits in each, and the
            // caller gives the old block up.
            unsafe {
                ptr::copy_nonoverlapping(ptr.as_ptr(), block, size.min(new_size));
                self.free_unsized(ptr);
            }
        }
        block
    }

    /// Frees the block that `ptr` points to without its layout, as C's `free` does, and ignores
    /// a pointer outside the region.
    ///
    /// # Safety
    ///
    /// A pointer inside the region must be the start of a live block from this allocator, and the
    /// block must not be used again.
    #[inline]
    pub unsafe fn free_unsized(&self, ptr: NonNull<u8>) {
        let Some(data) = self.thread_heap() else {
            // SAFETY: the caller vouches for the block.
            return unsafe { self.free_unsized_unbound(ptr) };
        };
        // SAFETY: a thread with a heap published the directory when it bound the heap.
        if let Some(entry) = unsafe { self.directory.entry_in_region(ptr.as_ptr()) } {
            // SAFETY: a thread's bound heap is claimed by that thread alone, its region is this
            // allocator's, the entry is the block's, and the caller vouches for the block.
            unsafe { data.free_with_entry(ptr, entry) };
        }
    }

    /// Frees without a layout for a thread that has no heap yet.
    #[cold]
    #[inline(never)]
    unsafe fn free_unsized_unbound(&self, ptr: NonNull<u8>) {
        if let Some(layout) = self.block_layout(ptr) {
            // SAFETY: the layout is the one the allocator holds for the block.
            unsafe { self.dealloc_unbound(ptr, layout) };
        }
    }

    /// Hands back the blocks that the calling thread's heap keeps for reuse: its bins, its
    /// outboxes, what other threads sent it and its freed blocks of whole chunks, and then its
    /// empty slabs.
    ///
    /// A thread that is about to go quiet for a while calls this so that its cached memory is not
    /// held while it sleeps, as jemalloc offers with its thread cache flush. Heaps of exited
    /// threads are handed back on their own, and [`trim`](Self::trim) covers heaps nobody holds.
    pub fn flush_thread(&self) {
        if let (Some(data), Some(region)) = (self.bound_heap(), self.existing()) {
            // SAFETY: a thread's bound heap is claimed by that thread alone, and so is its region.
            unsafe { data.flush(region) };
        }
    }

    /// The region if it exists.
    fn existing(&self) -> Option<&'static Region<'static>> {
        // SAFETY: a non-null pointer is a leaked mapping, which lives for the rest of the program.
        unsafe { self.region.load(Ordering::Acquire).as_ref() }
    }

    /// The region, creating it on first use.
    #[inline]
    fn region(&self) -> Option<&'static Region<'static>> {
        self.existing().or_else(|| self.create())
    }

    /// Creates the region, or returns the one another thread created first.
    ///
    /// One thread at a time creates the region, and the others wait for it, so that a limit on
    /// address space with room for one region is not spent on several reservations at once. A
    /// thread that waits checks by process id that the one it waits for is in its own process:
    /// the child of a fork has only the thread that forked, and takes over from a parent thread
    /// that was creating a region then unless the two have the same id.
    ///
    /// Only a refused configuration is remembered. A reservation or a lock that the operating
    /// system refuses is tried again by the next allocation, since limits can change.
    ///
    /// An allocation that the creating thread makes while it creates, as a call into the system
    /// may when this allocator is the program's `malloc`, gets no memory instead of waiting
    /// for its own thread.
    #[cold]
    fn create(&self) -> Option<&'static Region<'static>> {
        // SAFETY: getpid has no preconditions and cannot fail.
        let me = unsafe { libc::getpid() } as usize + 2;
        loop {
            if let Some(region) = self.existing() {
                return Some(region);
            }
            match self.creating.load(Ordering::Acquire) {
                REFUSED => return None,
                NOBODY => {
                    if self
                        .creating
                        .compare_exchange(NOBODY, me, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        // The last holder may have published a region before it let go.
                        if let Some(region) = self.existing() {
                            self.creating.store(NOBODY, Ordering::Release);
                            return Some(region);
                        }
                        break;
                    }
                }
                _ if tls::backing() => return None,
                holder if holder == me => yield_now(),
                // The holder is a thread of the process this one was forked from.
                holder => {
                    let _ = self.creating.compare_exchange(
                        holder,
                        NOBODY,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                }
            }
        }
        tls::set_backing(true);
        let created = self.reserve().and_then(|mapping| {
            #[cfg(test)]
            if tls::backing() {
                self.backings.fetch_add(1, Ordering::Relaxed);
            }
            mapping.back(&self.config).map(|()| mapping)
        });
        tls::set_backing(false);
        let region = self.publish(created);
        // The thread that was creating lets go. A refused configuration stays refused.
        let _ = self
            .creating
            .compare_exchange(me, NOBODY, Ordering::Release, Ordering::Relaxed);
        region
    }

    /// Publishes the region of the mapping that this thread made while it holds the turn to create
    /// one, and remembers a refused configuration. A reservation that the operating system
    /// refused publishes nothing and is not remembered, so the next allocation asks again.
    ///
    /// No other thread of the process publishes while the turn is held, so the compare-exchange
    /// cannot fail. If it did, the mapping is dropped and the region that is there is returned.
    fn publish(&self, created: Result<Mapping, Error>) -> Option<&'static Region<'static>> {
        match created {
            Ok(mapping) => {
                let candidate = ptr::from_ref(mapping.region())
                    .cast::<Region<'static>>()
                    .cast_mut();
                // SAFETY: nobody knows the region yet, the mapping lives until the end of this
                // arm and is leaked if the region is published, and the forks are a static.
                let published = unsafe {
                    FORKS.publish(candidate, || {
                        self.region
                            .compare_exchange(
                                ptr::null_mut(),
                                candidate,
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            )
                            .is_ok()
                    })
                };
                if published {
                    Some(mapping.leak())
                } else {
                    // A region is there already. Our mapping has no users, so dropping it unmaps
                    // it.
                    drop(mapping);
                    self.existing()
                }
            }
            Err(Error::InvalidConfig) => {
                self.creating.store(REFUSED, Ordering::Release);
                None
            }
            Err(_) => None,
        }
    }

    /// Reserves a region for this allocator's configuration, with spare heaps for the threads
    /// that find none of their own.
    fn reserve(&self) -> Result<Mapping, Error> {
        #[cfg(test)]
        self.reserves.fetch_add(1, Ordering::Relaxed);
        let spares =
            (SPARE_HEAPS_PER_CPU * sys::online_cpus()).clamp(MIN_SPARE_HEAPS, MAX_SPARE_HEAPS);
        Mapping::reserve(&self.config, spares)
    }

    /// This thread's heap, or `None` if it has not bound one or the fast lookup cannot tell.
    #[inline(always)]
    fn thread_heap(&self) -> Option<&'static HeapData> {
        tls::get(self.key.load(Ordering::Relaxed))
    }

    /// This thread's heap, or `None` if it has not bound one. This is the slow lookup that settles
    /// what [`thread_heap`](Self::thread_heap) could not.
    fn bound_heap(&self) -> Option<&'static HeapData> {
        tls::lookup(self.key.load(Ordering::Relaxed))
    }

    /// The key under which threads bind their heap, created on first use.
    fn key(&self) -> Option<usize> {
        let key = self.key.load(Ordering::Acquire);
        if key != tls::NO_KEY {
            return Some(key);
        }
        let created = tls::create_key()?;
        match self
            .key
            .compare_exchange(tls::NO_KEY, created, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(created),
            // Another thread created the key first. Ours has no users.
            Err(existing) => {
                tls::delete_key(created);
                Some(existing)
            }
        }
    }

    /// Claims a heap for this thread and binds it, or returns None if the thread is exiting, no
    /// heap is free or the system has no key to give.
    #[cold]
    fn bind(&self, region: &'static Region<'static>) -> Option<&'static HeapData> {
        if tls::exiting() || tls::binding() {
            return None;
        }
        tls::set_binding(true);
        let bound = self.bind_now(region);
        tls::set_binding(false);
        bound
    }

    /// The body of [`bind`](Self::bind), which runs with the binding flag set.
    fn bind_now(&self, region: &'static Region<'static>) -> Option<&'static HeapData> {
        let key = self.key()?;
        let heap = region.heap()?;
        // The fast frees read the directory once this thread has a heap. A thread that finds no
        // heap does not write it, because it tries again on every call and every free reads it.
        self.directory.publish(region);
        // The heap releases its claim if the system refuses to remember it.
        let data = heap.leak();
        if tls::bind(key, data) {
            Some(data)
        } else {
            // SAFETY: the claim was taken just above and nothing else uses the heap.
            unsafe { data.give_up() };
            None
        }
    }

    /// Allocates for a thread that has no heap yet.
    #[cold]
    #[inline(never)]
    unsafe fn alloc_unbound(&self, layout: Layout) -> *mut u8 {
        if let Some(data) = self.bound_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone.
            return unsafe { data.alloc(layout) };
        }
        let Some(region) = self.region() else {
            return ptr::null_mut();
        };
        // Creating the region calls into the system. Were any of those calls to allocate, as
        // they may when this allocator is the program's `malloc`, the thread has bound a heap
        // by now, and binding another would leave that one taken for good.
        if let Some(data) = self.bound_heap() {
            // SAFETY: as above.
            return unsafe { data.alloc(layout) };
        }
        if let Some(data) = self.bind(region) {
            // SAFETY: binding claimed the heap for this thread.
            return unsafe { data.alloc(layout) };
        }
        // SAFETY: the spare is borrowed for the call.
        with_spare(region, |data| unsafe { data.alloc(layout) }).unwrap_or(ptr::null_mut())
    }

    /// Frees for a thread that has no heap yet.
    #[cold]
    #[inline(never)]
    unsafe fn dealloc_unbound(&self, ptr: NonNull<u8>, layout: Layout) {
        let _errno = sys::KeepErrno::new();
        if let Some(data) = self.bound_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone, and the caller vouches
            // for the block.
            return unsafe { data.dealloc(ptr, layout) };
        }
        let Some(region) = self.existing() else {
            return;
        };
        if let Some(data) = self.bind(region) {
            // SAFETY: binding claimed the heap for this thread, and the caller vouches for the
            // block.
            unsafe { data.dealloc(ptr, layout) };
        } else {
            // SAFETY: as above.
            unsafe { region.dealloc(ptr, layout) };
        }
    }

    /// Resizes for a thread that has no heap yet.
    #[cold]
    #[inline(never)]
    unsafe fn realloc_unbound(&self, ptr: NonNull<u8>, layout: Layout, new_size: usize) -> *mut u8 {
        if let Some(data) = self.bound_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone, and the caller vouches
            // for the block and the size.
            return unsafe { data.realloc(ptr, layout, new_size) };
        }
        let Some(region) = self.existing() else {
            return ptr::null_mut();
        };
        if let Some(data) = self.bind(region) {
            // SAFETY: binding claimed the heap for this thread, and the caller vouches for the
            // block and the size.
            return unsafe { data.realloc(ptr, layout, new_size) };
        }
        // SAFETY: the spare is borrowed for the call, and the caller vouches for the block and the
        // size.
        with_spare(region, |data| unsafe {
            data.realloc(ptr, layout, new_size)
        })
        .unwrap_or(ptr::null_mut())
    }
}

impl Default for Bcmalloc {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs `op` on a spare heap of `region`, for a thread that has no heap of its own. The thread
/// asks for the spare it had last time, so that threads sharing the spares settle on different
/// ones. Returns None, without running `op`, if the operating system refuses the memory that a
/// spare which was never used needs.
fn with_spare<T>(region: &Region<'_>, op: impl FnOnce(&HeapData) -> T) -> Option<T> {
    let (spare, data) = region.borrow_spare(tls::spare())?;
    tls::set_spare(spare);
    let result = op(data);
    region.release(data);
    Some(result)
}

// SAFETY: every method forwards to a heap or region of the allocator, which return blocks that
// are valid, aligned, disjoint and live until freed, and never unwind.
unsafe impl GlobalAlloc for Bcmalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(data) = self.thread_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone.
            return unsafe { data.alloc(layout) };
        }
        // SAFETY: forwarded.
        unsafe { self.alloc_unbound(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if let Some(data) = self.thread_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone.
            return unsafe { data.alloc_zeroed(layout) };
        }
        // SAFETY: forwarded.
        let block = unsafe { self.alloc_unbound(layout) };
        if !block.is_null() {
            // SAFETY: the block holds the layout's size in bytes.
            unsafe { block.write_bytes(0, layout.size()) };
        }
        block
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees the block is live, so it is not null.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        let Some(data) = self.thread_heap() else {
            // SAFETY: the caller guarantees the block came from this allocator with this layout.
            return unsafe { self.dealloc_unbound(ptr, layout) };
        };
        // A small size aligned past a chunk is a huge block, which the chunk map entry tells.
        if layout.size() <= MAX_SMALL {
            // SAFETY: a thread's bound heap is claimed by that thread alone, it published the
            // directory when it bound the heap, and the caller guarantees the block came from
            // this allocator with this layout, so it is a block in the region.
            unsafe { data.free_entry(ptr.as_ptr().cast(), self.directory.entry(ptr.as_ptr())) };
        } else {
            // SAFETY: as above.
            unsafe { data.dealloc(ptr, layout) };
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees the block is live, so it is not null.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        if let Some(data) = self.thread_heap() {
            // SAFETY: a thread's bound heap is claimed by that thread alone, and the caller
            // guarantees the block is live with this layout and that the new size is valid for
            // the alignment.
            return unsafe { data.realloc(ptr, layout, new_size) };
        }
        // SAFETY: as above.
        unsafe { self.realloc_unbound(ptr, layout, new_size) }
    }
}

#[cfg(all(test, not(feature = "loom"), not(miri)))]
mod tests {
    use super::*;
    use crate::bcmalloc::config::{Capacity, Commit};
    use core::alloc::Layout;
    use std::{boxed::Box, vec::Vec};

    /// An allocator over a small region that commits its memory in steps, as on Linux, leaked so
    /// that it can be used as a static would be.
    fn instance() -> &'static Bcmalloc {
        let config = Config::new()
            .capacity(Capacity::Fixed(1 << 28))
            .max_heaps(4)
            .commit(Commit::Lazy)
            .stepped(true);
        Box::leak(Box::new(Bcmalloc::with_config(config)))
    }

    #[cfg(feature = "bcmalloc-allocator-api")]
    #[test]
    fn collections_can_take_the_allocator_as_a_parameter() {
        let allocator = instance();
        // Joining a spawned thread waits for the operating system thread and so for the
        // destructor that releases its heap, which a scoped thread does not.
        let threads: Vec<_> = (0..4_u64)
            .map(|seed| {
                std::thread::spawn(move || {
                    let mut numbers = Vec::new_in(allocator);
                    numbers.extend((0..100_000).map(|i| i * seed));
                    assert_eq!(numbers[99_999], 99_999 * seed);
                    let boxed = Box::new_in([seed as u8; 64], allocator);
                    assert_eq!(boxed[63], seed as u8);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(allocator.stats().unwrap().heaps_in_use, 0);
    }

    #[cfg(feature = "bcmalloc-allocator-api")]
    #[test]
    fn a_zero_sized_request_does_not_create_the_region() {
        use core::alloc::Allocator;
        let allocator = instance();
        let empty = allocator
            .allocate(Layout::from_size_align(0, 32).unwrap())
            .unwrap();
        assert_eq!(empty.len(), 0);
        // SAFETY: the block came from this allocator with this layout.
        unsafe { allocator.deallocate(empty.cast(), Layout::from_size_align(0, 32).unwrap()) };
        assert!(allocator.stats().is_none());
    }

    #[test]
    fn the_global_allocator_is_found_by_the_region_that_holds_a_probe() {
        let allocator = instance();
        let block = NonNull::new(allocator.malloc(16)).unwrap();
        let found = FORKS.containing(block.as_ptr());
        assert!(found.is_some_and(|region| ptr::eq(region, allocator.existing().unwrap())));
        // The global allocator of this binary is the system's, whose blocks no region holds.
        assert!(Bcmalloc::global().is_none());
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(block) };
    }

    /// Lets `threads` threads make the first allocations of an allocator with `config` together,
    /// and returns the allocator once they are done.
    fn start_together(config: Config, threads: usize) -> &'static Bcmalloc {
        use std::sync::{Arc, Barrier};
        let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::with_config(config)));
        let barrier = Arc::new(Barrier::new(threads));
        let threads: Vec<_> = (0..threads)
            .map(|_| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let layout = Layout::new::<u64>();
                    // SAFETY: the layout is not zero sized, and the block is freed once.
                    unsafe {
                        let block = allocator.alloc(layout);
                        assert!(!block.is_null());
                        allocator.dealloc(block, layout);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        allocator
    }

    #[test]
    fn threads_that_start_together_back_one_region_between_them() {
        let config = Config::new()
            .capacity(Capacity::Fixed(1 << 26))
            .max_heaps(8)
            .commit(Commit::Populate);
        let allocator = start_together(config, 8);
        assert_eq!(
            allocator.backings.load(Ordering::Relaxed),
            1,
            "every thread that raced for the region backed one of its own"
        );
    }

    #[test]
    fn threads_that_start_together_prefault_one_pin_between_them() {
        let pin = Capacity::Auto {
            pinned: 16 << 20,
            prefault: true,
        };
        let config = Config::new().capacity(pin).max_heaps(8).numa(false);
        let allocator = start_together(config, 8);
        assert_eq!(
            (
                allocator.reserves.load(Ordering::Relaxed),
                allocator.backings.load(Ordering::Relaxed)
            ),
            (1, 1),
            "threads that raced for the region prefaulted pins of their own"
        );
    }

    #[test]
    fn the_child_of_a_fork_takes_over_from_a_parent_that_was_creating_the_region() {
        for commit in [Commit::Lazy, Commit::Populate] {
            let config = Config::new()
                .capacity(Capacity::Fixed(1 << 26))
                .max_heaps(4)
                .commit(commit);
            let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::with_config(config)));
            // What the child sees: a holder from another process, which has no thread here.
            // SAFETY: getpid has no preconditions.
            let parent = unsafe { libc::getpid() } as usize + 3;
            allocator.creating.store(parent, Ordering::Release);
            let block = NonNull::new(allocator.malloc(16)).expect("the region was never created");
            // SAFETY: the block is live and freed once.
            unsafe { allocator.free_unsized(block) };
            assert_eq!(
                allocator.creating.load(Ordering::Relaxed),
                NOBODY,
                "{commit:?}"
            );
            assert_eq!(allocator.reserves.load(Ordering::Relaxed), 1, "{commit:?}");
        }
    }

    #[test]
    fn a_first_allocation_waits_for_the_thread_that_is_creating_the_region() {
        use std::{sync::mpsc, time::Duration};
        let allocator = instance();

        // Another thread of this process is creating the region.
        // SAFETY: getpid has no preconditions.
        let sibling = unsafe { libc::getpid() } as usize + 2;
        allocator.creating.store(sibling, Ordering::Release);
        let (sender, receiver) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            sender
                .send(allocator.malloc(16).expose_provenance())
                .unwrap();
        });
        let early = receiver.recv_timeout(Duration::from_millis(200));
        assert_eq!(
            allocator.reserves.load(Ordering::Relaxed),
            0,
            "a thread reserved a region of its own while another was creating one"
        );
        assert!(early.is_err(), "the allocation did not wait");

        // The sibling lets go without a region, and the waiter creates one.
        allocator.creating.store(NOBODY, Ordering::Release);
        let block = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the waiter never got its turn");
        waiter.join().unwrap();
        assert_ne!(block, 0);
        assert_eq!(allocator.reserves.load(Ordering::Relaxed), 1);
        // SAFETY: the block is live and freed once.
        unsafe {
            allocator.free_unsized(NonNull::new(ptr::with_exposed_provenance_mut(block)).unwrap())
        };
    }

    #[test]
    fn threads_that_start_together_reserve_one_region_between_them() {
        let config = Config::new()
            .capacity(Capacity::Fixed(1 << 26))
            .max_heaps(8)
            .commit(Commit::Lazy);
        let allocator = start_together(config, 8);
        assert_eq!(
            allocator.reserves.load(Ordering::Relaxed),
            1,
            "threads that raced for the region reserved regions of their own"
        );
    }

    #[test]
    fn an_allocation_made_while_its_own_thread_backs_the_region_gets_no_memory() {
        let config = Config::new()
            .capacity(Capacity::Fixed(1 << 26))
            .max_heaps(4)
            .commit(Commit::Populate);
        let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::with_config(config)));
        // What a call into the system sees when it allocates while this thread backs the region.
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() } as usize + 2;
        allocator.creating.store(me, Ordering::Release);
        let (sender, receiver) = std::sync::mpsc::channel();
        let inner = std::thread::spawn(move || {
            tls::set_backing(true);
            let refused = allocator.create().is_none();
            tls::set_backing(false);
            sender.send(refused).unwrap();
        });
        let refused = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the allocation waited for its own thread");
        inner.join().unwrap();
        assert!(refused);
        // Once the thread is done, the region is created as usual, by a thread that is marked
        // as backing while it backs and not after.
        allocator.creating.store(NOBODY, Ordering::Release);
        let block = NonNull::new(allocator.malloc(16)).unwrap();
        assert_eq!(allocator.backings.load(Ordering::Relaxed), 1);
        assert!(!tls::backing());
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(block) };
    }

    #[test]
    fn a_refused_reservation_publishes_nothing_and_the_next_allocation_asks_again() {
        // The refusal is not remembered.
        let allocator = instance();
        assert!(allocator.publish(Err(Error::OutOfAddressSpace)).is_none());
        assert!(allocator.existing().is_none());
        assert_eq!(allocator.creating.load(Ordering::Relaxed), NOBODY);

        // The next allocation reserves a region.
        let block = NonNull::new(allocator.malloc(16)).unwrap();
        assert!(allocator.existing().is_some());
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(block) };
    }

    #[test]
    fn a_pointer_into_memory_that_was_never_used_has_no_layout() {
        let allocator = instance();
        let block = NonNull::new(allocator.malloc(16)).unwrap();
        // In the region, far past anything that the allocator has handed out or made usable.
        let unused = NonNull::new(block.as_ptr().wrapping_add(64 << 20)).unwrap();
        assert!(allocator.stats().unwrap().committed < 64 << 20);
        assert_eq!(allocator.block_layout(unused), None);
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(block) };
    }

    #[test]
    fn the_default_allocator_picks_its_own_capacity() {
        let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::new()));
        assert_eq!(
            allocator.config().capacity_mode(),
            Capacity::Auto {
                pinned: 0,
                prefault: false
            }
        );
        let block = NonNull::new(allocator.malloc(100)).expect("memory from the default region");
        let stats = allocator.stats().unwrap();
        // Far more than any program uses, so that the capacity is never what it runs out of.
        assert!(stats.capacity >= 64 << 30, "{stats:?}");
        assert!(stats.committed <= stats.capacity);
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(block) };
    }

    /// Held by a test that calls the fork handlers itself, for as long as it looks at what
    /// they did: the handlers act on every region of the process, which tests may share.
    #[allow(
        clippy::disallowed_types,
        reason = "commonware-allocator does not depend on commonware-utils, whose locks the lint prefers"
    )]
    static HANDLERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Makes the calling test the only one that calls the fork handlers, until the guard is
    /// dropped. A test that panics while it holds the lock does not keep the others waiting.
    fn alone() -> std::sync::MutexGuard<'static, ()> {
        HANDLERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn a_fork_finds_no_purge_pass_running_and_does_not_stop_allocation() {
        let _alone = alone();
        let allocator = instance();
        let block = NonNull::new(allocator.malloc(16)).unwrap();
        let region = allocator.existing().unwrap();
        before_fork();
        // What the process is like while it is copied: no pass can start, which maintenance
        // reports by asking to be called again.
        assert!(region.maintain(), "a pass ran during a fork");
        // Memory that was never used can still be committed and handed out, as a fork handler
        // of the program may need.
        let more = NonNull::new(allocator.malloc(8 << 20)).expect("allocation waited for a fork");
        after_fork();
        // SAFETY: the blocks are live and freed once.
        unsafe {
            allocator.free_unsized(more);
            allocator.free_unsized(block);
        }
        allocator.flush_thread();
        allocator.trim();
        assert!(!region.maintain(), "the purge lock was not given back");
    }

    /// Whether the fork that is under way took the purge lock of the region of each allocator.
    fn the_fork_paused(allocators: &[&Bcmalloc]) -> bool {
        allocators.iter().all(|allocator| {
            allocator
                .existing()
                .is_some_and(|region| FORKS.paused(region) && region.purging_is_held())
        })
    }

    #[test]
    fn forks_that_overlap_each_copy_a_process_with_no_purge_pass() {
        use std::{
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        };
        let _alone = alone();
        let (first, second) = (instance(), instance());
        let block = NonNull::new(first.malloc(16)).unwrap();
        // This thread is forking: glibc runs the handlers of forks that two threads make at
        // once side by side.
        before_fork();
        // Another thread makes the first allocation of an allocator, whose region is not one
        // of those that this fork paused.
        let (told, published) = mpsc::channel();
        let publisher = thread::spawn(move || {
            let block = second.malloc(16) as usize;
            told.send(()).unwrap();
            block
        });
        let _ = published.recv_timeout(Duration::from_millis(50));
        // A third thread forks too, and looks at the regions as its fork would copy them.
        let forker = thread::spawn(move || {
            before_fork();
            let paused = the_fork_paused(&[first, second]);
            after_fork();
            paused
        });
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(50) {
            thread::yield_now();
        }
        after_fork();
        let paused = forker.join().unwrap();
        let other = NonNull::new(publisher.join().unwrap() as *mut u8).unwrap();
        assert!(
            paused,
            "a fork that began during another one went on with a purge lock free"
        );
        // SAFETY: the blocks are live and freed once.
        unsafe {
            first.free_unsized(block);
            second.free_unsized(other);
        }
    }

    #[test]
    fn a_fork_handler_of_the_program_can_make_the_first_allocation_of_an_allocator() {
        use std::{sync::mpsc, thread, time::Duration};
        let _alone = alone();
        let allocator = instance();
        let (tell, told) = mpsc::channel();
        // A handler that the program registered before the allocator's own runs between them,
        // on the thread that forks.
        thread::spawn(move || {
            before_fork();
            let block = allocator.malloc(16) as usize;
            let region = allocator.existing().expect("the region of the block");
            // No pass can start, which maintenance reports by asking to be called again.
            let quiet = region.maintain() && !region.purging_is_held();
            after_fork();
            tell.send((block, quiet, region.maintain())).unwrap();
        });
        let (block, quiet, waiting) = told
            .recv_timeout(Duration::from_secs(10))
            .expect("an allocation in a fork handler waited for the fork it was part of");
        assert!(
            quiet,
            "a purge pass could start in a region that joined a fork"
        );
        assert!(!waiting, "no pass can run after the fork");
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(NonNull::new(block as *mut u8).unwrap()) };
    }

    #[test]
    fn the_child_of_a_fork_publishes_though_a_thread_of_its_parent_was_publishing() {
        use std::{sync::mpsc, thread, time::Duration};
        let _alone = alone();
        let allocator = instance();
        before_fork();
        // What the child sees if the process was copied while another thread was publishing
        // a region: that thread's hold on the list, and no thread to let go of it.
        FORKS.strand_a_publisher();
        // A handler of the program that was registered before the allocator's runs in the
        // child before the allocator's own does, and may be the first to use an allocator.
        let (done, is_done) = mpsc::channel();
        thread::spawn(move || done.send(allocator.malloc(16) as usize).unwrap());
        let block = is_done.recv_timeout(Duration::from_secs(10));
        after_fork();
        let block = block.expect("the child waited for a thread of its parent to publish a region");
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(NonNull::new(block as *mut u8).unwrap()) };
    }

    #[test]
    fn a_fork_whose_handler_allocates_does_not_wait_for_a_region_that_waits_for_the_fork() {
        use std::{sync::mpsc, thread, time::Duration};
        let _alone = alone();
        let config = Config::new()
            .capacity(Capacity::Fixed(1 << 26))
            .max_heaps(4)
            .commit(Commit::Populate);
        let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::with_config(config)));
        let (begun, has_begun) = mpsc::channel();
        let (go, may_go) = mpsc::channel();
        let (done, is_done) = mpsc::channel();
        // A thread forks. One of the program's handlers, registered before the allocator's,
        // runs between them and allocates from an allocator that another thread is the first
        // to use, and so is backing up front.
        thread::spawn(move || {
            before_fork();
            begun.send(()).unwrap();
            may_go.recv().unwrap();
            let block = allocator.malloc(16) as usize;
            after_fork();
            done.send(block).unwrap();
        });
        has_begun.recv().unwrap();
        let backer = thread::spawn(move || allocator.malloc(16) as usize);
        // The other thread has the region to itself from here until it has published it.
        while allocator.creating.load(Ordering::Acquire) == NOBODY && allocator.existing().is_none()
        {
            thread::yield_now();
        }
        go.send(()).unwrap();
        let block = is_done
            .recv_timeout(Duration::from_secs(20))
            .expect("the fork waited for the region, and the region for the fork");
        let other = backer.join().unwrap();
        // SAFETY: the blocks are live and freed once.
        unsafe {
            allocator.free_unsized(NonNull::new(block as *mut u8).unwrap());
            allocator.free_unsized(NonNull::new(other as *mut u8).unwrap());
        }
    }

    #[test]
    fn the_first_allocation_of_an_allocator_does_not_wait_for_a_fork() {
        use std::{sync::mpsc, thread, time::Duration};
        let _alone = alone();
        let allocator = instance();
        before_fork();
        // A thread may hold a lock that the fork takes after this handler, in a handler of a
        // library that was loaded earlier or in the C library, so its allocation must not wait.
        let (done, is_done) = mpsc::channel();
        thread::spawn(move || done.send(allocator.malloc(16) as usize).unwrap());
        let block = is_done.recv_timeout(Duration::from_secs(10));
        // The region was not there when the fork began, and no pass may start in it now.
        let quiet = allocator.existing().is_none_or(Region::maintain);
        after_fork();
        let block = block.expect("a first allocation waited for a fork to end");
        assert!(
            quiet,
            "a purge pass ran in a region that was published during a fork"
        );
        let region = allocator.existing().unwrap();
        assert!(!region.maintain(), "no pass can run after the fork");
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(NonNull::new(block as *mut u8).unwrap()) };
    }

    #[test]
    fn a_refused_configuration_is_not_tried_again() {
        let config = Config::new().max_heaps(0);
        let allocator: &'static Bcmalloc = Box::leak(Box::new(Bcmalloc::with_config(config)));
        assert!(allocator.malloc(16).is_null());
        assert_eq!(allocator.creating.load(Ordering::Relaxed), REFUSED);
        assert!(allocator.malloc(16).is_null());
        assert!(allocator.stats().is_none());
        assert_eq!(
            allocator.reserves.load(Ordering::Relaxed),
            1,
            "the refused configuration was tried again"
        );
    }

    #[test]
    fn a_block_can_be_freed_and_resized_with_the_layout_the_allocator_reports() {
        let allocator = instance();
        for (size, align) in [(1, 1), (100, 8), (5000, 64), (300_000, 4096), (3 << 20, 16)] {
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: the layout has a non-zero size.
            let block = NonNull::new(unsafe { allocator.alloc(layout) }).unwrap();
            let held = allocator.block_layout(block).unwrap();
            assert!(
                held.size() >= size,
                "{size} fits in what the allocator holds"
            );
            // SAFETY: the block is live, and the reported layout is valid for resizing it.
            let grown = unsafe { allocator.realloc(block.as_ptr(), held, held.size() * 2) };
            let grown = NonNull::new(grown).unwrap();
            let held = allocator.block_layout(grown).unwrap();
            assert!(held.size() >= size * 2);
            // SAFETY: the block is live, and the reported layout is valid for freeing it.
            unsafe { allocator.dealloc(grown.as_ptr(), held) };
        }
        let outside = NonNull::from(&0_u64).cast::<u8>();
        assert_eq!(
            allocator.block_layout(outside),
            None,
            "a pointer outside the region"
        );
    }
    #[test]
    fn a_block_of_a_size_that_is_not_a_multiple_of_16_reports_the_alignment_it_has() {
        let allocator = instance();
        let layout = Layout::from_size_align(24, 8).unwrap();
        // Blocks of 24 bytes follow each other in their slab, so every other one starts 8 bytes
        // past a multiple of 16.
        let blocks: Vec<_> = (0..16)
            // SAFETY: the layout has a non-zero size.
            .map(|_| NonNull::new(unsafe { allocator.alloc(layout) }).unwrap())
            .collect();
        let (odd, even): (Vec<_>, Vec<_>) = blocks
            .into_iter()
            .partition(|block| block.addr().get() % 16 == 8);
        let [resized, moved, freed, ..] = odd[..] else {
            panic!("too few blocks 8 bytes past a multiple of 16");
        };
        for &block in &odd {
            let held = allocator.block_layout(block).unwrap();
            assert_eq!(held.size(), 24);
            assert!(
                block.addr().get().is_multiple_of(held.align()),
                "the block has the alignment its layout reports"
            );
        }

        // The reported layout resizes the block in place and frees it.
        let held = allocator.block_layout(resized).unwrap();
        // SAFETY: the block is live, and the reported layout is valid for resizing it.
        let same = unsafe { allocator.realloc(resized.as_ptr(), held, 16) };
        assert_eq!(same, resized.as_ptr(), "a block that still fits stays");
        let held = allocator.block_layout(resized).unwrap();
        // SAFETY: the block is live, and the reported layout is valid for freeing it.
        unsafe { allocator.dealloc(same, held) };

        // A C-style resize returns a block aligned to 16 with the contents kept.
        // SAFETY: the block holds 24 bytes.
        unsafe { moved.as_ptr().write_bytes(7, 24) };
        // SAFETY: the block is live and the size is not zero.
        let realigned = NonNull::new(unsafe { allocator.realloc_unsized(moved, 16) }).unwrap();
        assert!(realigned.addr().get().is_multiple_of(16));
        // SAFETY: the new block holds the first 16 bytes of the old one.
        let kept = unsafe { core::slice::from_raw_parts(realigned.as_ptr(), 16) };
        assert!(kept.iter().all(|&byte| byte == 7));
        // SAFETY: each block is live and freed once.
        unsafe {
            allocator.free_unsized(realigned);
            allocator.dealloc(freed.as_ptr(), allocator.block_layout(freed).unwrap());
            for &block in odd[3..].iter().chain(&even) {
                allocator.dealloc(block.as_ptr(), layout);
            }
        }
    }
    #[test]
    fn frees_without_a_layout_return_everything_from_any_thread() {
        let allocator = instance();
        let sizes = [1, 100, 5000, 300_000, 3 << 20];
        let blocks: Vec<_> = sizes
            .iter()
            .map(|&size| {
                let layout = Layout::from_size_align(size, 16).unwrap();
                // SAFETY: the layout has a non-zero size.
                NonNull::new(unsafe { allocator.alloc(layout) })
                    .unwrap()
                    .addr()
                    .get()
            })
            .collect();
        let (mine, theirs) = blocks.split_at(2);
        let theirs = theirs.to_vec();
        // A fresh thread has no heap, so its first free takes the path that binds one.
        std::thread::spawn(move || {
            for &addr in &theirs {
                // SAFETY: each block is live and freed once.
                unsafe { allocator.free_unsized(NonNull::new(addr as *mut u8).unwrap()) };
            }
        })
        .join()
        .unwrap();
        let mut outside = 0_u8;
        // SAFETY: as above, and the last pointer is not in the region.
        unsafe {
            for &addr in mine {
                allocator.free_unsized(NonNull::new(addr as *mut u8).unwrap());
            }
            allocator.free_unsized(NonNull::from(&mut outside));
        }
        allocator.flush_thread();
        allocator.trim();
        let stats = allocator.stats().unwrap();
        assert_eq!(stats.free, stats.capacity, "every block went back");
    }

    #[test]
    fn malloc_serves_every_size_aligned_and_refuses_impossible_ones() {
        let allocator = instance();
        let sizes = [
            0,
            1,
            15,
            16,
            17,
            8191,
            8192,
            8193,
            100_000,
            600_000,
            5 << 20,
        ];
        let blocks: Vec<_> = sizes
            .iter()
            .map(|&size| (allocator.malloc(size), size))
            .collect();
        for &(block, size) in &blocks {
            assert!(!block.is_null(), "{size} bytes");
            assert!(
                block.addr().is_multiple_of(16),
                "{size} bytes are aligned to 16"
            );
            let held = allocator
                .block_layout(NonNull::new(block).unwrap())
                .unwrap();
            assert!(held.size() >= size.max(1), "{size} bytes fit in the block");
            // SAFETY: the block holds the size in bytes.
            unsafe { block.write_bytes(0xa5, size) };
        }
        let distinct: std::collections::BTreeSet<_> = blocks.iter().map(|&(b, _)| b).collect();
        assert_eq!(
            distinct.len(),
            blocks.len(),
            "a zero-sized request gets a block of its own"
        );
        assert!(allocator.malloc(usize::MAX).is_null());
        assert!(allocator.malloc(usize::MAX / 2).is_null());
        for (block, _) in blocks {
            // SAFETY: each block is live and freed once.
            unsafe { allocator.free_unsized(NonNull::new(block).unwrap()) };
        }
    }
    #[test]
    fn c_style_resizing_and_sizes_need_no_layout() {
        let allocator = instance();
        let block = NonNull::new(allocator.malloc(100)).unwrap();
        // SAFETY: the block is live.
        assert_eq!(unsafe { allocator.usable_size(block) }, Some(112));
        // SAFETY: the block holds 100 bytes.
        unsafe { block.as_ptr().write_bytes(7, 100) };
        // SAFETY: the block is live and the sizes are not zero.
        let same = unsafe { allocator.realloc_unsized(block, 60) };
        assert_eq!(same, block.as_ptr(), "a block that still fits stays");
        // SAFETY: as above.
        let grown = NonNull::new(unsafe { allocator.realloc_unsized(block, 300_000) }).unwrap();
        assert_ne!(grown, block);
        // SAFETY: the grown block holds the first 60 bytes of the old one.
        let kept = unsafe { core::slice::from_raw_parts(grown.as_ptr(), 60) };
        assert!(kept.iter().all(|&b| b == 7));
        // SAFETY: the block is live.
        let held = unsafe { allocator.usable_size(grown) };
        assert_eq!(held, Some(5 * (64 << 10)));
        // SAFETY: as above.
        assert!(unsafe { allocator.realloc_unsized(grown, usize::MAX) }.is_null());
        let mut outside = 0_u8;
        // SAFETY: the pointer is outside the region.
        let held = unsafe { allocator.usable_size(NonNull::from(&mut outside)) };
        assert_eq!(held, None);
        // SAFETY: the block is live and freed once.
        unsafe { allocator.free_unsized(grown) };
    }
    #[test]
    fn a_thread_whose_first_call_resizes_or_zeroes_binds_a_heap() {
        let allocator = instance();
        let layout = Layout::from_size_align(100, 8).unwrap();
        // SAFETY: the layout is not zero sized.
        let block = unsafe { allocator.alloc(layout) }.addr();
        std::thread::spawn(move || {
            let block = ptr::with_exposed_provenance_mut::<u8>(block);
            // SAFETY: the block is live with this layout, and the new size is valid.
            let grown = unsafe { allocator.realloc(block, layout, 5000) };
            assert!(!grown.is_null());
            // SAFETY: the grown block is live with the new layout.
            unsafe { allocator.dealloc(grown, Layout::from_size_align(5000, 8).unwrap()) };
        })
        .join()
        .unwrap();
        std::thread::spawn(move || {
            let zeroed = Layout::from_size_align(3000, 16).unwrap();
            // SAFETY: the layout is not zero sized.
            let block = unsafe { allocator.alloc_zeroed(zeroed) };
            // SAFETY: the block holds 3000 bytes.
            let bytes = unsafe { core::slice::from_raw_parts(block, 3000) };
            assert!(bytes.iter().all(|&b| b == 0));
            // SAFETY: the block is live with this layout.
            unsafe { allocator.dealloc(block, zeroed) };
        })
        .join()
        .unwrap();
        assert_eq!(allocator.config().heap_count(), 4);
    }

    #[test]
    fn threads_past_max_heaps_borrow_spares_until_a_heap_is_free() {
        use std::sync::mpsc;
        let allocator = instance();
        let layout = Layout::from_size_align(100, 8).unwrap();
        // Four threads take every heap and keep them until they are told to exit.
        let (bound, all_bound) = mpsc::channel();
        let mut holders: Vec<_> = (0..4)
            .map(|_| {
                let bound = bound.clone();
                let (exit, told_to_exit) = mpsc::channel::<()>();
                let thread = std::thread::spawn(move || {
                    // SAFETY: the layout is not zero sized, and the block is freed once.
                    unsafe { allocator.dealloc(allocator.alloc(layout), layout) };
                    bound.send(()).unwrap();
                    told_to_exit.recv().unwrap();
                });
                (exit, thread)
            })
            .collect();
        for _ in 0..4 {
            all_bound.recv().unwrap();
        }
        assert_eq!(allocator.stats().unwrap().heaps_in_use, 4);

        let (borrowed, all_borrowed) = mpsc::channel();
        let (go, told_to_go) = mpsc::channel::<()>();
        let latecomer = std::thread::spawn(move || {
            // Every heap is taken, so each call borrows a spare.
            // SAFETY: the layout is not zero sized.
            let block = unsafe { allocator.alloc(layout) };
            assert!(!block.is_null());
            // SAFETY: the block holds 100 bytes, is live with its layout, and the new size is
            // valid.
            let grown = unsafe {
                block.write_bytes(5, 100);
                allocator.realloc(block, layout, 300_000)
            };
            // SAFETY: the grown block holds at least 100 bytes.
            let kept = unsafe { core::slice::from_raw_parts(grown, 100) };
            assert!(kept.iter().all(|&b| b == 5));
            // SAFETY: the grown block is live with the new size, and is freed once.
            unsafe { allocator.dealloc(grown, Layout::from_size_align(300_000, 8).unwrap()) };
            let zeroed = NonNull::new(allocator.calloc(10, 100)).unwrap();
            // SAFETY: the block holds 1000 bytes.
            let bytes = unsafe { core::slice::from_raw_parts(zeroed.as_ptr(), 1000) };
            assert!(bytes.iter().all(|&b| b == 0));
            // SAFETY: the block is live, the size is not zero, and the result is freed once.
            unsafe {
                let moved = NonNull::new(allocator.realloc_unsized(zeroed, 5000)).unwrap();
                allocator.free_unsized(moved);
            }
            assert!(allocator.bound_heap().is_none(), "no heap was free to bind");
            borrowed.send(()).unwrap();
            told_to_go.recv().unwrap();
            // SAFETY: as for the first block.
            unsafe { allocator.dealloc(allocator.alloc(layout), layout) };
            assert!(
                allocator.bound_heap().is_some(),
                "the next call after a heap is free binds it"
            );
        });
        all_borrowed.recv().unwrap();
        // Joining a thread waits for its key destructor, which gives its heap back.
        let (exit, thread) = holders.remove(0);
        exit.send(()).unwrap();
        thread.join().unwrap();
        go.send(()).unwrap();
        latecomer.join().unwrap();
        for (exit, thread) in holders {
            exit.send(()).unwrap();
            thread.join().unwrap();
        }
        assert_eq!(allocator.stats().unwrap().heaps_in_use, 0);
        allocator.trim();
        let stats = allocator.stats().unwrap();
        assert_eq!(
            stats.free, stats.capacity,
            "the heaps and the spares gave everything back"
        );
    }

    #[test]
    fn flushing_a_thread_returns_what_its_heap_kept() {
        let allocator = instance();
        std::thread::spawn(move || {
            let layout = Layout::new::<[u8; 100]>();
            // SAFETY: the layout is not zero sized.
            let blocks: Vec<_> = (0..1000)
                .map(|_| unsafe { allocator.alloc(layout) })
                .collect();
            for block in blocks {
                // SAFETY: each block came from this allocator with this layout and is freed once.
                unsafe { allocator.dealloc(block, layout) };
            }
            let held = allocator.stats().unwrap();
            assert!(
                held.free < held.capacity,
                "the heap keeps some blocks and a slab"
            );
            allocator.flush_thread();
            let after = allocator.stats().unwrap();
            assert_eq!(
                after.free, after.capacity,
                "everything went back to the region"
            );
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_thread_that_alternates_between_allocators_keeps_one_heap_in_each() {
        let (first, second) = (instance(), instance());
        let layout = Layout::from_size_align(64, 8).unwrap();
        for _ in 0..20 {
            for allocator in [first, second] {
                // SAFETY: the layout is not zero sized, and the block is freed once.
                unsafe {
                    let block = allocator.alloc(layout);
                    assert!(!block.is_null());
                    allocator.dealloc(block, layout);
                }
            }
        }
        assert_eq!(first.stats().unwrap().heaps_in_use, 1);
        assert_eq!(second.stats().unwrap().heaps_in_use, 1);
    }
}
