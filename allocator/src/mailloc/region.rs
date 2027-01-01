//! The region, which is one contiguous reservation holding the metadata of the allocator and every
//! byte it hands out.
//!
//! Everything lives in a single mapping, laid out so that the zero-filled pages the kernel provides
//! are a valid initial state for all of it. Creating a region writes its header and, unless the
//! configuration asks to populate the memory up front, nothing else, so a region of any size costs
//! address space until it is used.
//!
//! ```text
//!   +--------+-------+-----------+-------------+-----------+---------+-----+-------------------+
//!   | Region | heap  | bin slots | descriptors | chunk map | bitmaps | pad | chunks (managed   |
//!   | header | slots | per heap  | 640 B/chunk | 8 B/chunk | 4 bits  |     | memory), 64 KiB   |
//!   +--------+-------+-----------+-------------+-----------+---------+-----+-------------------+
//!   |<--------------- metadata, about 1% of the region ---------------->|<-- the other 99% ->|
//! ```
//!
//! Metadata sits next to the data it describes but never inside it. The descriptor of a block is
//! found by arithmetic on its address, and so is its entry in the chunk map, which records the heap
//! that owns each chunk and the size class of the slab it belongs to. That map is what TCMalloc and
//! snmalloc call a pagemap, and here it is a flat array because the region is one reservation. No
//! header is read from user memory, so a buffer overflow in the program cannot corrupt the
//! bookkeeping of the allocator, and freeing needs no lookup structure.
//!
//! A [`Region`] is the shared, thread-safe half of the allocator. Threads take a [`Heap`] from it
//! to allocate. A [`Mapping`] owns the memory behind a region and unmaps it on drop.

use crate::mailloc::{
    cache::CacheLine,
    chunks::{CHUNK_SHIFT, CHUNK_SIZE, Chunks, Shape, WORD},
    config::{Capacity, Commit, Config, Purge},
    frontier::{Backing, Table},
    heap::{Claim, Heap, HeapData},
    size_class::{BIN_SLOTS, Class, Request, classify},
    slab::{Block, Slab},
    sync::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering, backoff, fence, yield_now},
    sys,
};
use core::{
    alloc::Layout,
    fmt,
    marker::PhantomData,
    mem,
    ops::Range,
    ptr::{self, NonNull},
    slice,
};

/// How often the purge clock ticks, in milliseconds, and how long free chunks must have gone
/// unused before they go back to the OS.
const PURGE_INTERVAL_MS: u64 = 10;

/// How long a purge pass that an allocating thread runs may take, in nanoseconds, before it
/// leaves the rest to the next tick. The thread was on its way to allocate, so the pass is kept
/// to a tenth of the interval. PartitionAlloc bounds its periodic reclaim the same way, at 2 ms
/// a round. A pass from [`Region::maintain`] or [`Region::trim`] has no such bound.
const PASS_BUDGET_NS: u64 = 1_000_000;

/// The alignment of the managed memory: one bitmap word of 64 chunks, 4 MiB. Every word then covers
/// two whole huge pages, and every slab, which is at most 8 chunks, starts on a multiple of its
/// size.
const SLAB_ALIGN: usize = 64 * CHUNK_SIZE;

/// How many times longer free chunks of the zone of transparent huge pages wait before they are
/// given back. A huge page that is given back and then used again costs a fault that clears 2 MiB,
/// and big blocks that a program frees and allocates in turn would pay it every time, so idle huge
/// pages wait 100 ms, as jemalloc lets dirty pages decay instead of returning them at once.
const HUGE_PURGE_WAIT: u64 = 10;

/// The chunks in one transparent huge page of 2 MiB.
pub(crate) const HUGE_PAGE_CHUNKS: usize = (2 << 20) / CHUNK_SIZE;

/// The most address space a region reserves when the program leaves the capacity to the
/// allocator. On Linux a region of 16 TiB takes an eighth of the 47-bit address space of x86-64
/// and has 160 GiB of address space for its descriptors, and no machine has that much memory
/// to put in it. macOS takes about 0.65 ms to map each TiB and 1 ms to unmap it, whatever the
/// protection, so the default there is 1 TiB.
#[cfg(target_os = "linux")]
const AUTO_CAPACITY: usize = 16 << 40;
#[cfg(not(target_os = "linux"))]
const AUTO_CAPACITY: usize = 1 << 40;

/// The least such a region settles for when the system refuses more, 64 MiB.
const AUTO_CAPACITY_MIN: usize = 64 << 20;

/// How many times a trim yields to the pass that holds the purge lock before it leaves the free
/// chunks to the purge clock. A holder that no longer exists, as in the child of a fork, never
/// lets go, so the wait is bounded. A long pass can outlast it.
const TRIM_WAITS: u32 = 1 << 16;

/// Why a region could not be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The capacity is smaller than one chunk or at least 128 TiB, there are no heaps or more
    /// than 2^31, the sizes overflow, or a capacity that the allocator picks is combined with
    /// backing the region up front.
    InvalidConfig,
    /// The operating system refused to reserve the address space.
    OutOfAddressSpace,
    /// The operating system refused to make the memory that every region needs from the start
    /// usable, for example because of a limit on committed memory, or to back a region that
    /// [`Commit::Populate`] backs up front.
    OutOfMemory,
    /// [`Commit::Lock`] was requested and the kernel would not pin the memory.
    LockFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid region configuration",
            Self::OutOfAddressSpace => "the operating system refused to reserve the region",
            Self::OutOfMemory => "the operating system refused the region's first memory",
            Self::LockFailed => "the operating system refused to pin the region in memory",
        })
    }
}

impl core::error::Error for Error {}

/// A snapshot of a region's occupancy, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// The size of the managed memory, which is the most the region can ever hand out. For
    /// [`Capacity::Auto`] it is what the allocator settled on.
    pub capacity: usize,
    /// How much of it is not currently part of any slab or huge allocation. Memory inside slabs
    /// that is free but not yet returned is not counted.
    pub free: usize,
    /// How much of it has been made usable so far. On Linux the managed memory is committed in
    /// steps as it is first needed and stays committed, so this only grows. Elsewhere, and in a
    /// region that is backed up front, it is the capacity.
    pub committed: usize,
    /// How many heaps are claimed right now.
    pub heaps_in_use: usize,
    /// How much of it the region keeps once it holds it: the pin of [`Config::pin`], rounded
    /// down to whole chunks and at most the capacity, or zero if nothing is pinned.
    pub pinned: usize,
    /// How much of it is in chunks that may hold pages: those in use, those that were freed and
    /// not given back since, and shares backed at creation with [`Config::prefault_pin`]. The pin
    /// is measured against this. It does not count pages that come before a chunk is used via a
    /// transparent huge page, locked memory or an eagerly backed region.
    pub resident: usize,
}

/// The shared state of an allocator, made of the chunk bitmap, the slab descriptors and the heap
/// slots.
///
/// A region is thread-safe. Threads allocate by taking a [`Heap`] from it with [`Region::heap`].
#[derive(Debug)]
pub struct Region<'a> {
    base: *mut u8,
    chunks: Chunks<'a>,
    /// One descriptor for every chunk, and for every chunk of a slab the owning heap and the
    /// class (see [`Entry`]). They are reached through pointers and not as slices, because on
    /// Linux only the entries of chunks that have been claimed are sure to be accessible.
    slabs: *const Slab,
    map: *const AtomicU64,
    /// The heap slots. The last `spares` of them are spare heaps, which [`Region::heap`] never
    /// hands out and threads without a heap of their own borrow one operation at a time.
    heaps: *const HeapData,
    heap_count: usize,
    spares: usize,
    /// How many of the heap slots that [`Region::heap`] hands out are committed with their bin
    /// slots, from the first. The spare heaps always are, and their bin slots are committed when
    /// they are first borrowed.
    heaps_backed: AtomicUsize,
    /// The bin slots of every heap, `bin_stride` for each, owned by whoever claims the heap.
    bin_slots: *mut *mut Block,
    /// How many bin slots apart the slots of two heaps are: [`BIN_SLOTS`], or more where the slots
    /// of a heap fill whole pages of their own.
    bin_stride: usize,
    /// Whether the bin slots of a heap are backed with memory when it is first claimed.
    prefault: bool,
    /// How many NUMA nodes the region is split between, and into how many zones the part of each
    /// node is split. See [`Region::part`].
    nodes: usize,
    zones: usize,
    /// How many heap slots may have been claimed. Slots at or beyond it are untouched, so the
    /// operations that visit every slot stop here.
    claimed_mark: AtomicUsize,
    /// How many of the slots that [`Region::heap`] hands out are not held. A claim takes one
    /// before it looks for the slot, and giving a heap up returns it.
    vacant: AtomicUsize,
    /// Whether allocating threads run the purge clock. See [`Purge`].
    purge_inline: bool,
    /// How many chunks may hold pages before a purge pass gives any back: the chunks that the
    /// region pins and one bitmap word more, or zero if it pins none. A pass looks at the count
    /// before every run it gives back, and a run is at most the chunks of one word, so the
    /// region never holds less than its pin because of a pass. The count says nothing about
    /// where the chunks lie, which depends on the workload.
    floor: usize,
    clock: Clock,
    occupancy: Occupancy,
    /// Where to read whether a fork that pauses this region is under way, if any does: the
    /// flag of its [`Forks`].
    forking: AtomicPtr<AtomicBool>,
    /// The next of the regions that those forks pause.
    #[cfg(any(test, not(feature = "loom")))]
    next_at_fork: AtomicPtr<Region<'static>>,
    /// How many calls of [`Region::rescue`] are under way.
    #[cfg(all(test, not(feature = "loom")))]
    rescues: AtomicUsize,
    /// The most calls of [`Region::rescue`] that were under way at once.
    #[cfg(all(test, not(feature = "loom")))]
    pub(crate) deepest_rescue: AtomicUsize,
    #[cfg(feature = "mailloc-metrics")]
    counters: crate::mailloc::metrics::RegionCounters,
    _storage: PhantomData<&'a [HeapData]>,
}

/// Takes `lock`, which is held while it is true, or returns false if another thread has it.
/// A thread that finds the lock held writes nothing, which leaves the lock's cache line with
/// its holder, and under loom leaves no store behind that the model could read for ever.
fn try_take(lock: &AtomicBool) -> bool {
    lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

/// Takes `lock` as [`try_take`] does, and waits while another thread has it.
#[cfg(any(test, not(feature = "loom")))]
fn take(lock: &AtomicBool) {
    while lock.load(Ordering::Relaxed) || !try_take(lock) {
        yield_now();
    }
}

/// What the regions of the global allocator and the forks of the process share, so that a fork
/// copies no region with a purge pass in it: the child has none of the other threads, and a
/// pass that one of them was making would leave it a purge lock that nobody gives back and
/// chunks that nobody holds.
///
/// A fork is the time from [`before`](Self::before) to [`after`](Self::after), which the
/// thread that forks calls around the copy. It takes the purge lock of every region in the
/// list, which waits for the passes that are running there. A region that joins the list later
/// is one that the fork does not hold, and a pass does not start in a region while a fork is
/// under way, which it reads before it takes the purge lock. Three orders make that enough:
///
/// - A region joins the list and is published in one step that no fork's reading of the list
///   falls into, because both hold `links`. So a region that a fork did not find was
///   published after the fork had read the list, and so after the fork had begun.
/// - A thread only makes a pass in a region that it found published, so it reads whether a
///   fork is under way after that fork began, and finds that it is, until the fork is over.
/// - In a region that the fork did find, a pass that read too early either has the purge lock,
///   and the fork waits for it, or finds the lock taken.
///
/// `links` is held for a few instructions and nothing waits while it holds it, so nothing
/// that a thread holds while it allocates for the first time can be what a fork waits for.
/// It names the process of its holder, as the turn to commit does, and a process takes it
/// over from another: the child of a fork has no thread to give back what a thread of its
/// parent held at the copy, and a fork handler of the program may allocate in the child
/// before any handler of the allocator has run. The list is whole at every moment in which
/// it is held, so whoever takes it over finds it so. `forking` is held across the fork, by
/// forks alone.
#[cfg(any(test, not(feature = "loom")))]
#[derive(Debug)]
pub(crate) struct Forks {
    /// Whether a thread is between its calls of `before` and `after`. Forks take turns
    /// through it: some systems run the handlers of forks that two threads make at once side
    /// by side, and the second would replace `paused`.
    forking: AtomicBool,
    /// The process id of the thread that has a region join the list and publishes it, or
    /// that reads the list for a fork, or zero.
    links: AtomicUsize,
    /// The regions that forks pause, newest first.
    first: AtomicPtr<Region<'static>>,
    /// The newest of the regions whose purge lock the fork that is under way took.
    paused: AtomicPtr<Region<'static>>,
}

#[cfg(any(test, not(feature = "loom")))]
impl Forks {
    /// No regions and no fork.
    #[cfg(not(feature = "loom"))]
    pub(crate) const fn new() -> Self {
        Self {
            forking: AtomicBool::new(false),
            links: AtomicUsize::new(0),
            first: AtomicPtr::new(ptr::null_mut()),
            paused: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// No regions and no fork. loom's atomics have no constant constructors.
    #[cfg(feature = "loom")]
    pub(crate) fn new() -> Self {
        Self {
            forking: AtomicBool::new(false),
            links: AtomicUsize::new(0),
            first: AtomicPtr::new(ptr::null_mut()),
            paused: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// Runs `act` while no other thread changes or reads the list.
    fn linking<T>(&self, act: impl FnOnce() -> T) -> T {
        // SAFETY: getpid has no preconditions and cannot fail.
        let me = unsafe { libc::getpid() } as usize;
        loop {
            // A thread only writes once it has seen that it may have the list: nobody has
            // it, or a thread of the process that this one was forked from.
            let holder = self.links.load(Ordering::Relaxed);
            if holder != me
                && self
                    .links
                    .compare_exchange(holder, me, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
            yield_now();
        }
        let done = act();
        self.links.store(0, Ordering::Release);
        done
    }

    /// Runs `act` on the regions from `first` to the oldest.
    fn each(first: *mut Region<'static>, act: fn(&Region<'static>)) {
        let mut next = first;
        // SAFETY: a region stays alive for as long as it is in the list.
        while let Some(region) = unsafe { next.as_ref() } {
            act(region);
            next = region.next_at_fork.load(Ordering::Acquire);
        }
    }

    /// Has `region` join the regions that forks pause and calls `publish`, which makes the
    /// region known to other threads.
    ///
    /// # Safety
    ///
    /// `region` must be a region that no other thread knows of. It must stay alive for as long as
    /// `self` is used, and `self` must stay alive for as long as the region is used.
    pub(crate) unsafe fn publish(&self, region: *mut Region<'static>, publish: impl FnOnce()) {
        // SAFETY: the caller keeps the region alive.
        let new = unsafe { &*region };
        new.forking
            .store(ptr::from_ref(&self.forking).cast_mut(), Ordering::Relaxed);
        self.linking(|| {
            // Acquired, because a thread that took the list over from another process did
            // not get it from the thread that stored this.
            let first = self.first.load(Ordering::Acquire);
            new.next_at_fork.store(first, Ordering::Relaxed);
            self.first.store(region, Ordering::Release);
            publish();
        });
    }

    /// Begins a fork: waits for the fork that is under way and for the purge passes that are
    /// running, and keeps new passes from starting.
    ///
    /// The turn to commit memory is not taken. The child takes over a turn that a thread of
    /// its parent had when their process ids differ, because the turn names its process id, and
    /// a thread that held the turn through the fork would wait for itself if a fork handler of
    /// the program allocated.
    pub(crate) fn before(&self) {
        take(&self.forking);
        let first = self.linking(|| self.first.load(Ordering::Acquire));
        self.paused.store(first, Ordering::Relaxed);
        Self::each(first, Region::pause_purging);
    }

    /// Ends a fork, in the process that forked and in its child, and lets purge passes run
    /// again.
    pub(crate) fn after(&self) {
        Self::each(self.paused.load(Ordering::Relaxed), Region::resume_purging);
        self.forking.store(false, Ordering::Release);
    }

    /// The published region whose managed memory holds `ptr`, if any.
    #[cfg(not(feature = "loom"))]
    pub(crate) fn containing(&self, ptr: *const u8) -> Option<&Region<'static>> {
        // The first region is read under `links`, as a fork reads it: a region in the list has
        // been published by the time `links` is given back.
        let mut next = self.linking(|| self.first.load(Ordering::Acquire));
        // SAFETY: a published region stays in the list and alive for as long as `self` is used.
        while let Some(region) = unsafe { next.as_ref() } {
            if region.contains(ptr) {
                return Some(region);
            }
            next = region.next_at_fork.load(Ordering::Acquire);
        }
        None
    }

    /// Whether the fork that is under way took the purge lock of `region`.
    #[cfg(all(test, not(miri)))]
    pub(crate) fn paused(&self, region: &Region<'_>) -> bool {
        let mut next = self.paused.load(Ordering::Relaxed);
        // SAFETY: a region stays alive for as long as it is in the list.
        while let Some(paused) = unsafe { next.as_ref() } {
            if ptr::eq(
                ptr::from_ref(paused).cast::<u8>(),
                ptr::from_ref(region).cast(),
            ) {
                return true;
            }
            next = paused.next_at_fork.load(Ordering::Acquire);
        }
        false
    }

    /// Leaves `links` held by a process that this one is not, as a thread that was
    /// publishing a region when the process was copied leaves it in the copy.
    #[cfg(all(test, not(feature = "loom"), not(miri)))]
    pub(crate) fn strand_a_publisher(&self) {
        // Taken only from nobody, so that a thread that holds it keeps it. No process has this
        // number.
        while self
            .links
            .compare_exchange(0, usize::MAX, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            yield_now();
        }
    }
}

/// The state of the purge clock, on lines of its own. Every free of chunks writes `aging`, and
/// sharing a line with the fields above, which every claim of chunks reads, would make each free
/// take that line away from the cores that claim.
#[derive(Debug)]
struct Clock {
    _line: [CacheLine; 0],
    /// When the purge clock next ticks, in milliseconds on the monotonic clock.
    next_purge: AtomicU64,
    /// Whether any free chunk may still be waiting to be purged or to age towards it. A pass
    /// that leaves chunks because the region holds no more than it keeps leaves this clear, and
    /// the next free sets it.
    aging: AtomicBool,
    /// Held by the one purge pass that is giving pages back, whoever started it.
    purging: AtomicBool,
    /// Set when the region keeps every page it has backed: from the start in a region backed up
    /// front, and from the first time the kernel refuses to take pages back, as it does for pages
    /// that the program locked in memory. The purge clock then stops, and `trim` leaves pages.
    keeps_pages: AtomicBool,
}

/// How many chunks slabs and blocks of whole chunks hold, which tells a big process from a small
/// one and is what [`Region::stats`] reports. Every claim and free of chunks writes it, so it keeps
/// a line of its own, away from `aging`, which the slow paths of allocation read.
#[derive(Debug)]
struct Occupancy {
    _line: [CacheLine; 0],
    chunks: AtomicUsize,
    /// How many chunks may hold pages: those in use, and those that are free and were not
    /// given back since they were last used. A claim adds the chunks that were not among them
    /// and a purge pass takes off the ones it gives back. A free moves a chunk from one kind
    /// to the other, and a claim that is rolled back never counted.
    resident: AtomicUsize,
}

/// A region with this many chunks in use, 64 MiB, belongs to a process big enough that the
/// slabs of its classes that fill slabs go to the zone of transparent huge pages whatever the size
/// of their heap. See [`Region::is_big`].
const BIG_REGION_CHUNKS: usize = 1024;

// SAFETY: the raw pointer is an address into memory the region owns, and every shared structure
// behind the references is either atomic or handed out under an exclusive claim.
unsafe impl Send for Region<'_> {}
// SAFETY: as above.
unsafe impl Sync for Region<'_> {}

/// The storage a [`Region`] is assembled from.
///
/// * `base` must point to `chunk_count` chunks of memory aligned to 4 MiB, valid for as long as
///   `'a`, and used by nothing else.
/// * `bitmap` must point to zeroed bitmap storage for `chunk_count` chunks, `slabs` to that many
///   unused descriptors and `map` to that many entries, and `control` must be zeroed control
///   storage for the chunks and their parts.
/// * Unless the backing is [`Backing::Ready`], the chunks and those three arrays need only be
///   accessible where the backing has committed them, and must read as zeros when they first
///   are.
/// * `heaps` must point to `heap_count` unclaimed heap slots, the last `spare_heaps` of which
///   are spare heaps, and `bin_slots` to `bin_stride` pointers for each of them, where
///   `bin_stride` is at least [`BIN_SLOTS`]. Unless the backing is [`Backing::Ready`], the spare
///   heaps are accessible and the rest becomes so when [`sys::commit`] is called on its pages,
///   where the bin slots of a heap fill whole pages of their own. Otherwise all of it is.
pub(crate) struct Parts<'a> {
    pub(crate) base: *mut u8,
    pub(crate) bitmap: *const AtomicU64,
    pub(crate) control: &'a [AtomicU64],
    pub(crate) chunk_count: usize,
    pub(crate) slabs: *const Slab,
    pub(crate) map: *const AtomicU64,
    pub(crate) heaps: *const HeapData,
    pub(crate) heap_count: usize,
    pub(crate) spare_heaps: usize,
    pub(crate) bin_slots: *mut *mut Block,
    pub(crate) bin_stride: usize,
    /// How many NUMA nodes to split the chunks between, at least 1.
    pub(crate) nodes: usize,
    /// Whether the part of each node has a zone for transparent huge pages. See [`Region::part`].
    pub(crate) huge_zone: bool,
    /// Who gives idle memory back.
    pub(crate) purge: Purge,
    /// How many chunks the region keeps once it holds them. See [`Capacity::Auto`].
    pub(crate) pinned: usize,
    /// How the chunks and the arrays that describe them become accessible.
    pub(crate) backing: Backing,
    pub(crate) prefault: bool,
}

impl<'a> Region<'a> {
    /// Into how many NUMA nodes, and into how many zones for each, a region of `chunks` chunks
    /// is split when the machine has `nodes` nodes and a zone for transparent huge pages is
    /// wanted if `huge_zone`.
    ///
    /// A region too small to give every node a word of its own is not split at all, because the
    /// parts are numbered by physical node. Zones are given up first, since they only decide
    /// placement.
    pub(crate) const fn split(chunks: usize, nodes: usize, huge_zone: bool) -> (usize, usize) {
        let words = Chunks::words_for(chunks);
        let nodes = if nodes <= words && nodes > 0 {
            nodes
        } else {
            1
        };
        let zones = if huge_zone && 2 * nodes <= words {
            2
        } else {
            1
        };
        (nodes, zones)
    }

    /// Assembles a region from its parts.
    ///
    /// # Safety
    ///
    /// The parts must satisfy the contract documented on [`Parts`].
    pub(crate) unsafe fn from_parts(parts: Parts<'a>) -> Self {
        // Heap ids must stay below the bit that marks huge blocks, and a huge block's length in
        // chunks must fit in the bits below it. See `Entry::huge`.
        debug_assert!(parts.heap_count <= Entry::HUGE_OWNER as usize);
        debug_assert!(parts.chunk_count < Entry::HUGE_OWNER as usize);
        debug_assert!(parts.spare_heaps <= parts.heap_count);
        let (nodes, zones) = Self::split(parts.chunk_count, parts.nodes, parts.huge_zone);
        // Huge pages go back whole, and small pages one chunk at a time.
        let shape = Shape {
            len: parts.chunk_count,
            parts: nodes * zones,
            granule: if zones > 1 { HUGE_PAGE_CHUNKS } else { 1 },
            zoned: (zones > 1).then_some(HUGE_PURGE_WAIT),
        };
        // SAFETY: forwarded from the caller.
        let chunks = unsafe { Chunks::new(parts.bitmap, parts.control, shape, parts.backing) };
        let slots = parts.heap_count - parts.spare_heaps;
        let backed = if chunks.frontier.is_stepped() {
            0
        } else {
            slots
        };
        let pinned = parts.pinned.min(parts.chunk_count);
        Self {
            base: parts.base,
            chunks,
            slabs: parts.slabs,
            map: parts.map,
            heaps: parts.heaps,
            heap_count: parts.heap_count,
            spares: parts.spare_heaps,
            heaps_backed: AtomicUsize::new(backed),
            bin_slots: parts.bin_slots,
            bin_stride: parts.bin_stride,
            prefault: parts.prefault,
            nodes,
            zones,
            claimed_mark: AtomicUsize::new(0),
            vacant: AtomicUsize::new(slots),
            purge_inline: parts.purge == Purge::Inline,
            floor: if pinned == 0 { 0 } else { pinned + WORD },
            clock: Clock {
                _line: [],
                next_purge: AtomicU64::new(0),
                aging: AtomicBool::new(false),
                purging: AtomicBool::new(false),
                keeps_pages: AtomicBool::new(false),
            },
            occupancy: Occupancy {
                _line: [],
                chunks: AtomicUsize::new(0),
                resident: AtomicUsize::new(0),
            },
            forking: AtomicPtr::new(ptr::null_mut()),
            #[cfg(any(test, not(feature = "loom")))]
            next_at_fork: AtomicPtr::new(ptr::null_mut()),
            #[cfg(all(test, not(feature = "loom")))]
            rescues: AtomicUsize::new(0),
            #[cfg(all(test, not(feature = "loom")))]
            deepest_rescue: AtomicUsize::new(0),
            #[cfg(feature = "mailloc-metrics")]
            counters: crate::mailloc::metrics::RegionCounters::new(),
            _storage: PhantomData,
        }
    }

    /// Commits the memory that the region pins, before anything is allocated from it, so that
    /// the first claims do not wait for it in steps. Each end of each part on an allowed NUMA
    /// node gets the same share, rounded down to whole bitmap words and clamped to half the part,
    /// because the workload decides which of them it uses: a part belongs to a NUMA node and a
    /// zone, single chunks come from its low end and runs from its high end. A share that the
    /// operating system refuses is committed as it is needed. The bitmap words of each share that
    /// is committed are handed to `committed`.
    pub(crate) fn commit_pinned(&self, committed: impl FnMut(Range<usize>)) {
        self.commit_pinned_for(|node| self.nodes == 1 || sys::node_allowed(node), committed);
    }

    /// Like [`commit_pinned`](Self::commit_pinned), choosing which NUMA nodes receive shares
    /// with `allowed`. Falls back to all nodes if `allowed` accepts none.
    pub(crate) fn commit_pinned_for(
        &self,
        mut allowed: impl FnMut(usize) -> bool,
        committed: impl FnMut(Range<usize>),
    ) {
        let words = self.floor.saturating_sub(WORD) / WORD;
        if words == 0 {
            return;
        }
        let mut mask = [0_u64; sys::MAX_NODES / 64];
        let mut active_nodes = 0;
        for node in 0..self.nodes {
            if allowed(node) {
                mask[node / 64] |= 1 << (node % 64);
                active_nodes += 1;
            }
        }
        let all = active_nodes == 0;
        let nodes = if all { self.nodes } else { active_nodes };
        let share = words / (2 * nodes * self.zones);
        self.chunks.commit_ends(
            share,
            |part| {
                let node = part / self.zones;
                all || (mask[node / 64] >> (node % 64)) & 1 != 0
            },
            committed,
        );
    }

    /// Records that the chunks of `words` were backed with pages at creation, before the region
    /// is published, so they count against the pin and can be reclaimed if the region grows above
    /// the pin elsewhere.
    fn note_prefaulted(&self, words: Range<usize>) {
        let count = self.chunks.mark_dirty(words);
        self.occupancy.resident.fetch_add(count, Ordering::Relaxed);
    }

    /// Claims a free heap, or returns `None` if every one is in use, or if the operating system
    /// refuses the memory that a heap which was never used needs for its slot and its bins. It
    /// also returns `None` while another thread holds a free heap for a moment, as a trim or a
    /// free sent to a heap that nobody holds does, and a later call may then succeed.
    pub fn heap(&self) -> Option<Heap<'_>> {
        if !self.take_vacancy() {
            return None;
        }
        // The search stops at the first free slot, so it only ever touches one slot that has never
        // been used. Bounding it by `claimed_mark` instead would make concurrent claims race for
        // that one slot and fail although others are free.
        for id in 0..self.heap_count - self.spares {
            if id >= self.heaps_backed.load(Ordering::Acquire) && !self.back_heaps(id) {
                break;
            }
            let data = self.heap_slot(id as u32);
            match data.claim(id as u32, self) {
                Claim::Won => {
                    self.claimed_mark.fetch_max(id + 1, Ordering::Release);
                    return Some(Heap::new(self, data));
                }
                Claim::Held => {}
                Claim::Refused => break,
            }
        }
        // A trim or a rescue was holding the free slot for a moment, or the memory was refused.
        self.vacate();
        None
    }

    /// Commits the heap slots up to slot `id` with their bin slots, and returns whether the
    /// operating system agreed. Each call commits as many slots again as are committed, so the
    /// threads of a program that starts many at once share a few calls, and a program with few
    /// threads commits few slots. If the system refuses that many, the slots up to `id` alone
    /// are tried, as a step of chunks is tried again at the size of its request.
    #[cold]
    fn back_heaps(&self, id: usize) -> bool {
        let backed = || id < self.heaps_backed.load(Ordering::Acquire);
        self.chunks.alone(backed, || {
            let slots = self.heap_count - self.spares;
            let backed = self.heaps_backed.load(Ordering::Acquire);
            if id < backed {
                return true;
            }
            // A limit that has no room for the whole step may have room for the one slot.
            let step = (id + 1).max(2 * backed).min(slots);
            let to = if self.commit_heaps(backed..step) {
                step
            } else if step > id + 1 && self.commit_heaps(backed..id + 1) {
                id + 1
            } else {
                return false;
            };
            // Published only now that the slots are committed, and never lowered.
            self.heaps_backed.fetch_max(to, Ordering::Release);
            true
        })
    }

    /// Commits the heap slots `slots`, which follow the ones that are committed, with their bin
    /// slots, and returns whether the operating system agreed.
    fn commit_heaps(&self, slots: Range<usize>) -> bool {
        #[cfg(any(test, feature = "fuzz"))]
        if let Some(granted) = self.chunks.recorded_slots(slots.len()) {
            return granted;
        }
        let (page, size) = (sys::page_size(), mem::size_of::<HeapData>());
        let from = slots.start * size / page * page;
        let len = (slots.end * size).next_multiple_of(page) - from;
        let bins = slots.len() * self.bin_stride * mem::size_of::<*mut Block>();
        // SAFETY: the slots lie in the region's reservation, in which the slots are followed by
        // the spare heaps or the bin slots, so the page that the rounding adds does too. The bin
        // slots of every heap fill whole pages of their own in a region that steps.
        unsafe {
            sys::commit(self.heaps.cast_mut().byte_add(from).cast(), len)
                && sys::commit(self.bin_slots(slots.start as u32).cast(), bins)
        }
    }

    /// Makes the bin slots of heap `id`, which was never claimed before, ready for use, and
    /// returns whether the operating system agreed. The bin slots of a heap that a thread keeps
    /// were committed with its slot, and those of a spare heap are committed here.
    pub(crate) fn back_bins(&self, id: u32) -> bool {
        let steps = self.chunks.frontier.is_stepped();
        if !steps && !self.prefault {
            return true;
        }
        let slots = self.bin_slots(id).cast::<u8>();
        let len = self.bin_stride * mem::size_of::<*mut Block>();
        let spare = id as usize >= self.heap_count - self.spares;
        let commit = || {
            #[cfg(any(test, feature = "fuzz"))]
            if let Some(granted) = self.chunks.recorded_slots(1) {
                return granted;
            }
            // SAFETY: a region that steps gives the bin slots of every heap whole pages of their
            // own in its reservation.
            unsafe { sys::commit(slots, len) }
        };
        // SAFETY: a region that prefaults gives the bin slots of every heap whole pages of their
        // own in its reservation too, and nothing is stored in these yet.
        unsafe {
            // Nobody else commits the bin slots of a heap that this thread has taken, so the
            // commit waits for no turn.
            if steps && spare && !commit() {
                return false;
            }
            if self.prefault && !sys::populate(NonNull::new_unchecked(slots), len) {
                return false;
            }
        }
        true
    }

    /// Counts one free slot as taken, or returns false if none is free. When every slot is held
    /// this costs one load, where a pass over all of them would cost one cache miss per slot, on
    /// every call of a program with more threads than heaps.
    fn take_vacancy(&self) -> bool {
        let mut vacant = self.vacant.load(Ordering::Relaxed);
        while vacant > 0 {
            match self.vacant.compare_exchange_weak(
                vacant,
                vacant - 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => vacant = now,
            }
        }
        false
    }

    /// Counts a slot that [`heap`](Self::heap) handed out as free again. Its claim must already be
    /// released, so that a claim that takes the count finds the slot free.
    pub(crate) fn vacate(&self) {
        self.vacant.fetch_add(1, Ordering::Release);
    }

    /// Borrows a spare heap for one operation, which the caller ends with
    /// [`Region::release`]. It tries spare number `hint`, reduced to the number of spares,
    /// first and waits while every spare is held. Returns the number of the spare it took, the hint
    /// for next time, and the heap, or None if no spare has been used yet and the operating system
    /// refused the memory for the bins of one.
    ///
    /// Spare heaps serve threads without a heap of their own: threads past the configured number of
    /// heaps, and threads that gave theirs back at exit. A spare keeps its bins and slabs from one
    /// borrower to the next, so a borrow costs one compare-and-swap.
    #[cfg(any(test, not(feature = "loom")))]
    pub(crate) fn borrow_spare(&self, hint: usize) -> Option<(usize, &HeapData)> {
        assert!(self.spares > 0, "the region has no spare heaps");
        let first = self.heap_count - self.spares;
        let hint = if hint < self.spares {
            hint
        } else {
            hint % self.spares
        };
        let mut spins = 0;
        // Once the system has refused the bins of a spare that was never used, only the spares
        // that have theirs will do, and the system is not asked again.
        let mut refused = false;
        loop {
            let mut held = false;
            for index in (hint..self.spares).chain(0..hint) {
                let id = (first + index) as u32;
                match self.heap_slot(id).borrow(id, self, !refused) {
                    Claim::Won => return Some((index, self.heap_slot(id))),
                    Claim::Held => held = true,
                    Claim::Refused => refused = true,
                }
            }
            if refused && !held {
                // No spare is in another thread's hands, so there is none to wait for.
                return None;
            }
            // A borrower holds a spare for one operation, but threads past the cap often outnumber
            // the cores, so a waiter soon lets the holder run.
            backoff(&mut spins);
        }
    }

    /// The slots reserved for spare heaps, after those a thread can claim for itself.
    const fn spare_slots(&self) -> Range<usize> {
        self.heap_count - self.spares..self.heap_count
    }

    /// Frees a block without a heap, from any thread.
    ///
    /// This is what a thread uses when it has no heap of its own, for instance because it is being
    /// torn down. A block of a slab is sent to the heap that owns the slab, which takes it back the
    /// next time it looks at its inbox, or this call reads that inbox at once if nobody holds the
    /// heap. A block of whole chunks is freed at once.
    ///
    /// # Safety
    ///
    /// `ptr` must be a live block of this region allocated with exactly `layout`, and must not be
    /// used or freed again.
    pub unsafe fn dealloc(&self, ptr: NonNull<u8>, layout: Layout) {
        match classify(layout) {
            Some(Request::Small(_)) => {
                let entry = self.entry(self.chunk_index(ptr.as_ptr()));
                #[cfg(feature = "mailloc-metrics")]
                self.counters.frees[entry.class().index()].add(1);
                // SAFETY: the caller gives the block up, and the chunk map names its owner.
                unsafe { self.post_blocks(entry.owner(), &[ptr.as_ptr().cast()]) };
            }
            Some(Request::Huge { chunks, .. }) => {
                #[cfg(feature = "mailloc-metrics")]
                {
                    self.counters.huge_frees.add(1);
                    self.counters
                        .huge_bytes_freed
                        .add((chunks << CHUNK_SHIFT) as u64);
                }
                self.free_chunks(self.chunk_index(ptr.as_ptr()), chunks);
                self.purge_if_due();
            }
            None => debug_assert!(false, "layout was never allocated by this region"),
        }
    }

    /// Sends heap `owner` blocks of its slabs, each on its own, and reads the heap's mail if
    /// nobody held it. See [`HeapData::post`].
    ///
    /// # Safety
    ///
    /// The blocks must be in-use blocks of slabs owned by heap `owner`, which the caller gives
    /// up.
    pub(crate) unsafe fn post_blocks(&self, owner: u32, blocks: &[*mut Block]) {
        let heap = self.heap_slot(owner);
        let mut held = true;
        for &block in blocks {
            // SAFETY: forwarded.
            held &= unsafe { heap.post_block(block) };
        }
        if !held {
            self.rescue(heap);
        }
    }

    /// Reads the mail of `heap`, which was posted while no thread held it, or was found waiting
    /// when its holder let go.
    ///
    /// The caller borrows the heap for a moment and gives what the inbox holds back to the
    /// heap's slabs, or to the bins of a spare heap. The heap can keep the last empty slab of
    /// each class for reuse until [`trim`](Self::trim).
    /// If another thread has taken the heap meanwhile, the mail is that thread's to read. Mail
    /// that arrives during the read is found when this caller lets go, and read in turn.
    ///
    /// A heap that is read this way sends nothing on in runs. A message that it does not keep goes
    /// home to its owner on its own. If nobody holds the owner either, the owner is read from
    /// inside this call, one level deeper, and a message that it does not keep can take the read
    /// deeper again. Messages wait unread on a heap that nobody holds only between a post, or a
    /// holder letting go, and the read that follows, so the calls rarely nest more than a few
    /// deep. Every level holds a different heap, so the number of heaps bounds the depth.
    #[cold]
    pub(crate) fn rescue(&self, heap: &HeapData) {
        #[cfg(all(test, not(feature = "loom")))]
        {
            let depth = self.rescues.fetch_add(1, Ordering::Relaxed) + 1;
            self.deepest_rescue.fetch_max(depth, Ordering::Relaxed);
        }
        while heap.borrow_used() {
            let spare = heap.id() as usize >= self.heap_count - self.spares;
            // SAFETY: the slot was just taken, and no operation on it is under way.
            unsafe { heap.take_mail(self, spare) };
            if !heap.release_claim() {
                break;
            }
        }
        #[cfg(all(test, not(feature = "loom")))]
        self.rescues.fetch_sub(1, Ordering::Relaxed);
    }

    /// Ends a borrow of `heap`, and reads the mail that arrived for it during the borrow and
    /// that the borrower did not read.
    pub(crate) fn release(&self, heap: &HeapData) {
        if heap.release_claim() {
            self.rescue(heap);
        }
    }

    /// Flushes the idle heaps in `slots` and returns whether any were flushed.
    fn flush_idle(&self, slots: Range<usize>) -> bool {
        let mut flushed = false;
        for id in slots {
            let heap = self.heap_slot(id as u32);
            if heap.borrow_used() {
                // SAFETY: we just took the slot.
                unsafe { heap.flush(self) };
                self.release(heap);
                flushed = true;
            }
        }
        flushed
    }

    /// Returns the empty slabs of every idle heap to the region, and tells the operating system
    /// that free chunks no longer need physical pages. A region that keeps its pages, because it
    /// was backed up front with [`Commit::Populate`] or [`Commit::Lock`] or because the kernel
    /// refused to take pages back, only does the first, and a region with a pin gives back only
    /// what it holds above the pin.
    ///
    /// Heaps that are in use are skipped, and a thread trims its own slabs with [`Heap::flush`].
    /// Only chunks that may hold pages are given back, which are those that were used since their
    /// pages last went back and those that a prefaulted pin backed, and in the zone of transparent
    /// huge pages only whole huge pages. A purge pass that runs longer than the trim waits for it
    /// can leave the chunks that the trim freed for the next pass.
    pub fn trim(&self) {
        // A fork between releasing a heap and rescuing its mail can leave the child with
        // messages on an idle thread heap. Return their envelopes before flushing the spares.
        let threads = 0..self.claimed_mark.load(Ordering::Acquire);
        for id in threads.clone() {
            let heap = self.heap_slot(id as u32);
            if heap.has_mail() {
                self.rescue(heap);
            }
        }

        // Only spares keep outboxes and bins while idle. The first pass posts their messages.
        // A spare that already had its turn can cache a message block, so the second pass sends
        // those blocks home as singles. The third empties the owners' bins and slabs. Rescue
        // reads mail immediately, so an empty inbox does not mean the heap is empty.
        for _ in 0..3 {
            if !self.flush_idle(self.spare_slots()) {
                break;
            }
        }
        // A heap given up by a thread takes returned blocks straight back to its slabs. Flush
        // it once, after the spares have sent everything home.
        self.flush_idle(threads);
        if self.clock.keeps_pages.load(Ordering::Relaxed) {
            return;
        }
        // A pass that is running may have looked at a word before the flushes above freed its
        // chunks, so the trim waits for it, up to `TRIM_WAITS` yields, and then makes a pass of
        // its own, which does not wait for chunks to age.
        let mut waits = 0;
        while !self.pass(u64::MAX, 0, None) {
            if waits == TRIM_WAITS {
                return;
            }
            waits += 1;
            yield_now();
        }
    }

    /// Gives the pages of chunks that have been free for the purge delay back to the operating
    /// system, and returns whether free chunks are still waiting for their turn, which tells the
    /// caller to come back.
    ///
    /// This is the work that allocating threads otherwise do on a clock from their slower
    /// operations, a little at a time. A program that calls it from a thread or a task of its
    /// own, every 10 ms or so while it returns true, gives memory back without waiting for an
    /// allocation to come by, and with [`Purge::Manual`] keeps the work off the threads that
    /// allocate altogether. Unlike [`trim`](Self::trim) it honours the delay, so memory that the
    /// program is about to use again stays. It does nothing in a region that keeps its pages,
    /// or that holds no more than its pin. While another pass is running it does nothing either
    /// and returns true, because that pass only says at its end whether it left chunks waiting,
    /// and so it does while the process forks, if the region is the global allocator's.
    pub fn maintain(&self) -> bool {
        if self.clock.keeps_pages.load(Ordering::Relaxed) {
            return false;
        }
        let ran = self.pass(sys::monotonic_ms(), PURGE_INTERVAL_MS, None);
        !ran || self.clock.aging.load(Ordering::Relaxed)
    }

    /// A snapshot of how full the region is. It reads three counters and the marks of the
    /// region's few parts, whatever the size of the region, and is exact when no other thread is
    /// claiming, freeing or purging chunks or claiming heaps.
    pub fn stats(&self) -> Stats {
        // A free can be counted before the claim it undoes, so the count is read as signed.
        let used = self.occupancy.chunks.load(Ordering::Relaxed) as isize;
        let used = (used.max(0) as usize).min(self.chunks.len());
        let vacant = self.vacant.load(Ordering::Relaxed);
        Stats {
            capacity: self.chunks.len() << CHUNK_SHIFT,
            free: (self.chunks.len() - used) << CHUNK_SHIFT,
            committed: self.chunks.committed() << CHUNK_SHIFT,
            heaps_in_use: (self.heap_count - self.spares).saturating_sub(vacant),
            pinned: self.floor.saturating_sub(WORD) << CHUNK_SHIFT,
            resident: self.resident() << CHUNK_SHIFT,
        }
    }

    /// A snapshot of the allocator's metrics, summed over every heap slot that has been claimed and
    /// the spare heaps. It costs a pass over those slots, so call it now and then, not on a hot
    /// path. See [`Metrics`](crate::mailloc::Metrics).
    #[cfg(feature = "mailloc-metrics")]
    pub fn metrics(&self) -> crate::mailloc::Metrics {
        use crate::mailloc::metrics::Event;
        let claimed = self.claimed_mark.load(Ordering::Acquire);
        let heaps = (0..claimed)
            .chain(self.spare_slots())
            .map(|id| self.heap_slot(id as u32));
        let counters = &self.counters;
        let classes = crate::mailloc::metrics::class_metrics(|class| {
            let unbound = counters.frees[class.index()].get();
            heaps
                .clone()
                .map(|heap| heap.class_counts(class))
                .fold((0, unbound, 0), |(allocs, frees, slabs), (a, f, s)| {
                    (allocs + a, frees + f, slabs.wrapping_add(s))
                })
        });
        let sum = |event| {
            heaps
                .clone()
                .map(|heap| heap.events().get(event))
                .sum::<u64>()
        };
        let huge_allocated = sum(Event::HugeBytesAllocated);
        let huge_freed = sum(Event::HugeBytesFreed) + counters.huge_bytes_freed.get();
        let stats = self.stats();
        crate::mailloc::Metrics {
            capacity: stats.capacity,
            chunk_bytes: stats.capacity - stats.free,
            heaps_claimed: claimed,
            heaps_in_use: stats.heaps_in_use,
            huge_live_bytes: huge_allocated.saturating_sub(huge_freed),
            classes,
            events: crate::mailloc::metrics::Events {
                refills: sum(Event::Refills),
                slabs_added: sum(Event::SlabsAdded),
                slabs_released: sum(Event::SlabsReleased),
                blocks_sent: sum(Event::BlocksSent),
                messages_posted: sum(Event::MessagesPosted),
                mail_reads: sum(Event::MailReads),
                blocks_filed: sum(Event::BlocksFiled),
                huge_allocs: sum(Event::HugeAllocs),
                huge_frees: sum(Event::HugeFrees) + counters.huge_frees.get(),
                huge_cache_hits: sum(Event::HugeCacheHits),
                bins_grown: sum(Event::BinsGrown),
                bins_shrunk: sum(Event::BinsShrunk),
                zeroed_fresh: sum(Event::ZeroedFresh),
                blocks_spilled: sum(Event::BlocksSpilled),
                blocks_unspilled: sum(Event::BlocksUnspilled),
                purge_passes: counters.purge_passes.get(),
                chunks_purged: counters.chunks_purged.get(),
                chunks_reused: counters.chunks_reused.get(),
            },
        }
    }

    /// Whether `ptr` points into this region's managed memory.
    pub fn contains(&self, ptr: *const u8) -> bool {
        let offset = ptr.addr().wrapping_sub(self.base.addr());
        offset < self.span()
    }

    /// The length of the managed memory in bytes.
    pub(crate) const fn span(&self) -> usize {
        self.chunks.len() << CHUNK_SHIFT
    }

    /// As [`alloc_chunks_zeroed`](Self::alloc_chunks_zeroed), without telling whether the chunks
    /// read as zeros.
    #[cfg(test)]
    pub(crate) fn alloc_chunks(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        part: usize,
    ) -> Option<usize> {
        self.alloc_chunks_zeroed(n, align, hint, part)
            .map(|(first, _)| first)
    }

    /// Claims `n` chunks as `Chunks`::alloc does, preferring part `part` (see [`Region::part`]),
    /// makes the pages of any that were given back to the OS ready for use, and tells whether the
    /// chunks read as zeros.
    pub(crate) fn alloc_chunks_zeroed(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        part: usize,
    ) -> Option<(usize, bool)> {
        let home = self.home(part);
        let holds = self.chunks.holds();
        let first = self
            .chunks
            .alloc_near(n, align, hint, home.clone())
            // A search that no purge pass beat has seen all there is, and is not repeated.
            .or_else(|| self.alloc_chunks_after_purge(n, align, hint, home, holds));
        if n > WORD {
            // The search may have claimed words in a place and given them back.
            self.start_aging();
        }
        let first = first?;
        let zeroed = self.chunks.is_clean(first, n, sys::DISCARD_ZEROES);
        self.count_claim(first, n);
        Some((first, zeroed))
    }

    /// As [`alloc_chunks_zeroed`](Self::alloc_chunks_zeroed), but searches only part `part`
    /// without falling back to the rest of the region or waiting on a concurrent purge pass.
    pub(crate) fn try_alloc_chunks_in_part_zeroed(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        part: usize,
    ) -> Option<(usize, bool)> {
        let first = self.chunks.alloc_in_part(n, align, hint, self.home(part));
        if n > WORD {
            self.start_aging();
        }
        let first = first?;
        let zeroed = self.chunks.is_clean(first, n, sys::DISCARD_ZEROES);
        self.count_claim(first, n);
        Some((first, zeroed))
    }

    /// Counts the `n` chunks from `first`, which the caller has just claimed, as in use, and
    /// makes the pages of any that were given back to the OS ready for use.
    fn count_claim(&self, first: usize, n: usize) {
        self.occupancy.chunks.fetch_add(n, Ordering::Relaxed);
        // The chunks that were freed and not given back since are counted already.
        let fresh = n - self.chunks.dirty(first, n);
        self.occupancy.resident.fetch_add(fresh, Ordering::Relaxed);
        self.chunks.take_purged(first, n, |run| {
            #[cfg(feature = "mailloc-metrics")]
            self.counters.chunks_reused.add(run.len() as u64);
            // SAFETY: the run is inside the region and belongs to the caller since its claim.
            unsafe {
                sys::reuse(
                    NonNull::new_unchecked(self.chunk_ptr(run.start)),
                    run.len() << CHUNK_SHIFT,
                );
            }
        });
    }

    /// Whether so much of the region is in use that the process counts as big. Huge pages cost a
    /// small process memory it barely uses, since a thread's slabs of each class then back whole
    /// 2 MiB pages, and spare a big one most of its page faults, which many threads that fault
    /// at once pay for in time.
    ///
    /// The count only steers placement, so it may be approximate. A block handed to another thread
    /// through a relaxed store can be freed there before its claim's addition reaches the counter,
    /// which then wraps below zero for a moment; read as signed, that counts as small.
    pub(crate) fn is_big(&self) -> bool {
        self.occupancy.chunks.load(Ordering::Relaxed) as isize >= BIG_REGION_CHUNKS as isize
    }

    /// The part of the region that the chunks of NUMA node `node` come from, in its zone for
    /// transparent huge pages if `huge`.
    ///
    /// The part of each node is split in two. The upper zone is backed by huge pages and holds the
    /// slabs of heaps that have grown past a threshold, blocks of a huge page or more, and dense
    /// whole-chunk blocks (filling at least seven eighths of their rounded chunks) of big heaps,
    /// so that sparse allocations and small threads do not hold 2 MiB pages they barely touch.
    /// Each zone is one range of addresses, so the advice is given once.
    pub(crate) const fn part(&self, node: usize, huge: bool) -> usize {
        (node % self.nodes) * self.zones + (huge && self.zones > 1) as usize
    }

    /// Whether chunk `first` lies in a huge-page zone.
    #[inline(always)]
    pub(crate) const fn is_huge_zone(&self, first: usize) -> bool {
        debug_assert!(self.zones == 1 || self.zones == 2);
        self.zones > 1 && self.chunks.frontier.part_of(first / WORD) & 1 != 0
    }

    /// Whether any chunk in `first..first + chunks` lies in a huge-page zone.
    ///
    /// Checking the two endpoints is exact because zone boundaries lie on bitmap-word boundaries
    /// (64 chunks), so a run of at most 64 chunks intersects at most two adjacent words.
    #[inline(always)]
    pub(crate) const fn touches_huge_zone(&self, first: usize, chunks: usize) -> bool {
        debug_assert!(chunks > 0 && chunks <= WORD);
        self.is_huge_zone(first) || self.is_huge_zone(first + chunks - 1)
    }

    /// The bitmap words of part `part`. The parts of a node are next to each other.
    pub(crate) const fn home(&self, part: usize) -> Range<usize> {
        let frontier = &self.chunks.frontier;
        frontier.bounds(part % frontier.parts)
    }

    /// The bitmap words of all the parts of NUMA node `node`.
    pub(crate) const fn node_words(&self, node: usize) -> Range<usize> {
        let node = node % self.nodes;
        self.home(self.part(node, false)).start..self.home(self.part(node, true)).end
    }

    /// The NUMA node of the CPU the calling thread runs on, as the region numbers its parts.
    pub(crate) fn current_node(&self) -> usize {
        if self.nodes == 1 {
            0
        } else {
            sys::current_node() % self.nodes
        }
    }

    /// Extends the run of `had` chunks at `first` to `wants` chunks if the chunks after it are
    /// free, and returns whether it did.
    pub(crate) fn grow_in_place(&self, first: usize, had: usize, wants: usize) -> bool {
        let (start, more) = (first + had, wants - had);
        if start + more > self.chunks.len() {
            return false;
        }
        // A purge pass may hold the chunks for a moment, so a failed claim only counts when no
        // pass held any chunks during it, as for any other claim.
        let mut spins = 0;
        loop {
            let holds = self.chunks.holds();
            if self.chunks.claim_at(start, more) {
                break;
            }
            // The claim may have taken the chunks of one word and given them back.
            self.start_aging();
            if self.unbeaten(holds) {
                return false;
            }
            backoff(&mut spins);
        }
        self.count_claim(start, more);
        true
    }

    /// Looks again for chunks after a claim failed that read the hold count as `holds` before
    /// it tried, in case a purge pass was holding the free ones. A pass holds the chunks of one
    /// bitmap word at a time, for as long as the kernel takes to unmap them. The region is only
    /// reported full when no pass held chunks during a failed attempt.
    #[cold]
    fn alloc_chunks_after_purge(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        home: Range<usize>,
        mut holds: u64,
    ) -> Option<usize> {
        let mut spins = 0;
        while !self.unbeaten(holds) {
            backoff(&mut spins);
            holds = self.chunks.holds();
            // Every round looks at the bitmap, so chunks that are free for some other reason can
            // be used even while a pass that was descheduled is still holding its own.
            if let Some(first) = self.chunks.alloc_near(n, align, hint, home.clone()) {
                return Some(first);
            }
        }
        None
    }

    /// Waits for the purge pass that is running, if one is, and keeps the purge lock until
    /// [`resume_purging`](Self::resume_purging). A process that is copied meanwhile, by a fork,
    /// has a region in which no pass holds chunks, so its copy can purge and never waits for
    /// chunks that a thread it does not have was holding. Nothing that allocates waits for the
    /// lock, so the caller may allocate while it holds it.
    #[cfg(any(test, not(feature = "loom")))]
    fn pause_purging(&self) {
        take(&self.clock.purging);
    }

    /// Gives back the purge lock that [`pause_purging`](Self::pause_purging) took.
    #[cfg(any(test, not(feature = "loom")))]
    fn resume_purging(&self) {
        self.clock.purging.store(false, Ordering::Release);
    }

    /// Whether the purge lock is held, by a pass or by a fork.
    #[cfg(all(test, not(miri)))]
    pub(crate) fn purging_is_held(&self) -> bool {
        self.clock.purging.load(Ordering::Acquire)
    }

    /// Marks the chunk allocator as holding chunks for a purge pass, for tests.
    #[cfg(all(test, not(feature = "loom")))]
    pub(crate) fn set_purge_held(&self, held: bool) {
        self.chunks.set_held(held);
    }

    /// Whether a fork that pauses this region is under way.
    fn forks_are_under_way(&self) -> bool {
        // SAFETY: whoever named the flag keeps it alive for as long as the region is used.
        unsafe { self.forking.load(Ordering::Relaxed).as_ref() }
            .is_some_and(|forking| forking.load(Ordering::Acquire))
    }

    /// Whether a claim that just failed, and read the hold count as `holds` before it tried, was
    /// refused by the bitmap alone: no purge pass held chunks at any time during the attempt.
    ///
    /// A pass makes the count odd before it claims the chunks of a word and even again after it
    /// has let them go. The attempt may have failed because of chunks that a pass claimed.
    /// Seeing such a claim synchronises with the pass, so after the fence the count it wrote
    /// before the claim is visible, and it is odd or has moved on.
    fn unbeaten(&self, holds: u64) -> bool {
        fence(Ordering::Acquire);
        holds.is_multiple_of(2) && self.chunks.holds() == holds
    }

    /// Frees chunks as `Chunks`::free_at does, and starts them ageing towards a purge unless the
    /// region keeps its pages.
    pub(crate) fn free_chunks(&self, first: usize, n: usize) {
        self.occupancy.chunks.fetch_sub(n, Ordering::Relaxed);
        self.chunks.free_at(first, n, sys::monotonic_ms());
        self.start_aging();
    }

    /// Starts the purge clock, unless the region keeps its pages, after chunks became free that
    /// a purge pass may have to look at. A free does, and so does a claim of chunks in several
    /// bitmap words that took some and gave them back: a pass that looked meanwhile saw them in
    /// use, dropped their words from the summary and found no reason to run again.
    fn start_aging(&self) {
        if self.clock.keeps_pages.load(Ordering::Relaxed) {
            return;
        }
        // A read-modify-write that comes after the chunks were announced, so that the pass that
        // consumes the flag also sees their bits no matter which thread it read the flag from.
        self.clock.aging.fetch_or(true, Ordering::Release);
    }

    /// Gives the pages of a run of chunks that a purge pass or a trim holds back to the operating
    /// system, and returns whether they went. A refusal for pages that are locked in memory makes
    /// the region keep its pages from then on, since retrying would only be refused again. Any
    /// other refusal may pass, so the chunks stay dirty for a later pass, and so they do in a
    /// region that holds no more than it keeps.
    fn give_back(&self, run: Range<usize>) -> bool {
        if self.clock.keeps_pages.load(Ordering::Relaxed) || !self.is_above_floor() {
            return false;
        }
        // The chunks of the run that count as holding pages. A huge page that goes back whole
        // has others, which were never used or went back before.
        let dirty = self.chunks.dirty(run.start, run.len());
        // SAFETY: the caller holds the run, so no allocation overlaps it, and chunks are whole
        // pages.
        let given = unsafe {
            sys::discard(
                NonNull::new_unchecked(self.chunk_ptr(run.start)),
                run.len() << CHUNK_SHIFT,
            )
        };
        if given == sys::Discard::Locked {
            self.clock.keeps_pages.store(true, Ordering::Relaxed);
        }
        if given == sys::Discard::Done {
            self.occupancy.resident.fetch_sub(dirty, Ordering::Relaxed);
        }
        given == sys::Discard::Done
    }

    /// How many chunks may hold pages. See [`Occupancy`].
    fn resident(&self) -> usize {
        // Read as signed for the reason that `is_big` gives.
        (self.occupancy.resident.load(Ordering::Relaxed) as isize).max(0) as usize
    }

    /// Whether a purge pass may give chunks back: always in a region without a pin, and in one
    /// with a pin while it holds more chunks that may hold pages than it keeps.
    fn is_above_floor(&self) -> bool {
        self.floor == 0 || self.resident() > self.floor
    }

    /// Runs the purge clock if free chunks are ageing and an interval has passed. Chunks that stay
    /// free for one to two intervals go back to the OS. This is called from paths that are already
    /// slow, so that an idle program pays nothing and a busy one pays a clock read now and then.
    #[inline]
    pub(crate) fn purge_if_due(&self) {
        if self.clock.aging.load(Ordering::Relaxed) {
            self.purge_when_due();
        }
    }

    #[cold]
    fn purge_when_due(&self) {
        if !self.purge_inline {
            return;
        }
        if self.clock.keeps_pages.load(Ordering::Relaxed) {
            // Frees no longer set the flag, so this runs at most once after the pages are kept.
            self.clock.aging.store(false, Ordering::Relaxed);
            return;
        }
        let now = sys::monotonic_ms();
        let due = self.clock.next_purge.load(Ordering::Relaxed);
        let won = now >= due
            && self
                .clock
                .next_purge
                .compare_exchange(
                    due,
                    now + PURGE_INTERVAL_MS,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok();
        if won {
            self.pass(now, PURGE_INTERVAL_MS, Some(PASS_BUDGET_NS));
        }
    }

    /// One tick of the purge clock at time `now` in milliseconds, without a bound on its time.
    /// Does nothing if another pass is running, which looks at the same chunks.
    #[cfg(test)]
    pub(crate) fn purge_pass(&self, now: u64) {
        self.pass(now, PURGE_INTERVAL_MS, None);
    }

    /// Gives back the pages of the free chunks that have gone unused for `delay` milliseconds at
    /// time `now`, for at most `budget` nanoseconds if there is one, and only while the region
    /// holds more than it keeps. Chunks that it leaves waiting for a later pass, which those that
    /// the region keeps are not, set the clock's aging flag. Returns whether the pass ran, which it
    /// does not while another pass holds the purge lock.
    fn pass(&self, now: u64, delay: u64, budget: Option<u64>) -> bool {
        // A fork that is under way holds the lock of every region it found, and has not seen
        // a region that was published since.
        if self.forks_are_under_way() || !try_take(&self.clock.purging) {
            return false;
        }
        // Take the flag first so that a free that races with the pass sets it again. Taking it
        // acquires the bits of every free that set it.
        self.clock.aging.swap(false, Ordering::Acquire);
        // A region that holds no more than it keeps gives nothing back, and its free chunks do
        // not keep the clock running: the flag stays clear until the next free.
        if !self.is_above_floor() {
            self.clock.purging.store(false, Ordering::Release);
            return true;
        }
        #[cfg(feature = "mailloc-metrics")]
        self.counters.purge_passes.add(1);
        let deadline = budget.map(|budget| sys::monotonic_ns().saturating_add(budget));
        let more = || {
            self.is_above_floor() && deadline.is_none_or(|deadline| sys::monotonic_ns() < deadline)
        };
        let pending = self.chunks.purge_pass_while(now, delay, more, |run| {
            #[cfg(feature = "mailloc-metrics")]
            let len = run.len() as u64;
            let given = self.give_back(run);
            #[cfg(feature = "mailloc-metrics")]
            self.counters.chunks_purged.add(if given { len } else { 0 });
            given
        });
        // Chunks that are still too young, that the kernel kept for now, or that the pass had no
        // time for wait for a later pass. A region that keeps its pages for good has nothing to
        // wait for, and neither has one that is down to what it keeps.
        let waiting =
            pending && !self.clock.keeps_pages.load(Ordering::Relaxed) && self.is_above_floor();
        if waiting {
            self.clock.aging.fetch_or(true, Ordering::Release);
        }
        self.clock.purging.store(false, Ordering::Release);
        true
    }

    /// Panics if the count of chunks that may hold pages disagrees with the bitmap, which it
    /// only may while another thread claims or purges chunks.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn check_resident(&self) {
        assert_eq!(
            self.resident(),
            self.chunks.resident(),
            "the count of chunks that may hold pages disagrees with the bitmap"
        );
    }

    /// The chunks in use, lowest first. This walks the whole bitmap, which only tests afford.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn chunks_in_use(&self) -> impl Iterator<Item = usize> + '_ {
        self.chunks.in_use()
    }

    /// Panics in tests if chunk `index`, whose descriptor or map entry is about to be used, was
    /// never committed.
    #[inline(always)]
    #[cfg_attr(
        not(any(test, feature = "fuzz")),
        allow(
            clippy::missing_const_for_fn,
            reason = "only tests check anything here"
        )
    )]
    fn check(&self, index: usize) {
        debug_assert!(index < self.chunks.len());
        #[cfg(any(test, feature = "fuzz"))]
        self.chunks.check(index);
        let _ = index;
    }

    /// The descriptor stored for the slab whose first chunk is chunk `first`, which is or was in
    /// use.
    pub(crate) fn slab(&self, first: usize) -> &Slab {
        self.check(first);
        // SAFETY: the table has a descriptor for every chunk, and the descriptors of chunks that
        // were ever in use are committed, since what is committed stays so.
        unsafe { &*self.slabs.add(first) }
    }

    /// The address of chunk `index`.
    pub(crate) fn chunk_ptr(&self, index: usize) -> *mut u8 {
        debug_assert!(index < self.chunks.len());
        self.base.wrapping_add(index << CHUNK_SHIFT)
    }

    /// The index of the chunk containing `ptr`.
    pub(crate) fn chunk_index(&self, ptr: *const u8) -> usize {
        let offset = ptr.addr() - self.base.addr();
        debug_assert!(
            offset >> CHUNK_SHIFT < self.chunks.len(),
            "pointer outside the region"
        );
        offset >> CHUNK_SHIFT
    }

    /// The descriptor of the slab of `class` that contains `ptr`.
    pub(crate) fn slab_of(&self, ptr: NonNull<u8>, class: Class) -> &Slab {
        // Slabs are aligned to their own length in chunks, so masking finds the first chunk.
        self.slab(self.chunk_index(ptr.as_ptr()) & !(class.slab_chunks() - 1))
    }

    /// Whether `ptr`, a block of a slab, is free in its slab's bitmap.
    ///
    /// # Safety
    ///
    /// No thread may be using the heap that owns the slab, because this reads its descriptor.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) unsafe fn is_free_block(&self, ptr: NonNull<u8>) -> bool {
        let class = self.entry(self.chunk_index(ptr.as_ptr())).class();
        // SAFETY: forwarded.
        unsafe { self.slab_of(ptr, class).owned() }.is_free(ptr.as_ptr())
    }

    /// The bin slots of heap `id`, with provenance over all of them.
    pub(crate) const fn bin_slots(&self, id: u32) -> *mut *mut Block {
        self.bin_slots.wrapping_add(id as usize * self.bin_stride)
    }

    /// The heap slot with id `id`, which must be a slot that was claimed at some time or a
    /// spare heap.
    pub(crate) const fn heap_slot(&self, id: u32) -> &HeapData {
        debug_assert!((id as usize) < self.heap_count);
        // SAFETY: the id is that of a slot, and slots that were ever claimed and the spare heaps
        // are committed.
        unsafe { &*self.heaps.add(id as usize) }
    }

    /// The slot of the chunk map for chunk `index`, which is in use.
    #[inline(always)]
    fn map_slot(&self, index: usize) -> &AtomicU64 {
        self.check(index);
        // SAFETY: the map has an entry for every chunk, and the entries of chunks that are in
        // use are committed.
        unsafe { &*self.map.add(index) }
    }

    /// The chunk map entry of chunk `index`, which is in use.
    pub(crate) fn entry(&self, index: usize) -> Entry {
        Entry(self.map_slot(index).load(Ordering::Relaxed))
    }

    /// The first chunk map entry, with provenance over the whole map.
    pub(crate) const fn map_ptr(&self) -> *const AtomicU64 {
        self.map
    }

    /// Records that the chunks from `first`, which the caller holds, are a huge block of `chunks`
    /// chunks.
    pub(crate) fn set_huge(&self, first: usize, chunks: usize) {
        self.map_slot(first)
            .store(Entry::huge(chunks).0, Ordering::Relaxed);
    }

    /// The layout of the whole block that `ptr` points to, as the allocator holds it, or None if
    /// `ptr` is outside the region or in memory of it that was never made usable. It is only
    /// meaningful for the start of a live block. The alignment is 16, or 8 for a block whose size
    /// is not a multiple of 16, since blocks of a slab start on multiples of their size.
    #[cfg(not(feature = "loom"))]
    pub(crate) fn block_layout(&self, ptr: *const u8) -> Option<Layout> {
        use crate::mailloc::size_class::{MIN_ALIGN, STEP};
        // A chunk that was never committed holds no block, and its map entry cannot be read.
        if !self.contains(ptr) || !self.chunks.is_committed(self.chunk_index(ptr)) {
            return None;
        }
        let entry = self.entry(self.chunk_index(ptr));
        let size = entry.huge_chunks().map_or_else(
            || entry.class().block_size(),
            |chunks| chunks << CHUNK_SHIFT,
        );
        let align = if size.is_multiple_of(MIN_ALIGN) {
            MIN_ALIGN
        } else {
            STEP
        };
        Layout::from_size_align(size, align).ok()
    }

    /// Records that the `n` chunks from `first` hold a slab of `class` owned by heap `owner`.
    ///
    /// The entries are read by threads that free blocks of the slab. Those threads got the blocks
    /// from the owner through some synchronisation of their own, which carries these stores with
    /// it, so relaxed stores are enough.
    pub(crate) fn set_owner(&self, first: usize, n: usize, owner: u32, class: Class) {
        let entry = Entry::new(owner, class);
        for index in first..first + n {
            self.map_slot(index).store(entry.0, Ordering::Relaxed);
        }
    }
}

/// What the chunk map records for a chunk: the heap that owns the slab and the slab's size class,
/// or for the first chunk of a huge block, how many chunks the block spans.
///
/// The owner sits in the low 32 bits, so the free path reads it with one load and a truncation.
/// The top bit of the owner marks a huge block, and no heap has an id with that bit. Frees through
/// the Rust interfaces know most huge blocks by their size, and C's `free` tells the two apart by
/// the entry. See [`Entry::huge`] for the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry(pub(crate) u64);

impl Entry {
    /// The entry for a slab of `class` owned by heap `owner`. Next to the class it keeps the byte
    /// offset of the class's bin in a heap, so that a free finds the bin without arithmetic.
    pub(crate) const fn new(owner: u32, class: Class) -> Self {
        let offset = (class.index() * crate::mailloc::heap::BIN_SIZE) as u64;
        Self(owner as u64 | (class.index() as u64) << 32 | offset << 40)
    }

    /// The bit of the owner that marks the entry of the first chunk of a huge block. Heap ids stay
    /// below it.
    pub(crate) const HUGE_OWNER: u32 = 1 << 31;

    /// The entry for the first chunk of a huge block of `chunks` chunks.
    ///
    /// Read as a slab's, it is an entry of the smallest class, whose bin comes first, owned by
    /// heap `HUGE_OWNER | chunks`, which does not exist. A Rust free of a small size aligned past
    /// a chunk, which is a huge block, therefore needs no test of its own: the fast free takes the
    /// block for another heap's block of a class that goes home and calls `HeapData::send`, which
    /// tells it apart by the owner.
    pub(crate) const fn huge(chunks: usize) -> Self {
        Self((Self::HUGE_OWNER as usize | chunks) as u64)
    }

    /// The number of chunks of a huge block, or None if the entry is a slab's.
    pub(crate) const fn huge_chunks(self) -> Option<usize> {
        if self.is_huge() {
            Some((self.owner() & !Self::HUGE_OWNER) as usize)
        } else {
            None
        }
    }

    /// Whether the entry is that of the first chunk of a huge block.
    pub(crate) const fn is_huge(self) -> bool {
        self.owner() & Self::HUGE_OWNER != 0
    }

    /// The id of the heap that owns the slab.
    pub(crate) const fn owner(self) -> u32 {
        self.0 as u32
    }

    /// The byte offset of the bin of the slab's class in a heap.
    pub(crate) const fn bin_offset(self) -> usize {
        (self.0 >> 40) as usize
    }

    /// The size class of the slab.
    pub(crate) const fn class(self) -> Class {
        // SAFETY: entries are only ever written by [`Entry::new`] from a class.
        unsafe { Class::from_index_unchecked((self.0 >> 32) as u8 as usize) }
    }
}

/// The capacity a region asks for first when the program leaves it to the allocator.
///
/// On Linux it is an eighth of the address space the process has, which gives 16 TiB with the
/// usual 47 bits and less on a system with fewer. Under a limit on the address space, the whole
/// reservation of a region with `heaps` heap slots, its chunks, their metadata and the slots,
/// takes no more than half of what the limit leaves, so that the program's own mappings and
/// stacks still fit. The capacity is never less than `AUTO_CAPACITY_MIN`, even where that
/// takes more than half.
#[cfg_attr(
    not(target_os = "linux"),
    allow(
        clippy::missing_const_for_fn,
        reason = "only Linux asks the system here"
    )
)]
fn auto_capacity(heaps: usize) -> usize {
    // Miri backs every reservation with real memory.
    if cfg!(miri) {
        let _ = heaps;
        return AUTO_CAPACITY_MIN;
    }
    #[cfg(target_os = "linux")]
    {
        let space = 1_usize << sys::address_bits().min(usize::BITS - 1);
        let capacity = AUTO_CAPACITY.min(space / 8);
        #[cfg(not(miri))]
        let capacity = sys::address_space_left().map_or(capacity, |left| {
            capacity.min(capacity_within(left / 2, heaps, sys::page_size()))
        });
        capacity.max(AUTO_CAPACITY_MIN)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = heaps;
        AUTO_CAPACITY
    }
}

/// The most bytes of chunks that a region with `heaps` heap slots can have if all it reserves is
/// to fit in `bytes`: every chunk comes with a descriptor, a map entry and its bits, and every
/// heap slot with its bin slots, about 281 KiB.
#[cfg(any(all(test, not(feature = "loom")), target_os = "linux"))]
fn capacity_within(bytes: usize, heaps: usize, page: usize) -> usize {
    // What a region of one chunk reserves, and room for the padding that aligns the chunks and
    // the reservation.
    let fixed = Geometry::new(1, heaps, 1, page).map_or(usize::MAX, |geometry| {
        geometry.total.saturating_add(2 * SLAB_ALIGN)
    });
    let each = CHUNK_SIZE + mem::size_of::<Slab>() + mem::size_of::<AtomicU64>() + 1;
    bytes.saturating_sub(fixed) / each * CHUNK_SIZE
}

/// The capacity to try after the operating system refused to reserve a region of `capacity`
/// bytes with `errno`, or None once there is nothing smaller worth trying.
///
/// Half as much is tried each time. Linux answers `EAGAIN` when the program has asked for all
/// its future memory to be locked and the reservation, which counts as locked in full although
/// it holds no pages, is more than the program may lock. The next try is then at most half of
/// what it may still lock, `lockable`, which leaves the other half for its stacks and mappings.
fn smaller_capacity(capacity: usize, errno: libc::c_int, lockable: Option<usize>) -> Option<usize> {
    let mut smaller = capacity / 2;
    if errno == libc::EAGAIN
        && let Some(lockable) = lockable
    {
        smaller = smaller.min(lockable / 2);
    }
    let smaller = smaller / CHUNK_SIZE * CHUNK_SIZE;
    (smaller >= AUTO_CAPACITY_MIN).then_some(smaller)
}

/// The byte offsets of each part of a mapping.
#[derive(Clone, Copy, Debug)]
struct Geometry {
    control: usize,
    heaps: usize,
    bins: usize,
    /// How many bin slots apart the slots of two heaps are.
    bin_stride: usize,
    slabs: usize,
    map: usize,
    words: usize,
    data: usize,
    total: usize,
}

impl Geometry {
    /// Lays out a region of `chunks` chunks in `parts` parts with `heaps` heap slots, for pages of
    /// `page` bytes, or None on overflow.
    ///
    /// The header and the control storage come first and end on a page boundary, because they
    /// are the only part that every region needs from the start. The bin slots of each heap fill
    /// whole pages of their own, so that they can be committed and backed for one heap alone.
    fn new(chunks: usize, heaps: usize, parts: usize, page: usize) -> Option<Self> {
        let control_at =
            mem::size_of::<Region<'_>>().next_multiple_of(mem::align_of::<CacheLine>());
        let heaps_at = control_at
            .checked_add(Chunks::control_words(chunks, parts) * mem::size_of::<AtomicU64>())?
            .checked_next_multiple_of(page.max(mem::align_of::<HeapData>()))?;
        let bins_at = heaps_at
            .checked_add(heaps.checked_mul(mem::size_of::<HeapData>())?)?
            .checked_next_multiple_of(page)?;
        let bin_bytes = (BIN_SLOTS * mem::size_of::<*mut Block>()).next_multiple_of(page);
        let slabs_at = bins_at
            .checked_add(heaps.checked_mul(bin_bytes)?)?
            .checked_next_multiple_of(mem::align_of::<Slab>())?;
        let map_at = slabs_at.checked_add(chunks.checked_mul(mem::size_of::<Slab>())?)?;
        let words_at = map_at.checked_add(chunks.checked_mul(mem::size_of::<AtomicU64>())?)?;
        let words_end =
            words_at.checked_add(Chunks::storage_words(chunks) * mem::size_of::<AtomicU64>())?;
        let data = words_end.checked_next_multiple_of(SLAB_ALIGN)?;
        let total = data.checked_add(chunks.checked_mul(CHUNK_SIZE)?)?;
        Some(Self {
            control: control_at,
            heaps: heaps_at,
            bins: bins_at,
            bin_stride: bin_bytes / mem::size_of::<*mut Block>(),
            slabs: slabs_at,
            map: map_at,
            words: words_at,
            data,
            total,
        })
    }
}

/// The OS mapping behind a [`Region`]. Dropping it unmaps everything.
///
/// ```
/// use commonware_allocator::mailloc::{Capacity, Config, Mapping};
///
/// let mapping = Mapping::new(&Config::new().capacity(Capacity::Fixed(64 << 20)).max_heaps(8))?;
/// let region = mapping.region();
/// assert_eq!(region.stats().capacity, 64 << 20);
/// # Ok::<(), commonware_allocator::mailloc::Error>(())
/// ```
#[derive(Debug)]
pub struct Mapping {
    /// The whole reservation, as the OS returned it.
    raw: NonNull<u8>,
    raw_len: usize,
    /// The 4 MiB-aligned start of the metadata, where the [`Region`] header lives.
    base: NonNull<u8>,
}

// SAFETY: a mapping is an owned reservation and the region inside is Sync.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Reserves and sets up a region as described by `config`.
    ///
    /// # Errors
    ///
    /// Fails if the configuration is unusable, the operating system refuses the reservation or
    /// the first memory of the region, or [`Commit::Lock`] cannot be honoured.
    pub fn new(config: &Config) -> Result<Self, Error> {
        Self::with_spares(config, 0)
    }

    /// As [`new`](Self::new), with `spares` more heap slots that [`Region::heap`] never hands
    /// out, for threads without a heap of their own to borrow.
    pub(crate) fn with_spares(config: &Config, spares: usize) -> Result<Self, Error> {
        let mapping = Self::reserve(config, spares)?;
        mapping.back(config)?;
        Ok(mapping)
    }

    /// Reserves a region as [`with_spares`](Self::with_spares) describes it. This touches only
    /// the header, and the pin if the configuration prefaults it.
    fn reserve(config: &Config, spares: usize) -> Result<Self, Error> {
        let mut capacity = match config.capacity_mode() {
            Capacity::Fixed(bytes) => {
                return Self::reserve_sized(config, spares, bytes).map_err(|(error, _)| error);
            }
            // A capacity nobody chose cannot be what a program asks to have backed in full.
            Capacity::Auto if config.commit_mode() != Commit::Lazy => {
                return Err(Error::InvalidConfig);
            }
            Capacity::Auto => auto_capacity(config.heap_count().saturating_add(spares)),
        };
        loop {
            match Self::reserve_sized(config, spares, capacity) {
                Err((Error::OutOfAddressSpace, errno)) => {
                    capacity = smaller_capacity(capacity, errno, sys::lockable_left())
                        .ok_or(Error::OutOfAddressSpace)?;
                }
                result => return result.map_err(|(error, _)| error),
            }
        }
    }

    /// Reserves a region of `capacity` bytes as described by the rest of `config`. A reservation
    /// that the operating system refuses is reported with its `errno`, and other failures
    /// with zero.
    fn reserve_sized(
        config: &Config,
        spares: usize,
        capacity: usize,
    ) -> Result<Self, (Error, libc::c_int)> {
        const INVALID: (Error, libc::c_int) = (Error::InvalidConfig, 0);
        let chunks = capacity / CHUNK_SIZE;
        if chunks == 0 || config.heap_count() == 0 {
            return Err(INVALID);
        }
        let heaps = config.heap_count().checked_add(spares).ok_or(INVALID)?;
        // A chunk map entry keeps heap ids below the bit that marks huge blocks, and a huge
        // block's length in chunks in the bits below it. See `Entry::huge`.
        if heaps > Entry::HUGE_OWNER as usize || chunks >= Entry::HUGE_OWNER as usize {
            return Err(INVALID);
        }
        let nodes = if config.wants_numa() {
            sys::numa_nodes()
        } else {
            1
        };
        let huge_zone = config.wants_huge_pages() && cfg!(target_os = "linux");
        let (nodes, zones) = Region::split(chunks, nodes, huge_zone);
        let page = sys::page_size();
        let geometry = Geometry::new(chunks, heaps, nodes * zones, page).ok_or(INVALID)?;
        let raw_len = geometry.total.checked_add(SLAB_ALIGN).ok_or(INVALID)?;
        let steps = config.commits_in_steps();
        let raw =
            sys::reserve(raw_len, !steps).map_err(|errno| (Error::OutOfAddressSpace, errno))?;

        // The kernel only promises page alignment and slabs need more. The slack is never touched.
        let pad = raw.as_ptr().addr().wrapping_neg() & (SLAB_ALIGN - 1);
        // SAFETY: the reservation is `SLAB_ALIGN` longer than the layout needs.
        let base = unsafe { NonNull::new_unchecked(raw.as_ptr().add(pad)) };
        let mapping = Self { raw, raw_len, base };
        // SAFETY: every offset in `geometry` lies inside the reservation.
        let at = |offset: usize| unsafe { base.as_ptr().add(offset) };

        if steps {
            // The header and the control storage are needed at once, and the spare heaps are few
            // and looked at by every trim. Everything else is committed when it is first used.
            let spare_heaps =
                (geometry.heaps + (heaps - spares) * mem::size_of::<HeapData>()) / page * page;
            // SAFETY: both ranges are page aligned and inside the reservation.
            let committed = unsafe {
                sys::commit(at(0), geometry.heaps)
                    && (spares == 0 || sys::commit(at(spare_heaps), geometry.bins - spare_heaps))
            };
            if !committed {
                return Err((Error::OutOfMemory, 0));
            }
        }
        // One table for each array that has an entry, or 64 of them, for every bitmap word, in the
        // order in which a step commits them: the metadata, and the chunks last.
        let each = Chunks::words_for(chunks) * mem::size_of::<AtomicU64>();
        let table = |offset: usize, stride: usize, len: usize| Table {
            base: at(offset),
            stride,
            len,
        };
        let word = mem::size_of::<AtomicU64>();
        let tables = [
            table(geometry.words, word, each),
            table(geometry.words + each, word, each),
            table(geometry.words + 2 * each, word, each),
            table(geometry.words + 3 * each, word, each),
            table(geometry.map, WORD * word, chunks * word),
            table(
                geometry.slabs,
                WORD * mem::size_of::<Slab>(),
                chunks * mem::size_of::<Slab>(),
            ),
            table(geometry.data, WORD * CHUNK_SIZE, chunks * CHUNK_SIZE),
        ];
        let backing = if steps {
            Backing::Stepped {
                tables,
                page,
                eager: AtomicBool::new(false),
                counted: sys::counts_commit(),
            }
        } else {
            Backing::Ready
        };

        // SAFETY: every offset in `geometry` lies inside the zeroed reservation, with the alignment
        // its type needs, an all-zero value is valid for each of the types, and the header and
        // the control storage are accessible.
        unsafe {
            let control = slice::from_raw_parts(
                at(geometry.control).cast::<AtomicU64>(),
                Chunks::control_words(chunks, nodes * zones),
            );
            let region = Region::from_parts(Parts {
                base: at(geometry.data),
                bitmap: at(geometry.words).cast::<AtomicU64>(),
                control,
                chunk_count: chunks,
                slabs: at(geometry.slabs).cast::<Slab>(),
                map: at(geometry.map).cast::<AtomicU64>(),
                heaps: at(geometry.heaps).cast::<HeapData>(),
                heap_count: heaps,
                spare_heaps: spares,
                bin_slots: at(geometry.bins).cast::<*mut Block>(),
                bin_stride: geometry.bin_stride,
                nodes,
                huge_zone,
                purge: config.purge_mode(),
                pinned: config.pinned() / CHUNK_SIZE,
                backing,
                prefault: config.commit_mode() == Commit::Populate,
            });
            ptr::write(base.as_ptr().cast::<Region<'static>>(), region);
        }

        mapping.advise(config, &geometry, page);
        // After the advice, so that pages a commit or a prefault brings with it come in the size
        // that it asks for, and the chunks from the node of their part. A commit brings them for
        // a program that locked its memory.
        let prefault = config.prefaults_pin();
        mapping.region().commit_pinned(|words| {
            if prefault {
                let mut populated = true;
                for table in &tables {
                    let (from, len) = table.pages(&words, page);
                    // SAFETY: the pages lie in the reservation and are accessible, because the
                    // words are committed, and no other thread has the region yet.
                    if !unsafe { sys::populate(NonNull::new_unchecked(from), len) } {
                        populated = false;
                        break;
                    }
                }
                if populated {
                    mapping.region().note_prefaulted(words);
                }
            }
        });
        Ok(mapping)
    }

    /// The region this mapping backs.
    pub const fn region(&self) -> &Region<'_> {
        // SAFETY: `new` wrote a region at `base`, and it lives as long as the mapping.
        unsafe { self.base.cast::<Region<'static>>().as_ref() }
    }

    /// Gives up ownership and returns the region for the life of the program.
    #[cfg(not(feature = "loom"))]
    pub(crate) const fn leak(self) -> &'static Region<'static> {
        // SAFETY: as in `region`, and forgetting the mapping means it is never unmapped.
        let region = unsafe { self.base.cast::<Region<'static>>().as_ref() };
        mem::forget(self);
        region
    }

    /// Tells the kernel which node's memory and which page size each part of the region prefers.
    ///
    /// Only the zones for transparent huge pages ask for them. Where the system hands them out
    /// unasked, the rest of the region asks not to get them: a huge page under a bitmap, a heap
    /// slot or a slab that the program touches in one place is 2 MiB of memory for a few bytes
    /// of use. The chunk map is left to the system, because one huge page of it serves the frees
    /// of 16 GiB of chunks. Asking for no huge pages rules out every size of them, including
    /// the 64 KiB ones that would suit a chunk, so the zones for small pages only ask when the
    /// system would otherwise use 2 MiB ones.
    fn advise(&self, config: &Config, geometry: &Geometry, page: usize) {
        let region = self.region();
        let small = |from: usize, to: usize| {
            let from = from.next_multiple_of(page);
            if from < to {
                // SAFETY: the range is page aligned and inside the reservation.
                unsafe {
                    let start = NonNull::new_unchecked(self.base.as_ptr().add(from));
                    sys::advise_small(start, to - from);
                }
            }
        };
        if !config.wants_huge_pages() {
            small(0, geometry.total);
        } else {
            small(0, geometry.map / page * page);
            small(geometry.words, geometry.data);
        }
        // A region has zones only where it wants huge pages.
        let small_zones = region.zones > 1 && sys::huge_pages_always();
        // The split gives every part at least one bitmap word, and the first chunk of every word
        // exists, so none of the ranges below is empty.
        for node in 0..region.nodes {
            let chunks = |words: Range<usize>| {
                (words.start * WORD).min(region.chunks.len())
                    ..(words.end * WORD).min(region.chunks.len())
            };
            let all = chunks(region.node_words(node));
            if region.nodes > 1 {
                // SAFETY: the range is inside the data range, and not empty.
                unsafe {
                    sys::prefer_node(
                        NonNull::new_unchecked(region.chunk_ptr(all.start)),
                        all.len() << CHUNK_SHIFT,
                        node,
                    );
                }
            }
            let huge = chunks(region.home(region.part(node, true)));
            if region.zones > 1 {
                // SAFETY: as above.
                unsafe {
                    sys::advise_huge(
                        NonNull::new_unchecked(region.chunk_ptr(huge.start)),
                        huge.len() << CHUNK_SHIFT,
                    );
                }
            }
            let low = chunks(region.home(region.part(node, false)));
            if small_zones {
                small(
                    geometry.data + (low.start << CHUNK_SHIFT),
                    geometry.data + (low.end << CHUNK_SHIFT),
                );
            }
        }
    }

    /// Backs the region with memory as the commit mode of `config`, the configuration it was
    /// reserved with, asks. Nothing may have been allocated from the region yet. A region that
    /// is locked is not populated first, because locking backs every page itself, and a limit on
    /// locked memory then refuses before any page is touched.
    ///
    /// A populated region has its chunks, the metadata that describes them and its heap slots
    /// backed here. The bin slots of a heap, about 281 KiB, are backed when a thread first
    /// claims the heap, which keeps the memory of the heaps that are never used out of the
    /// program. A locked region pins everything here, the bin slots of every heap included, so
    /// that whether it fits is known at start-up.
    fn back(&self, config: &Config) -> Result<(), Error> {
        let region = self.region();
        let start = self.base.addr().get();
        let end = region.chunk_ptr(0).addr() + region.span();
        match config.commit_mode() {
            Commit::Lazy => {}
            Commit::Populate => {
                // Memory backed up front stays backed, so the allocator never faults it in again.
                region.clock.keeps_pages.store(true, Ordering::Relaxed);
                let bins = region.bin_slots.addr();
                let after_bins = region.slabs.addr();
                // SAFETY: both ranges are inside the reservation and accessible, and no other
                // thread has the region yet.
                let backed = unsafe {
                    sys::populate(self.base, bins - start)
                        && sys::populate(
                            NonNull::new_unchecked(self.base.as_ptr().add(after_bins - start)),
                            end - after_bins,
                        )
                };
                if !backed {
                    return Err(Error::OutOfMemory);
                }
            }
            Commit::Lock => {
                region.clock.keeps_pages.store(true, Ordering::Relaxed);
                // SAFETY: the metadata and the chunks after it are inside the reservation.
                let locked = unsafe { sys::lock(self.base, end - start) };
                if !locked {
                    return Err(Error::LockFailed);
                }
            }
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the pair is exactly what `reserve` returned, and borrowing rules forbid any heap
        // outliving the mapping.
        unsafe { sys::release(self.raw, self.raw_len) };
    }
}

#[cfg(all(test, not(feature = "loom")))]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;

    const MIB: usize = 1 << 20;

    /// A small region that commits its memory in steps, as on Linux, wherever it can.
    const fn config(capacity: usize) -> Config {
        Config::new()
            .capacity(Capacity::Fixed(capacity))
            .max_heaps(4)
            .stepped(true)
    }

    #[test]
    fn every_numa_node_gets_a_part_of_the_region() {
        // Five words for four nodes, which an even split per word count would get wrong.
        let test = crate::mailloc::testing::TestRegion::with_nodes(320, 1, 4);
        let region = test.region();
        let mut next = 0;
        for node in 0..4 {
            let home = region.home(node);
            assert_eq!(home.start, next, "the parts tile the bitmap");
            assert!(!home.is_empty(), "node {node} has no part");
            next = home.end;
        }
        assert_eq!(next, 5);
        let tiny = crate::mailloc::testing::TestRegion::with_nodes(64, 1, 4);
        assert_eq!(
            tiny.region().home(3),
            0..1,
            "a region smaller than the nodes is not split"
        );
    }
    #[test]
    fn every_node_gets_a_small_and_a_huge_page_zone_side_by_side() {
        let test = crate::mailloc::testing::TestRegion::with_nodes(512, 1, 2).with_huge_zone();
        let region = test.region();
        let parts = [(0, false), (0, true), (1, false), (1, true)]
            .map(|(node, huge)| region.home(region.part(node, huge)));
        assert_eq!(
            parts,
            [0..2, 2..4, 4..6, 6..8],
            "the zones of a node are next to each other"
        );
        assert_eq!(region.node_words(1), 4..8);
        let one = crate::mailloc::testing::TestRegion::new(64, 1).with_huge_zone();
        let region = one.region();
        assert_eq!(
            region.part(0, true),
            region.part(0, false),
            "one word is not split"
        );
        assert_eq!(region.node_words(0), 0..1);
    }

    #[test]
    fn growing_in_place_waits_out_a_purge_that_holds_the_next_chunks() {
        let test = crate::mailloc::testing::TestRegion::new(20, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = |chunks: usize| Layout::from_size_align(chunks << CHUNK_SHIFT, 8).unwrap();
        let block = heap.alloc(layout(20)).unwrap();
        // SAFETY: the block is live with this layout.
        let block = unsafe { heap.realloc(block, layout(20), 9 << CHUNK_SHIFT) }.unwrap();
        // What a purge pass looks like while it holds the free tail.
        region.chunks.set_held(true);
        assert!(region.chunks.claim_at(9, 11));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                region.chunks.free_at(9, 11, 0);
                region.chunks.set_held(false);
            });
            // SAFETY: the block is live with nine chunks.
            let grown = unsafe { heap.realloc(block, layout(9), 12 << CHUNK_SHIFT) };
            assert_eq!(
                grown,
                Some(block),
                "the pass let go of the chunks after the block"
            );
        });
    }

    #[test]
    fn a_huge_blocks_entry_reads_as_a_block_of_no_heap_that_goes_home() {
        for chunks in [2, 64, Entry::HUGE_OWNER as usize - 1] {
            let entry = Entry::huge(chunks);
            assert_eq!(entry.huge_chunks(), Some(chunks));
            assert!(
                entry.owner() >= Entry::HUGE_OWNER,
                "no heap has the owner's id"
            );
            assert_eq!(
                (entry.class().index(), entry.bin_offset()),
                (0, 0),
                "the smallest class"
            );
        }
        let slab = Entry::new(
            Entry::HUGE_OWNER - 1,
            Class::for_size(crate::mailloc::MAX_SMALL),
        );
        assert_eq!(
            slab.huge_chunks(),
            None,
            "the last heap's slabs are not huge"
        );
    }

    #[test]
    fn a_mapping_backs_a_working_region() {
        let mapping = Mapping::new(&config(64 * MIB)).unwrap();
        let region = mapping.region();
        assert_eq!(
            region.stats(),
            Stats {
                capacity: 64 * MIB,
                free: 64 * MIB,
                committed: if config(0).commits_in_steps() {
                    0
                } else {
                    64 * MIB
                },
                heaps_in_use: 0,
                pinned: 0,
                resident: 0
            }
        );

        let heap = region.heap().unwrap();
        let layout = Layout::from_size_align(1000, 16).unwrap();
        let block = heap.alloc(layout).unwrap();
        assert!(region.contains(block.as_ptr()));
        assert_eq!(region.stats().heaps_in_use, 1);
        // SAFETY: allocated just above with this layout.
        unsafe { heap.dealloc(block, layout) };
    }

    #[test]
    fn a_heap_gets_its_slot_alone_when_the_system_refuses_a_whole_step_of_them() {
        let test = crate::mailloc::testing::TestRegion::new(64, 12);
        let region = test.region();
        let backed = || region.heaps_backed.load(Ordering::Relaxed);
        let heaps: std::vec::Vec<_> = (0..4).map(|_| region.heap().unwrap()).collect();
        assert_eq!(backed(), 4);
        // The next step would commit four slots, and the system has room for one.
        test.recorder().limit_slots(1);
        let fifth = region.heap().expect("the one slot that fits");
        assert_eq!(backed(), 5);
        assert!(region.heap().is_none());
        assert_eq!((backed(), region.stats().heaps_in_use), (5, 5));
        test.recorder().limit_slots(usize::MAX);
        let sixth = region.heap().expect("a slot now that there is room");
        assert_eq!(backed(), 10);
        drop((heaps, fifth, sixth));
    }

    #[test]
    fn a_thread_borrows_a_spare_that_has_its_bins_when_the_system_refuses_another() {
        let test = crate::mailloc::testing::TestRegion::new(64, 1).with_spare_heaps(3);
        let region = test.region();
        // No spare has its bins yet, and the system has no memory for them.
        test.recorder().limit_slots(0);
        assert!(region.borrow_spare(0).is_none());
        test.recorder().limit_slots(1);
        let (used, data) = region.borrow_spare(0).expect("the bins of one spare fit");
        data.release_claim();
        // Wherever the search starts, it ends at the spare that can be used.
        for hint in 0..3 {
            let (spare, data) = region.borrow_spare(hint).expect("a spare has its bins");
            assert_eq!(spare, used);
            data.release_claim();
        }
        // While another thread has it, a borrower waits for it.
        let (_, data) = region.borrow_spare(used).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let (spare, data) = region.borrow_spare(used + 1).expect("the spare comes back");
                data.release_claim();
                spare
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            data.release_claim();
            assert_eq!(waiter.join().unwrap(), used);
        });
    }

    #[test]
    fn a_pointer_into_a_chunk_that_was_never_committed_has_no_block() {
        let test = crate::mailloc::testing::TestRegion::new(4 * WORD, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = Layout::from_size_align(100, 16).unwrap();
        let block = heap.alloc(layout).unwrap();
        assert!(region.block_layout(block.as_ptr()).is_some());
        // In the region, in a bitmap word that no step has reached.
        let unused = region.chunk_ptr(2 * WORD);
        assert!(region.contains(unused) && region.stats().committed <= (2 * WORD) << CHUNK_SHIFT);
        assert_eq!(region.block_layout(unused), None);
        // SAFETY: allocated just above with this layout.
        unsafe { heap.dealloc(block, layout) };
    }

    #[test]
    fn a_claim_that_no_pass_beat_fails_after_one_search() {
        let test = crate::mailloc::testing::TestRegion::new(8 * WORD, 1);
        let region = test.region();
        test.recorder().limit(0);
        assert_eq!(region.alloc_chunks(1, 1, 0, 0), None);
        assert_eq!(test.recorder().calls(), 1, "the search was repeated");
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn the_metadata_from_the_header_to_the_chunk_map_asks_for_small_pages() {
        let mapping = Mapping::new(&config(64 * MIB)).unwrap();
        let header = mapping.base.as_ptr().addr();
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut lines = maps.lines();
        // The mapping that holds the header, and then the line with its flags.
        let holds_header = |line: &str| {
            let range = line.split(' ').next().unwrap_or_default();
            range.split_once('-').is_some_and(|(from, to)| {
                let address = |text| usize::from_str_radix(text, 16);
                matches!((address(from), address(to)), (Ok(from), Ok(to)) if (from..to).contains(&header))
            })
        };
        assert!(lines.any(holds_header), "the region is not mapped");
        let flags = lines.find(|line| line.starts_with("VmFlags:")).unwrap();
        assert!(
            flags.split(' ').any(|flag| flag == "nh"),
            "the header may get huge pages: {flags}"
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn heap_slots_are_committed_as_many_again_each_time() {
        let mapping = Mapping::new(&config(64 * MIB).max_heaps(40)).unwrap();
        let region = mapping.region();
        assert_eq!(region.heaps_backed.load(Ordering::Relaxed), 0);
        let mut steps = std::vec::Vec::new();
        let heaps: std::vec::Vec<_> = (0..40)
            .map(|_| {
                let heap = region.heap().unwrap();
                steps.push(region.heaps_backed.load(Ordering::Relaxed));
                // The bin slots of the heap were committed with its slot.
                let layout = Layout::from_size_align(100, 16).unwrap();
                let block = heap.alloc(layout).unwrap();
                // SAFETY: allocated just above with this layout.
                unsafe { heap.dealloc(block, layout) };
                heap
            })
            .collect();
        steps.dedup();
        assert_eq!(steps, [1, 2, 4, 8, 16, 32, 40]);
        drop(heaps);
    }

    #[test]
    #[cfg(not(miri))]
    fn a_region_serves_its_whole_capacity_whether_or_not_it_commits_in_steps() {
        for stepped in [false, true] {
            let mapping = Mapping::new(&config(64 * MIB).max_heaps(40).stepped(stepped)).unwrap();
            let region = mapping.region();
            let committed = || region.stats().committed;
            assert_eq!(committed(), if stepped { 0 } else { 64 * MIB });
            // More heaps than are committed in one go, each of which needs its bin slots.
            let heaps: std::vec::Vec<_> = (0..40).map(|_| region.heap().unwrap()).collect();
            assert!(region.heap().is_none());
            let layout = |size: usize| Layout::from_size_align(size, 16).unwrap();
            let mut blocks = std::vec::Vec::new();
            let alloc = |blocks: &mut std::vec::Vec<_>, heap: &Heap<'_>, size: usize| {
                let Some(block) = heap.alloc(layout(size)) else {
                    return false;
                };
                // SAFETY: the block holds `size` bytes.
                unsafe {
                    block.as_ptr().write(1);
                    block.as_ptr().add(size - 1).write(2);
                }
                blocks.push((block, size));
                true
            };
            // Small blocks from the bottom, slabs of large ones and a block of several bitmap
            // words from the top.
            for heap in &heaps {
                assert!(alloc(&mut blocks, heap, 100) && alloc(&mut blocks, heap, 40 << 10));
            }
            assert!(alloc(&mut blocks, &heaps[0], 9 * MIB));
            if stepped {
                let stats = region.stats();
                assert!(
                    stats.committed >= stats.capacity - stats.free
                        && stats.committed < 64 * MIB
                        && stats.committed.is_multiple_of(4 * MIB),
                    "{stats:?}"
                );
            }
            // The block grows into chunks that may not be committed yet.
            let (block, size) = blocks.pop().unwrap();
            // SAFETY: the block is live with this layout.
            let grown = unsafe { heaps[0].realloc(block, layout(size), 13 * MIB) }.unwrap();
            // SAFETY: the block holds 13 MiB.
            unsafe { grown.as_ptr().add(13 * MIB - 1).write(3) };
            blocks.push((grown, 13 * MIB));
            // Whatever is left can be used, down to the last bitmap word.
            while alloc(&mut blocks, &heaps[1], MIB) {}
            assert!(region.stats().free < 4 * MIB, "{:?}", region.stats());
            assert_eq!(committed(), 64 * MIB);
            for (block, size) in blocks.drain(..) {
                // SAFETY: each block is live with this layout and freed once.
                unsafe { heaps[2].dealloc(block, layout(size)) };
            }
            for _ in 0..3 {
                heaps.iter().for_each(Heap::flush);
            }
            region.trim();
            assert_eq!(region.stats().free, 64 * MIB);
            assert_eq!(committed(), 64 * MIB, "what was committed stays committed");
        }
    }

    #[test]
    fn slabs_start_on_multiples_of_their_size() {
        let mapping = Mapping::new(&config(64 * MIB)).unwrap();
        let heap = mapping.region().heap().unwrap();
        // The largest class lives in 512 KiB slabs, and its blocks are 64 KiB apart.
        let layout = Layout::from_size_align(64 << 10, 64 << 10).unwrap();
        let blocks: std::vec::Vec<_> = (0..4).map(|_| heap.alloc(layout).unwrap()).collect();
        assert!(
            blocks
                .iter()
                .all(|block| block.as_ptr().addr() % (64 << 10) == 0)
        );
    }

    #[test]
    fn a_retry_does_not_wait_for_a_purge_pass_while_other_chunks_are_free() {
        use crate::mailloc::testing::TestRegion;
        use std::{sync::mpsc, time::Duration};

        let test = TestRegion::new(2, 1);
        let region = test.region();
        let a = region.alloc_chunks(1, 1, 0, 0).unwrap();
        region.alloc_chunks(1, 1, 0, 0).unwrap();
        // A pass that was descheduled while holding some other chunks.
        region.chunks.set_held(true);
        region.free_chunks(a, 1);
        let (sender, receiver) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                sender
                    .send(region.alloc_chunks_after_purge(1, 1, 0, 0..1, region.chunks.holds()))
                    .unwrap()
            });
            let found = receiver.recv_timeout(Duration::from_secs(5));
            // Let the retry finish whatever happened, so that the scope can end.
            region.chunks.set_held(false);
            assert_eq!(found, Ok(Some(a)), "the retry waited for the pass");
        });
    }

    #[test]
    fn a_claim_of_chunks_in_use_fails_at_once_while_a_pass_runs_elsewhere() {
        let test = crate::mailloc::testing::TestRegion::new(4, 1);
        let region = test.region();
        let first = region.alloc_chunks(2, 1, 0, 0).unwrap();
        region.alloc_chunks(2, 1, 0, 0).unwrap();
        // A pass that has the purge lock and holds no chunks, as one does between two words.
        region.clock.purging.store(true, Ordering::Release);
        assert!(
            !region.grow_in_place(first.min(2), 2, 3),
            "the chunks after the block are in use"
        );
        assert_eq!(region.alloc_chunks(1, 1, 0, 0), None);
    }

    #[test]
    fn statistics_cost_the_same_whatever_the_capacity() {
        let test = crate::mailloc::testing::TestRegion::new(200, 2);
        let region = test.region();
        let stats = |free: usize, heaps_in_use| Stats {
            capacity: 200 << CHUNK_SHIFT,
            free: free << CHUNK_SHIFT,
            heaps_in_use,
            ..region.stats()
        };
        assert_eq!(region.stats(), stats(200, 0));
        let heap = region.heap().unwrap();
        let run = region.alloc_chunks(70, 1, 0, 0).unwrap();
        assert_eq!(region.stats(), stats(130, 1));
        assert!(region.grow_in_place(run, 70, 72));
        assert_eq!(region.stats(), stats(128, 1));
        region.free_chunks(run, 72);
        drop(heap);
        assert_eq!(region.stats(), stats(200, 0));
        // Chunks that a pass holds while their pages go back are still free.
        region.chunks.purge_pass(u64::MAX, 0, |_| {
            assert_eq!(region.stats().free, 200 << CHUNK_SHIFT);
            true
        });
    }

    #[test]
    fn maintenance_that_finds_another_pass_running_asks_to_be_called_again() {
        let test = crate::mailloc::testing::TestRegion::new(8, 1).with_manual_purge();
        let region = test.region();
        // Another pass has taken the flag that says chunks are waiting, and may set it again.
        region.clock.purging.store(true, Ordering::Release);
        assert!(region.maintain(), "the other pass may leave chunks waiting");
        region.clock.purging.store(false, Ordering::Release);
        assert!(!region.maintain());
    }

    #[test]
    #[cfg(not(miri))]
    fn maintenance_gives_back_what_has_aged_and_reports_what_has_not() {
        let test = crate::mailloc::testing::TestRegion::new(8, 1).with_manual_purge();
        let region = test.region();
        assert!(!region.maintain(), "nothing was freed");
        let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
        region.free_chunks(chunk, 1);
        assert!(region.maintain(), "the chunk is too young to go");
        assert_eq!(region.chunks.waiting(), (1, 0));
        std::thread::sleep(std::time::Duration::from_millis(3 * PURGE_INTERVAL_MS));
        // The clock is due, and the threads that allocate leave it alone.
        region.purge_if_due();
        assert_eq!(region.chunks.waiting(), (1, 0));
        assert!(!region.maintain());
        assert_eq!(region.chunks.waiting(), (0, 0));
    }

    #[test]
    #[cfg(not(miri))]
    fn a_pass_from_an_allocating_thread_stops_when_its_time_is_up() {
        let test = crate::mailloc::testing::TestRegion::new(4 * 64, 1);
        let region = test.region();
        for word in 0..4 {
            assert_eq!(region.alloc_chunks(1, 1, word, 0), Some(word * 64));
            region.free_chunks(word * 64, 1);
        }
        // No time at all still does one word of work.
        assert!(region.pass(u64::MAX, 0, Some(0)));
        assert_eq!(region.chunks.waiting(), (3, 0));
        assert!(region.clock.aging.load(Ordering::Relaxed));
        assert!(region.pass(u64::MAX, 0, Some(u64::MAX)));
        assert_eq!(region.chunks.waiting(), (0, 0));
        assert!(!region.clock.aging.load(Ordering::Relaxed));
    }

    #[test]
    fn allocation_never_fails_because_a_purge_pass_holds_the_free_chunks() {
        use crate::mailloc::testing::{TestRegion, iterations};

        // Two threads hold at most two of the four chunks, so two are always free. A pass that
        // holds both for a moment must not make an allocation report that the region is full.
        let test = TestRegion::new(4, 1);
        let region = test.region();
        let rounds = iterations(20_000);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    for _ in 0..rounds {
                        let chunk = region.alloc_chunks(1, 1, 0, 0).expect("a chunk is free");
                        region.free_chunks(chunk, 1);
                    }
                });
            }
            scope.spawn(|| {
                for _ in 0..rounds {
                    region.purge_pass(u64::MAX);
                }
            });
        });
        // Claims, frees and passes that raced leave the count of chunks that may hold pages exact.
        region.check_resident();
    }

    #[test]
    fn unusable_configurations_are_rejected() {
        let rejected = |config: Config| Mapping::new(&config).unwrap_err();
        assert_eq!(rejected(config(0)), Error::InvalidConfig);
        assert_eq!(rejected(config(CHUNK_SIZE - 1)), Error::InvalidConfig);
        assert_eq!(rejected(config(MIB).max_heaps(0)), Error::InvalidConfig);
        assert_eq!(rejected(config(usize::MAX)), Error::InvalidConfig);
        // Nobody chose the capacity that the allocator picks, so it is not backed in full.
        for commit in [Commit::Populate, Commit::Lock] {
            assert_eq!(
                rejected(Config::new().max_heaps(4).commit(commit)),
                Error::InvalidConfig
            );
        }
    }

    #[test]
    fn a_region_whose_capacity_nobody_chose_gets_more_than_a_program_can_use() {
        let mapping = Mapping::new(&Config::new().max_heaps(4)).unwrap();
        let region = mapping.region();
        let capacity = region.stats().capacity;
        assert!(capacity.is_multiple_of(CHUNK_SIZE));
        if cfg!(miri) {
            assert_eq!(capacity, AUTO_CAPACITY_MIN);
        } else {
            assert!(
                (64 << 30..=AUTO_CAPACITY).contains(&capacity),
                "{capacity} bytes"
            );
            assert_eq!(capacity, auto_capacity(4), "nothing limits this process");
        }
        let heap = region.heap().unwrap();
        let layout = Layout::from_size_align(3 * MIB, 16).unwrap();
        let block = heap.alloc(layout).unwrap();
        // SAFETY: the block holds 3 MiB, is live with this layout and is freed once.
        unsafe {
            block.as_ptr().add(3 * MIB - 1).write(1);
            heap.dealloc(block, layout);
        }
    }

    #[test]
    fn a_limit_on_the_address_space_bounds_all_that_a_region_reserves() {
        let page = 4096;
        for (bytes, heaps) in [
            (1 << 30, 4),
            (2 << 30, 4096),
            (64 << 30, 5120),
            (1 << 40, 64),
        ] {
            let capacity = capacity_within(bytes, heaps, page);
            let reserved = |capacity: usize| {
                let geometry = Geometry::new(capacity / CHUNK_SIZE, heaps, 2, page).unwrap();
                geometry.total + SLAB_ALIGN
            };
            assert!(
                reserved(capacity) <= bytes,
                "{capacity} for {heaps} in {bytes}"
            );
            assert!(
                reserved(capacity + (32 << 20)) > bytes,
                "{capacity} for {heaps} in {bytes} leaves room"
            );
        }
        // The bin slots of the default heaps alone do not fit in 1 GiB.
        assert_eq!(capacity_within(1 << 30, 4096, page), 0);
    }

    #[test]
    fn a_refused_reservation_is_tried_again_at_half_the_size_down_to_a_floor() {
        const GIB: usize = 1 << 30;
        assert_eq!(
            smaller_capacity(16 * GIB, libc::ENOMEM, None),
            Some(8 * GIB)
        );
        assert_eq!(
            smaller_capacity(16 * GIB, libc::ENOMEM, Some(GIB)),
            Some(8 * GIB),
            "a limit on locked memory only matters when the system names it"
        );
        // A program that locks its future memory may map half of what it may still lock.
        assert_eq!(
            smaller_capacity(16 * GIB, libc::EAGAIN, Some(GIB)),
            Some(GIB / 2)
        );
        assert_eq!(
            smaller_capacity(GIB, libc::EAGAIN, Some(4 * GIB)),
            Some(GIB / 2)
        );
        assert_eq!(
            smaller_capacity(16 * GIB, libc::EAGAIN, None),
            Some(8 * GIB)
        );
        // The result is a whole number of chunks, and too little is not worth a region.
        assert_eq!(
            smaller_capacity(GIB, libc::EAGAIN, Some(GIB / 2 + 2 * CHUNK_SIZE + 2)),
            Some(GIB / 4 + CHUNK_SIZE)
        );
        assert_eq!(
            smaller_capacity(2 * AUTO_CAPACITY_MIN, libc::ENOMEM, None),
            Some(AUTO_CAPACITY_MIN)
        );
        assert_eq!(
            smaller_capacity(2 * AUTO_CAPACITY_MIN - 1, libc::ENOMEM, None),
            None
        );
        assert_eq!(smaller_capacity(16 * GIB, libc::EAGAIN, Some(MIB)), None);
        // From the largest default, the floor is reached in a few tries.
        let mut capacity = AUTO_CAPACITY;
        let mut tries = 0;
        while let Some(smaller) = smaller_capacity(capacity, libc::ENOMEM, None) {
            capacity = smaller;
            tries += 1;
        }
        assert!(
            capacity == AUTO_CAPACITY_MIN && tries <= 18,
            "{tries} tries"
        );
    }

    #[test]
    fn sizes_the_chunk_map_cannot_record_are_rejected() {
        // The length of a huge block and the id of a heap each have 31 bits of a map entry.
        let limit = Entry::HUGE_OWNER as usize;
        assert_eq!(
            Mapping::new(&config(limit << CHUNK_SHIFT)).unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            Mapping::new(&config(MIB).max_heaps(limit + 1)).unwrap_err(),
            Error::InvalidConfig
        );
    }

    #[test]
    #[cfg(all(not(miri), not(all(target_os = "linux", target_arch = "aarch64"))))]
    fn a_reservation_the_os_refuses_is_an_error_not_a_panic() {
        // Nearly all of a 47-bit user address space, which the program itself is also in. Linux
        // on aarch64 has 48 bits, where every capacity the chunk map can record fits.
        assert_eq!(
            Mapping::new(&config(127 << 40)).unwrap_err(),
            Error::OutOfAddressSpace
        );
    }

    #[test]
    fn a_trim_leaves_chunks_that_were_never_used_fresh() {
        let test = crate::mailloc::testing::TestRegion::new(8, 1);
        let region = test.region();
        let used = region.alloc_chunks(2, 1, 0, 0).unwrap();
        region.free_chunks(used, 2);
        region.trim();
        // The chunks that held nothing have no pages to give back, and a purged chunk does not
        // read as zeros on every system.
        let (fresh, _) = region.alloc_chunks_zeroed(1, 1, 0, 0).unwrap();
        assert_ne!(fresh, used);
        region.free_chunks(fresh, 1);
        assert!(region.chunks.claim_at(0, 8));
        let mut purged = std::vec::Vec::new();
        region.chunks.take_purged(0, 8, |run| purged.extend(run));
        assert_eq!(purged, [used, used + 1], "the trim gave back fresh chunks");
    }

    #[test]
    fn a_pinned_region_gives_nothing_back_while_it_holds_no_more_than_it_keeps() {
        let test = crate::mailloc::testing::TestRegion::new(4 * 64, 1).with_pinned(64);
        let region = test.region();
        // What the region keeps, its pin and one bitmap word, used and freed.
        let run = region.alloc_chunks(128, 1, 0, 0).unwrap();
        region.free_chunks(run, 128);
        let held = region.stats();
        assert_eq!(
            (held.pinned, held.resident),
            (64 << CHUNK_SHIFT, 128 << CHUNK_SHIFT)
        );
        assert!(region.pass(u64::MAX, 0, None));
        assert!(
            !region.clock.aging.load(Ordering::Relaxed),
            "chunks that stay keep the clock running"
        );
        region.trim();
        assert_eq!(
            region.chunks.holds(),
            0,
            "a pass held chunks that it may not give back"
        );
        assert_eq!(region.stats(), held);
        assert_eq!(
            region.chunks.waiting(),
            (2, 0),
            "the chunks lost their pages"
        );
    }

    #[test]
    fn a_pinned_region_gives_back_what_it_holds_above_its_pin_and_stops_there() {
        for trim in [false, true] {
            let test = crate::mailloc::testing::TestRegion::new(8 * 64, 1).with_pinned(100);
            let region = test.region();
            // A run of 50 chunks in every bitmap word, used and freed.
            let runs = [(); 8].map(|()| region.alloc_chunks(50, 1, 0, 0).unwrap());
            for run in runs {
                region.free_chunks(run, 50);
            }
            assert_eq!(region.stats().resident, 400 << CHUNK_SHIFT);
            if trim {
                region.trim();
            } else {
                region.purge_pass(u64::MAX);
            }
            let kept = region.stats().resident >> CHUNK_SHIFT;
            assert!(
                (100..=100 + WORD).contains(&kept),
                "{kept} chunks are left of a pin of 100"
            );
            assert_eq!(
                region.chunks.holds(),
                2 * (400 - kept as u64) / 50,
                "the pass held chunks after the region was down to what it keeps"
            );
            assert!(
                !region.clock.aging.load(Ordering::Relaxed),
                "chunks that stay keep the clock running"
            );
            region.trim();
            assert_eq!(region.stats().resident, kept << CHUNK_SHIFT);
        }
    }

    #[test]
    fn a_pass_gives_back_no_run_once_the_region_is_down_to_what_it_keeps() {
        let test = crate::mailloc::testing::TestRegion::new(3 * 64, 1).with_pinned(64);
        let region = test.region();
        // One chunk more than the region keeps: a long run and three single chunks, of which
        // the outer two are freed and are two runs of one bitmap word.
        region.alloc_chunks(126, 1, 0, 0).unwrap();
        let singles = [(); 3].map(|()| region.alloc_chunks(1, 1, 0, 0).unwrap());
        assert_eq!(singles, [0, 1, 2]);
        region.free_chunks(0, 1);
        region.free_chunks(2, 1);
        assert_eq!(region.stats().resident, 129 << CHUNK_SHIFT);
        region.purge_pass(u64::MAX);
        assert_eq!(region.stats().resident, 128 << CHUNK_SHIFT);
        assert_eq!(region.chunks.waiting(), (1, 0), "the second run went too");
    }

    #[test]
    fn the_chunks_counted_as_holding_pages_are_those_in_use_or_not_given_back() {
        use crate::mailloc::testing::{Rng, TestRegion, iterations};

        for pinned in [0, 100] {
            // Half of the region is purged in huge pages, which also take chunks that hold none.
            let test = TestRegion::new(8 * 64, 1)
                .with_huge_zone()
                .with_pinned(pinned);
            let region = test.region();
            let mut rng = Rng::new(pinned as u64 + 1);
            let mut live = std::vec::Vec::new();
            for _ in 0..iterations(4_000) {
                match rng.below(10) {
                    0..=3 => {
                        let n = match rng.below(3) {
                            0 => 1,
                            1 => rng.between(2, 40),
                            _ => rng.between(65, 100),
                        };
                        let (hint, part) = (rng.below(8), rng.below(2));
                        if let Some(first) = region.alloc_chunks(n, 1, hint, part) {
                            live.push((first, n));
                        }
                    }
                    4 if !live.is_empty() => {
                        let run = rng.below(live.len());
                        let (first, n) = live[run];
                        if region.grow_in_place(first, n, n + 3) {
                            live[run].1 = n + 3;
                        }
                    }
                    5..=7 if !live.is_empty() => {
                        let (first, n) = live.swap_remove(rng.below(live.len()));
                        region.free_chunks(first, n);
                    }
                    purge => {
                        let before = region.stats().resident;
                        if purge == 8 {
                            region.purge_pass(u64::MAX);
                        } else {
                            region.trim();
                        }
                        assert!(
                            region.stats().resident >= before.min(pinned << CHUNK_SHIFT),
                            "a pass left the region less than its pin"
                        );
                    }
                }
                region.check_resident();
            }
        }
    }

    #[test]
    fn a_pinned_region_commits_its_pin_at_both_ends_of_every_part_when_it_is_made() {
        use crate::mailloc::testing::TestRegion;

        // Two parts of four bitmap words, and a pin of four words and a little: one word for
        // each end.
        let test = TestRegion::new(8 * 64, 1)
            .with_huge_zone()
            .with_pinned(4 * 64 + 63);
        let region = test.region();
        for word in 0..8 {
            assert_eq!(
                test.recorder().is_committed(word),
                [0, 3, 4, 7].contains(&word),
                "word {word}"
            );
        }
        assert_eq!(test.recorder().calls(), 4, "one commit for each end");
        assert_eq!(test.recorder().probed(), None);
        let stats = region.stats();
        assert_eq!(
            (stats.committed, stats.resident),
            (4 * SLAB_ALIGN, 0),
            "committed memory holds no pages yet"
        );
        // Less than a word for each end is nothing to commit.
        let small = TestRegion::new(8 * 64, 1)
            .with_huge_zone()
            .with_pinned(3 * 64);
        assert_eq!(small.region().stats().pinned, (3 * 64) << CHUNK_SHIFT);
        assert_eq!(small.recorder().calls(), 0);
    }

    #[test]
    fn a_region_whose_pin_the_system_refuses_to_commit_works_and_keeps_its_pin() {
        let test = crate::mailloc::testing::TestRegion::new(8 * 64, 1).with_pinned(4 * 64);
        // Each end of the region asks for two bitmap words.
        test.recorder().limit(1);
        let region = test.region();
        assert_eq!(
            (test.recorder().committed(), test.recorder().refusals()),
            (0, 2)
        );
        test.recorder().limit(usize::MAX);
        let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
        region.free_chunks(chunk, 1);
        region.trim();
        assert_eq!(
            region.stats().resident,
            CHUNK_SIZE,
            "the region gave back memory below its pin"
        );
    }

    #[test]
    fn a_pin_applies_to_lazy_regions_of_either_capacity_and_is_no_more_than_the_region() {
        assert_eq!(Capacity::default(), Capacity::Auto);
        assert_eq!(Config::new().capacity_mode(), Capacity::default());
        assert_eq!(Config::new().pinned(), 0);
        assert!(!Config::new().prefaults_pin());
        let auto = Config::new().pin(MIB).prefault_pin(true);
        assert_eq!((auto.pinned(), auto.prefaults_pin()), (MIB, true));
        let fixed = config(4 * MIB).pin(MIB).prefault_pin(true);
        assert_eq!((fixed.pinned(), fixed.prefaults_pin()), (MIB, true));
        assert_eq!(
            (
                fixed.commit(Commit::Populate).pinned(),
                fixed.commit(Commit::Populate).prefaults_pin()
            ),
            (0, false),
            "an eagerly backed region ignores pin"
        );
        assert_eq!(
            (
                fixed.commit(Commit::Lock).pinned(),
                fixed.commit(Commit::Lock).prefaults_pin()
            ),
            (0, false),
            "a locked region ignores pin"
        );
        let test = crate::mailloc::testing::TestRegion::new(64, 1).with_pinned(65);
        assert_eq!(test.region().stats().pinned, 64 << CHUNK_SHIFT);
    }

    #[test]
    fn a_mapping_commits_the_pin_of_its_configuration_and_keeps_it() {
        for capacity in [Capacity::Auto, Capacity::Fixed(32 * MIB)] {
            // A little more than four bitmap words, and one node so that every end of the region
            // gets a whole word of the pin.
            let config = Config::new()
                .capacity(capacity)
                .pin(16 * MIB + 1)
                .max_heaps(4)
                .numa(false);
            let mapping = Mapping::new(&config).unwrap();
            let region = mapping.region();
            let stats = region.stats();
            assert_eq!(stats.pinned, 16 * MIB, "the pin is whole chunks");
            if Config::new().commits_in_steps() {
                let ends = 2 * region.nodes * region.zones;
                assert_eq!(stats.committed, 4 / ends * ends * SLAB_ALIGN);
            } else {
                assert_eq!(stats.committed, stats.capacity);
            }
            let heap = region.heap().unwrap();
            let layout = Layout::from_size_align(3 * MIB, 16).unwrap();
            let block = heap.alloc(layout).unwrap();
            // SAFETY: the block is live with this layout and is freed once.
            unsafe { heap.dealloc(block, layout) };
            drop(heap);
            region.trim();
            assert!(
                region.stats().resident >= 3 * MIB,
                "the region gave back memory below its pin"
            );
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn a_mapping_backs_the_shares_of_its_pin_before_their_first_use_only_if_it_prefaults() {
        let page = sys::page_size();
        for (stepped, prefault) in [(true, false), (true, true), (false, false), (false, true)] {
            // A little more than four bitmap words, and one node, so that every end of the
            // region gets a whole word of the pin.
            let config = Config::new()
                .pin(16 * MIB + 1)
                .prefault_pin(prefault)
                .max_heaps(4)
                .numa(false)
                .stepped(stepped);
            let mapping = Mapping::new(&config).unwrap();
            let region = mapping.region();
            let share = 4 / (2 * region.nodes * region.zones);
            assert!(share > 0);
            for part in 0..region.nodes * region.zones {
                let home = region.home(part);
                for word in [home.start, home.end - share] {
                    let first = word * WORD;
                    let chunks = (share * WORD).min(region.chunks.len() - first);
                    // The pages of a table at `table` that hold its bytes `from..to`.
                    let pages = |table: usize, from: usize, to: usize| {
                        let start = (table + from) / page * page;
                        (region.base.with_addr(start), table + to - start)
                    };
                    let (slab, entry) = (mem::size_of::<Slab>(), mem::size_of::<AtomicU64>());
                    let bitmap = region.chunks.storage().addr();
                    let array = Chunks::words_for(region.chunks.len()) * entry;
                    let mut ranges = std::vec![
                        (region.chunk_ptr(first), chunks << CHUNK_SHIFT),
                        pages(region.slabs.addr(), first * slab, (first + chunks) * slab),
                        pages(region.map.addr(), first * entry, (first + chunks) * entry),
                    ];
                    ranges.extend(
                        (0..4).map(|a| {
                            pages(bitmap + a * array, word * entry, (word + share) * entry)
                        }),
                    );
                    // Without a prefault only the chunks are sure to have no pages: where the
                    // system hands out huge pages unasked, the huge page of the header can
                    // cover the first entries of the metadata.
                    let checked = if prefault { ranges.len() } else { 1 };
                    for (table, &(at, len)) in ranges[..checked].iter().enumerate() {
                        assert_eq!(
                            resident(at, len),
                            prefault,
                            "stepped {stepped}: table {table} of word {word}"
                        );
                    }
                }
            }
            let expected_resident = if prefault {
                share * 2 * region.nodes * region.zones * SLAB_ALIGN
            } else {
                0
            };
            assert_eq!(
                region.stats().resident,
                expected_resident,
                "prefaulted shares count toward resident memory"
            );
            region.check_resident();
            let heap = region.heap().unwrap();
            let layout = Layout::from_size_align(3 * MIB, 16).unwrap();
            let block = heap.alloc_zeroed(layout).unwrap();
            // SAFETY: the block holds 3 MiB, and is live with this layout until it is freed once.
            unsafe {
                let bytes = slice::from_raw_parts_mut(block.as_ptr(), 3 * MIB);
                assert!(bytes.iter().all(|&byte| byte == 0), "a zeroed block is not");
                bytes.fill(0xAA);
                heap.dealloc(block, layout);
            }
        }
    }

    #[test]
    fn unused_prefaulted_shares_are_reclaimed_when_the_region_grows_above_its_pin() {
        let config = Config::new()
            .capacity(Capacity::Fixed(64 * MIB))
            .pin(16 * MIB)
            .prefault_pin(true)
            .max_heaps(4)
            .numa(false);
        let mapping = Mapping::new(&config).unwrap();
        let region = mapping.region();
        assert_eq!(region.stats().resident, 16 * MIB);
        region.check_resident();

        // Below the floor, trim keeps the prefaulted shares intact.
        region.trim();
        assert_eq!(region.stats().resident, 16 * MIB);

        // Allocate a single 24 MiB block, pushing resident memory past the 16 MiB + 4 MiB floor
        // while leaving the other prefaulted ends untouched.
        let heap = region.heap().unwrap();
        let layout = Layout::from_size_align(24 * MIB, 16).unwrap();
        let block = heap.alloc(layout).unwrap();
        assert!(region.stats().resident > 24 * MIB);

        // Trimming reclaims the unused prefaulted shares instead of letting them compound with
        // the floor.
        region.trim();
        assert_eq!(region.stats().resident, 24 * MIB);
        region.check_resident();

        // Freeing the block and trimming drops back to the pin.
        // SAFETY: the block is live with this layout and freed once.
        unsafe { heap.dealloc(block, layout) };
        drop(heap);
        region.trim();
        let resident = region.stats().resident;
        assert!(
            (16 * MIB..=20 * MIB).contains(&resident),
            "resident {resident} should settle at the 16 MiB pin (+ up to 4 MiB)"
        );
        region.check_resident();
    }

    #[test]
    fn commit_pinned_for_scopes_shares_to_allowed_numa_nodes_without_overlap() {
        // Two nodes, two zones per node -> 4 parts of 4 words each (16 words total).
        // With 12 words pinned and only node 0 allowed, shares clamp to half of each 4-word part
        // (2 words per end) so the two ends never overlap and node 1 receives nothing.
        let test = crate::mailloc::testing::TestRegion::with_nodes(16 * 64, 1, 2)
            .with_huge_zone()
            .with_pinned(12 * 64);
        let region = test.region();
        let mut ranges = std::vec::Vec::new();
        region.commit_pinned_for(|node| node == 0, |words| ranges.push(words));
        assert_eq!(ranges, [0..2, 2..4, 4..6, 6..8]);

        // If no node is reported as allowed, fall back to all nodes.
        let mut fallback = std::vec::Vec::new();
        region.commit_pinned_for(|_| false, |words| fallback.push(words));
        assert_eq!(
            fallback,
            [0..1, 3..4, 4..5, 7..8, 8..9, 11..12, 12..13, 15..16]
        );
    }

    /// Makes the kernel refuse to back pages that the calling thread asks it to populate, as it
    /// does when it has no memory for them, for the rest of the thread's life. Returns false where
    /// a thread may not filter its own system calls.
    #[cfg(all(target_os = "linux", target_endian = "little", not(miri)))]
    fn refuse_population() -> bool {
        let load = |at| libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: at,
        };
        let skip_unless = |k, jf| libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf,
            k,
        };
        let answer = |k| libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k,
        };
        // A filter sees the number of the system call in its first word and the low half of the
        // third argument at byte 32. Only madvise(_, _, MADV_POPULATE_WRITE) is answered ENOMEM.
        let mut filter = [
            load(0),
            skip_unless(libc::SYS_madvise as u32, 3),
            load(32),
            skip_unless(libc::MADV_POPULATE_WRITE as u32, 1),
            answer(libc::SECCOMP_RET_ERRNO | libc::ENOMEM as u32),
            answer(libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: the program is valid for both calls, and the kernel copies it.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program,
                ) == 0
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_endian = "little", not(miri)))]
    fn a_region_that_the_system_does_not_back_up_front_is_refused() {
        // The refusal stays with its thread, so a thread of its own keeps it from other tests.
        std::thread::spawn(|| {
            let config = Config::new()
                .capacity(Capacity::Fixed(64 * MIB))
                .commit(Commit::Populate)
                .max_heaps(4);
            // Created while the system still backs pages, which leaves the bin slots to back.
            let mapping = Mapping::new(&config).unwrap();
            if !refuse_population() {
                return;
            }

            // The bin slots of a heap are backed when the heap is first claimed.
            assert!(
                mapping.region().heap().is_none(),
                "a heap was handed out with bin slots that are not backed"
            );

            // The chunks and what describes them are backed when the region is created.
            assert_eq!(Mapping::new(&config).err(), Some(Error::OutOfMemory));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_pass_does_nothing_while_another_holds_the_purge_lock() {
        let test = crate::mailloc::testing::TestRegion::new(4, 1);
        let region = test.region();
        let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
        region.free_chunks(chunk, 1);
        let dirty = |region: &Region<'_>| {
            assert!(region.chunks.claim_at(chunk, 1));
            let dirty = !region.chunks.is_clean(chunk, 1, true);
            region.chunks.free_at(chunk, 1, 0);
            dirty
        };
        region.clock.purging.store(true, Ordering::Release);
        region.purge_pass(u64::MAX);
        assert!(dirty(&region), "a second pass ran next to the first");
        assert!(
            region.clock.aging.load(Ordering::Relaxed),
            "the chunk is still announced"
        );
        region.clock.purging.store(false, Ordering::Release);
        region.purge_pass(u64::MAX);
        assert!(!dirty(&region) || !sys::DISCARD_ZEROES);
        assert!(!region.clock.purging.load(Ordering::Relaxed));
    }

    #[test]
    fn only_a_refusal_for_locked_pages_stops_the_purge_clock() {
        let test = crate::mailloc::testing::TestRegion::new(4, 1);
        let region = test.region();
        let free_one = || {
            let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
            region.free_chunks(chunk, 1);
        };
        free_one();
        sys::NEXT_DISCARD.set(Some(sys::Discard::Busy));
        region.purge_pass(u64::MAX);
        assert!(
            !region.clock.keeps_pages.load(Ordering::Relaxed),
            "a refusal that may pass stopped the clock"
        );
        assert!(
            region.clock.aging.load(Ordering::Relaxed),
            "the chunk that stayed is left for the next pass"
        );
        region.purge_pass(u64::MAX);
        assert!(!region.clock.aging.load(Ordering::Relaxed));
        free_one();
        sys::NEXT_DISCARD.set(Some(sys::Discard::Locked));
        region.purge_pass(u64::MAX);
        assert!(region.clock.keeps_pages.load(Ordering::Relaxed));
        assert!(!region.clock.aging.load(Ordering::Relaxed));
    }

    #[test]
    #[cfg(not(miri))]
    fn regions_are_not_limited_to_32_bit_offsets() {
        // 8 GiB of address space, with 5 GiB of it handed out as one allocation. Only the pages
        // that are touched cost memory.
        let mapping = Mapping::new(&config(8 << 30)).unwrap();
        let heap = mapping.region().heap().unwrap();
        let layout = Layout::from_size_align(5 << 30, 1).unwrap();
        let block = heap.alloc(layout).expect("5 GiB fits in an 8 GiB region");
        let (first, last) = (block.as_ptr(), block.as_ptr().wrapping_add((5 << 30) - 1));
        // SAFETY: both addresses are inside the live block.
        unsafe {
            first.write(1);
            last.write(2);
            assert_eq!((first.read(), last.read()), (1, 2));
            heap.dealloc(block, layout);
        }
        assert_eq!(mapping.region().stats().free, 8 << 30);
    }

    #[test]
    fn eager_commit_modes_produce_a_working_region() {
        for commit in [Commit::Populate, Commit::Lock] {
            match Mapping::new(&config(16 * MIB).commit(commit)) {
                Ok(mapping) => {
                    assert!(
                        mapping
                            .region()
                            .heap()
                            .unwrap()
                            .alloc(Layout::new::<u64>())
                            .is_some()
                    )
                }
                // Pinning memory needs a high enough RLIMIT_MEMLOCK, which CI cannot promise.
                Err(error) => assert_eq!((commit, error), (Commit::Lock, Error::LockFailed)),
            }
        }
    }

    /// Whether every page of the `len` bytes from `ptr` is resident.
    #[cfg(not(miri))]
    fn resident(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let mut pages = std::vec![0_u8; len.div_ceil(page)];
        // SAFETY: the range is mapped, and the vector has a byte for each of its pages.
        let status = unsafe { libc::mincore(ptr.cast(), len, pages.as_mut_ptr().cast()) };
        status == 0 && pages.iter().all(|&page| page & 1 == 1)
    }

    /// Writes old contents into a block of whole chunks, frees it, trims the region and asks for a
    /// zeroed block of the same size, which reuses the same chunks. `before_free` runs on the
    /// block just before it is freed. Returns the block's address and whether the zeroed one read
    /// as zeros.
    #[cfg(not(miri))]
    fn reuse_after_trim(
        region: &Region<'_>,
        before_free: impl FnOnce(NonNull<u8>),
    ) -> (NonNull<u8>, bool) {
        let heap = region.heap().unwrap();
        let layout = Layout::from_size_align(MIB, 16).unwrap();
        let block = heap.alloc(layout).unwrap();
        // SAFETY: the block holds a mebibyte.
        unsafe { block.as_ptr().write_bytes(0xAA, MIB) };
        before_free(block);
        // SAFETY: the block is live with this layout.
        unsafe { heap.dealloc(block, layout) };
        heap.flush();
        region.trim();
        let zeroed = heap.alloc_zeroed(layout).unwrap();
        assert_eq!(zeroed, block, "the zeroed block reuses the same chunks");
        // SAFETY: the block holds a mebibyte.
        let bytes = unsafe { slice::from_raw_parts(zeroed.as_ptr(), MIB) };
        (block, bytes.iter().all(|&byte| byte == 0))
    }

    #[test]
    #[cfg(not(miri))]
    fn memory_the_kernel_will_not_take_back_is_cleared_for_zeroed_requests() {
        let mapping = Mapping::new(&config(16 * MIB)).unwrap();
        let mut locked = true;
        // A program that pins its memory, as mlockall does, keeps the kernel from discarding it.
        let (_, zeroed) = reuse_after_trim(mapping.region(), |block| {
            // SAFETY: the block is inside the reservation.
            locked = unsafe { sys::lock(block, MIB) };
        });
        // Pinning memory needs a high enough RLIMIT_MEMLOCK, which CI cannot promise.
        if locked {
            assert!(
                zeroed,
                "a zeroed block kept the old contents of pinned pages"
            );
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn a_region_backed_up_front_keeps_its_pages() {
        for commit in [Commit::Populate, Commit::Lock] {
            let mapping = match Mapping::new(&config(16 * MIB).commit(commit)) {
                Ok(mapping) => mapping,
                Err(error) => {
                    assert_eq!((commit, error), (Commit::Lock, Error::LockFailed));
                    continue;
                }
            };
            let (block, zeroed) = reuse_after_trim(mapping.region(), |_| {});
            assert!(zeroed, "{commit:?}: a zeroed block kept old contents");
            assert!(
                resident(block.as_ptr(), MIB),
                "{commit:?}: the region gave pages back"
            );
        }
    }

    #[test]
    fn huge_page_advice_is_harmless() {
        let mapping = Mapping::new(&config(16 * MIB).huge_pages(true)).unwrap();
        assert!(
            mapping
                .region()
                .heap()
                .unwrap()
                .alloc(Layout::new::<u64>())
                .is_some()
        );
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::*;
    use crate::mailloc::testing::{TestRegion, forever, model_within};
    use loom::thread;

    #[test]
    fn a_free_racing_a_purge_pass_never_strands_a_dirty_chunk() {
        loom::model(|| {
            // The threads share one region value, because the purge state lives in it.
            let test = TestRegion::new(1, 1);
            let region = test.region();
            // SAFETY: every thread is joined below, before the region goes away.
            let region = unsafe { forever(&region) };
            let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
            let freer = thread::spawn(move || region.free_chunks(chunk, 1));
            let purger = thread::spawn(move || region.purge_pass(u64::MAX));
            freer.join().unwrap();
            purger.join().unwrap();
            // Whatever the pass missed has to be announced, or nothing would ever look again.
            let (waiting, lost) = region.chunks.waiting();
            assert_eq!(lost, 0, "a dirty free chunk fell out of the summary");
            assert!(
                waiting == 0 || region.clock.aging.load(Ordering::Acquire),
                "a free chunk is dirty and nothing is going to purge it"
            );
        });
    }

    /// Whether nothing is left behind: every dirty, free chunk is named in the summary, and if
    /// there is one, the purge clock is running.
    fn nothing_is_stranded(region: &Region<'_>) {
        let (waiting, lost) = region.chunks.waiting();
        assert_eq!(lost, 0, "a dirty free chunk fell out of the summary");
        assert!(
            waiting == 0 || region.clock.aging.load(Ordering::Acquire),
            "a free chunk is dirty and nothing is going to purge it"
        );
    }

    #[test]
    fn a_block_that_cannot_grow_as_a_pass_looks_leaves_its_chunks_to_a_later_pass() {
        model_within(2, || {
            let test = TestRegion::new(128, 1);
            let region = test.region();
            // SAFETY: every thread is joined below, before the region goes away.
            let region = unsafe { forever(&region) };
            // A block in chunk 0 and a dirty and free chunk after it. The block tries to grow
            // into the next bitmap word as another thread takes a chunk there.
            assert_eq!(region.alloc_chunks(1, 1, 0, 0), Some(0));
            assert_eq!(region.alloc_chunks(1, 1, 0, 0), Some(1));
            region.free_chunks(1, 1);
            let purger = thread::spawn(move || region.purge_pass(u64::MAX));
            let other = thread::spawn(move || region.chunks.claim_at(64, 1));
            // A claim that loses has taken the free chunks of the first word and gives them
            // back. A pass that looked meanwhile saw them in use and dropped the word.
            let grown = region.grow_in_place(0, 1, 65);
            purger.join().unwrap();
            assert!(grown ^ other.join().unwrap());
            nothing_is_stranded(region);
        });
    }

    #[test]
    fn a_long_run_that_is_given_back_as_a_pass_looks_leaves_its_chunks_to_a_later_pass() {
        model_within(2, || {
            let test = TestRegion::new(128, 1);
            let region = test.region();
            // SAFETY: every thread is joined below, before the region goes away.
            let region = unsafe { forever(&region) };
            // Chunk 0 is dirty and free. A run of 65 chunks has one place, which a claim of
            // chunk 64 takes from it after it has claimed the first word.
            assert_eq!(region.alloc_chunks(1, 1, 0, 0), Some(0));
            region.free_chunks(0, 1);
            let purger = thread::spawn(move || region.purge_pass(u64::MAX));
            let other = thread::spawn(move || region.chunks.claim_at(64, 1));
            let run = region.alloc_chunks(65, 1, 0, 0);
            purger.join().unwrap();
            assert!(run.is_some() ^ other.join().unwrap());
            nothing_is_stranded(region);
        });
    }

    #[test]
    fn a_claim_is_never_refused_because_a_pass_holds_the_only_free_chunk() {
        loom::model(|| {
            let test = TestRegion::new(1, 1);
            let region = test.region();
            // SAFETY: every thread is joined below, before the region goes away.
            let region = unsafe { forever(&region) };
            let chunk = region.alloc_chunks(1, 1, 0, 0).unwrap();
            region.free_chunks(chunk, 1);
            let purger = thread::spawn(move || region.purge_pass(u64::MAX));
            assert_eq!(
                region.alloc_chunks(1, 1, 0, 0),
                Some(chunk),
                "the region looked full while a pass held its chunk"
            );
            purger.join().unwrap();
        });
    }

    #[test]
    fn a_fork_copies_no_region_with_a_purge_pass_in_it() {
        loom::model(|| {
            let forks = Forks::new();
            let test = TestRegion::new(1, 1);
            let region = test.region();
            // SAFETY: every thread is joined below, before the region and the forks go away.
            let (region, forks) = unsafe { (forever(&region), &*ptr::from_ref(&forks)) };
            // What an allocator's pointer to its region is to the threads that use it.
            let published = loom::sync::Arc::new(AtomicBool::new(false));
            let publisher = {
                let published = published.clone();
                thread::spawn(move || {
                    // SAFETY: nobody knows the region yet, and it and the forks outlive the
                    // threads.
                    unsafe {
                        forks.publish(ptr::from_ref(region).cast_mut(), || {
                            published.store(true, Ordering::Release);
                        });
                    }
                })
            };
            let purger = thread::spawn(move || {
                if published.load(Ordering::Acquire) {
                    region.purge_pass(u64::MAX);
                }
            });
            // This thread forks. The assertion stands where the process is copied.
            forks.before();
            let (paused, held) = (forks.paused(region), region.purging_is_held());
            assert_eq!(
                paused, held,
                "the fork holds the purge lock of a region it did not find, or a pass does"
            );
            forks.after();
            publisher.join().unwrap();
            purger.join().unwrap();
            assert!(!region.purging_is_held());
        });
    }
}
