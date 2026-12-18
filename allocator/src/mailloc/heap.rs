//! Per-thread heaps, which hold the allocation fast path and everything behind it.
//!
//! A [`Heap`] is one thread's private view of the region. It owns a set of slabs grouped by size
//! class, and it serves most requests from a bin, which is a small stack of free block pointers
//! kept per class. Allocating pops the bin and freeing pushes onto it, with no atomic operations,
//! so a block that was just freed is the next one handed out while it is still in the cache.
//!
//! ```text
//!   size class   bin (a stack of pointers)        active slabs (have room)
//!   +-------+    +-----+-----+-----+-----+        +------+    +------+
//!   | 16 B  |--> | ptr | ptr | ptr |     |        | slab |--->| slab |
//!   +-------+    +-----+-----+-----+-----+        +------+    +------+
//!   | 32 B  |     ^ pop and push here               ^ refills take blocks here
//!   +-------+
//!   | ...   |
//!   +-------+
//! ```
//!
//! The bins are the thread caches of jemalloc and the per-CPU arrays of TCMalloc. Keeping
//! pointers in an array, instead of a list threaded through the free blocks, means that handing
//! out a block never reads the memory of the block before it, and that a free never writes into a
//! block whose cache line another core holds.
//!
//! # Allocating
//!
//! 1. Pop the bin of the class. This is the whole fast path.
//! 2. If it is empty, read the inbox, where other heaps send blocks of this heap's slabs.
//! 3. Otherwise refill the bin to half its capacity from the front active slab, taking returned
//!    blocks first and then fresh ones from the slab's frontier. A slab that runs out leaves the
//!    active list until a block comes back, and a class with no active slab takes a fresh one from
//!    the chunk allocator.
//!
//! # Freeing
//!
//! The size class comes from the layout the caller passes, so no header is read. Whether the
//! block's slab belongs to this heap comes from the chunk map, one load from a dense array.
//!
//! ```text
//!                     +- own slab, or a small block that owns its cache lines -> push on the bin
//!   free(ptr, layout) |
//!                     +- another heap's slab -> append to the outbox for that heap
//!                                                  |
//!                                                  +-> a full outbox becomes a message in the
//!                                                      owner's inbox, one compare-and-swap
//! ```
//!
//! A heap may keep a block of another heap's slab in its own bin and hand it out again, as
//! jemalloc and TCMalloc do, but only for classes of at most 256 bytes whose blocks never share a
//! cache line with other blocks, and for messages. Otherwise the reusing thread would write next to
//! a block that the owner still uses, which is the false sharing that Hoard's rule of returning
//! blocks to their owner prevents, or pull across many lines that the owner still holds. Blocks of
//! the other classes always go home.
//!
//! A bin that fills up moves its oldest blocks into a spilled batch, an array of pointers that the
//! next refill of the class copies back, so that a burst of frees bigger than the bin costs a copy
//! of pointers each way. Batches that no refill wants go back to their slabs at the heap's next
//! maintenance step, and when the heap has spilled as much as it may, a full bin gives its oldest
//! half back at once: blocks of this heap's slabs go to the slab, and the others to their owners.
//!
//! # Messages
//!
//! Blocks travel home in messages, which is how snmalloc returns remote frees. A message here is
//! a 512-byte block of the sender's own that holds up to 62 pointers, so the sender never writes
//! into the blocks it sends and the owner never walks them to find the next one. A single block is
//! sent as itself, with a tag in its link. Each heap keeps a few outboxes, picked by the id of the
//! destination heap, and posts one when it fills, holds 64 KiB of blocks, or must make room for
//! another destination.
//!
//! The inbox of a heap is a stack that any thread pushes onto with one compare-and-swap and that
//! only the owner empties, with one swap. Nothing is ever popped by anyone else, so the stack
//! cannot suffer the ABA problem.
//!
//! # Heap lifetime
//!
//! A heap is a claimable object and not a property of a thread. When a thread exits, its heap
//! empties its bins and outboxes and is released with all its slabs intact, and the next thread to
//! start picks it up. Messages that arrive in between are read by a thread that sends one, which
//! borrows the heap for a moment.

use crate::mailloc::{
    cache::CacheLine,
    chunks::{CHUNK_SHIFT, WORD},
    region::{Entry, HUGE_PAGE_CHUNKS, Region},
    size_class::{CLASSES, Class, MAX_SMALL, Request, STEP, TABLE_MAX, TABLE_STEPS, classify},
    slab::{Block, Contiguous, List, Owned, Slab},
    sync::{AtomicPtr, AtomicU64, Ordering},
    sys::{KeepErrno, keeping_errno},
};
use core::{alloc::Layout, cell::Cell, fmt, marker::PhantomData, ptr, ptr::NonNull};

#[cfg(all(test, not(feature = "loom")))]
std::thread_local! {
    static CONTIGUOUS_TAKEN: Cell<usize> = const { Cell::new(0) };
}

/// The tag on an inbox link that marks a node as a single block and not a message.
const SINGLE: usize = 0b1;

/// The tag on the head of an inbox that is the claim on the heap: set while a thread holds it.
/// See [`HeapData::post`].
const HELD: usize = 0b10;

/// The size of a message, which is the block size of one class.
const MESSAGE_BYTES: usize = 512;

/// How many block pointers fit in a message after its link and its count.
const MESSAGE_BLOCKS: usize = MESSAGE_BYTES / size_of::<usize>() - 2;

/// The class that messages are allocated from.
const MESSAGE_CLASS: Class = Class::for_size(MESSAGE_BYTES);

/// How many outboxes a heap keeps. A remote free goes to the one picked by the destination heap's
/// id, so this many destinations can each fill a message without displacing each other.
const OUTBOXES: usize = 32;

/// The size of a spilled batch, which is the block size of one class.
const BATCH_BYTES: usize = 4096;

/// How many block pointers fit in a batch after its link and its count.
const BATCH_BLOCKS: usize = BATCH_BYTES / size_of::<usize>() - 2;

/// The class that batches are allocated from. Its own bin never spills, so that spilling never
/// needs a batch to make room for a batch.
const BATCH_CLASS: Class = Class::for_size(BATCH_BYTES);

/// How many bytes of blocks a heap may keep in spilled batches. Spilled blocks are blocks that the
/// program used a moment ago, so they add nothing to the peak, but they keep their slabs from going
/// back until a refill takes them or a maintenance step returns them. A budget of 1 MiB gave
/// sh8bench all the speed of 8 MiB, and many threads that each spill hold correspondingly less.
const SPILL_BUDGET: usize = 1 << 20;

/// An outbox is posted once it holds this many bytes of blocks, so that big blocks are not held
/// back for long. A single block this large is sent on its own at once.
const OUTBOX_BYTES: usize = 64 << 10;

/// How many refills pass between maintenance steps, which post the outboxes so that no block waits
/// in one for long, and shrink bins that have not missed since the last step.
const MAINTENANCE_INTERVAL: u32 = 64;

/// How many bytes of bin capacity a heap may add to the initial capacities of its bins.
const GROWTH_BUDGET: usize = 2 << 20;

/// How many freed huge blocks a heap keeps for reuse.
const HUGE_CACHE: usize = 4;

/// The largest huge block a heap keeps, and the most it keeps in all.
const HUGE_CACHE_BLOCK: usize = 8 << 20;
const HUGE_CACHE_BYTES: usize = 16 << 20;

/// Counts a slow-path event of the heap when metrics are compiled in.
macro_rules! count {
    ($heap:expr, $event:ident, $n:expr) => {
        #[cfg(feature = "mailloc-metrics")]
        $heap
            .private
            .events
            .add(crate::mailloc::metrics::Event::$event, $n as u64);
    };
}

/// The smallest block for which a zeroed request asks whether the memory is fresh. Clearing a
/// smaller block costs less than the slab lookup that would find out. Only a request that misses
/// its bin asks, since a block from a bin was used and is cleared whatever its size. A heap
/// compares this with the block size of the request's class, and `calloc` with the bytes asked
/// for.
pub(crate) const ZERO_CHECK_MIN: usize = 1024;

/// Whether a heap may keep and reuse blocks of `class` that another heap owns. See
/// [`Class::reusable_anywhere`]. Messages qualify too, whatever their size: the heap that reads
/// one has its lines in its cache already, and reuses it for messages of its own.
const fn reusable_anywhere(class: Class) -> bool {
    class.reusable_anywhere() || class.index() == MESSAGE_CLASS.index()
}

// The fast free sends a huge block whose entry it reads as one of the smallest class to
// `HeapData::send` only because blocks of that class go home. See `Entry::huge`.
const _: () = assert!(!reusable_anywhere(Class::from_index(0)));

/// How many blocks a bin that may hold blocks of other heaps gives back at a time when it
/// overflows, from a buffer on the stack.
const FLUSH_BATCH: usize = 512;

/// The size of a bin, which [`Entry`] uses to keep the offset of a class's bin.
pub(crate) const BIN_SIZE: usize = size_of::<Bin>();

/// For every size up to [`TABLE_MAX`], in steps of [`STEP`], the byte offset of the bin of its
/// class in a heap's array of bins. The allocation fast path finds its bin with one load, where
/// working out the class and then the bin would take longer.
const BIN_OFFSETS: [u16; TABLE_STEPS] = {
    let mut offsets = [0; TABLE_STEPS];
    let mut step = 0;
    while step < offsets.len() {
        offsets[step] = (Class::for_size(step * STEP).index() * size_of::<Bin>()) as u16;
        step += 1;
    }
    offsets
};

/// How many chunks of filled slabs a heap holds before its chunks come from the zone of
/// transparent huge pages, 1 MiB. See [`Region::part`]. Below it are the threads that use a
/// little memory each, whose huge pages would be mostly empty.
const HUGE_ZONE_CHUNKS: usize = 16;

/// Whether a whole-chunk request of `size` bytes rounded to `chunks` chunks is dense enough to
/// prefer the huge-page zone: at least one huge page (leaving at most 1/32 unused), or filling at
/// least seven eighths of its rounded chunks.
#[inline(always)]
const fn is_dense(size: usize, chunks: usize) -> bool {
    chunks >= HUGE_PAGE_CHUNKS || size * 8 >= (chunks << CHUNK_SHIFT) * 7
}

/// The last miss of a bin was a refill of an empty bin.
const UNDERFLOW: u8 = 0b01;

/// The last miss of a bin was a free into a full bin.
const OVERFLOW: u8 = 0b10;

/// The bin has missed since the last maintenance step.
const MISSED: u8 = 0b100;

/// The bin ran dry in this maintenance interval or the one before, so the heap allocates from the
/// class and a spilled batch has a refill to wait for. A heap that only frees a class never spills
/// it, and gives the blocks back at once.
const REFILLED: u8 = 0b1000;

/// Blocks on their way to the heap that owns their slabs.
///
/// A message is an ordinary block of [`MESSAGE_CLASS`] from the sender's heap. Its first word is
/// the inbox link, as for a single block, so both kinds of node share the link's place.
#[repr(C)]
struct Message {
    next: *mut Block,
    count: u32,
    /// The class of every block in the message, or [`MIXED`]. The owner files the blocks of a
    /// message of one class into its bin with one copy, without looking each block up.
    class: u32,
    blocks: [*mut Block; MESSAGE_BLOCKS],
}

/// The class of a message whose blocks are of more than one class.
const MIXED: u32 = u32::MAX;

const _: () = assert!(size_of::<Message>() == MESSAGE_BYTES);
const _: () = assert!(MESSAGE_CLASS.block_size() == MESSAGE_BYTES);

/// Blocks that overflowed a bin, kept for the next refill of their class.
///
/// A batch is an ordinary block of [`BATCH_CLASS`] from the heap's own slabs, and the batches of a
/// class form a stack, newest first, through `next`. `blocks` holds the blocks in the order they
/// sat in the bin, newest first.
#[repr(C)]
struct Batch {
    next: *mut Self,
    count: usize,
    blocks: [*mut Block; BATCH_BLOCKS],
}

const _: () = assert!(size_of::<Batch>() == BATCH_BYTES);
const _: () = assert!(BATCH_CLASS.block_size() == BATCH_BYTES);

/// A stack of free block pointers for one class. See the [module documentation](self).
///
/// The stack lives in the heap's slot array and grows down. It is empty when `top` is at the end of
/// its range and full when it is at the start. Both ends fit in 16 bits of address, because a bin
/// is at most 16 KiB long, so the checks compare the low bits of `top` only and the bin fits in one
/// load of 16 bytes. The alignment keeps that load inside one cache line.
#[repr(align(16))]
struct Bin {
    top: Cell<*mut *mut Block>,
    empty: Cell<u16>,
    full: Cell<u16>,
    /// How many blocks the bin may hold now, between the class's initial and largest capacity.
    capacity: Cell<u16>,
    /// The kind of the last miss and whether the bin missed since the last maintenance step.
    misses: Cell<u8>,
    /// Whether this bin may hold blocks of other heaps' slabs.
    anywhere: Cell<bool>,
    /// Blocks of the class this heap has handed out and freed, on the bin's line.
    #[cfg(feature = "mailloc-metrics")]
    allocs: crate::mailloc::metrics::Counter,
    #[cfg(feature = "mailloc-metrics")]
    frees: crate::mailloc::metrics::Counter,
}

/// Blocks of other heaps' slabs that this heap has freed and not posted yet, all for one heap.
struct Outbox {
    dest: Cell<u32>,
    /// The message being filled, or null. It stays after a post that sent its one block alone.
    message: Cell<*mut Message>,
    bytes: Cell<u32>,
}

/// A huge block that this heap freed and keeps, still claimed in the chunk bitmap, for the next
/// request of the same size. An empty entry has no chunks.
#[derive(Clone, Copy)]
struct Kept {
    first: usize,
    chunks: usize,
    /// Whether it was reused since the last maintenance step.
    reused: bool,
    /// Whether this block is smaller than a huge page and touches a huge-page zone, so sparse
    /// requests skip it on a cache lookup.
    huge_zone: bool,
}

const _: () = assert!(size_of::<Kept>() == 3 * size_of::<usize>());

impl Kept {
    const NONE: Self = Self {
        first: 0,
        chunks: 0,
        reused: false,
        huge_zone: false,
    };
}

/// The active slab list of a size class, tracked from both ends, and the rest of what the heap
/// keeps per class. A slab with no free block is on no list.
struct Lists {
    active: Cell<*const Slab>,
    active_last: Cell<*const Slab>,
    /// How many of the class's slabs that the heap holds have been filled once.
    filled: Cell<u32>,
    /// The batches that overflows of the class's bin spilled, newest first.
    spill: Cell<*mut Batch>,
    /// Whether a refill took a spilled batch since the last maintenance step.
    unspilled: Cell<bool>,
    /// How many slabs of the class the heap holds.
    #[cfg(feature = "mailloc-metrics")]
    slabs: crate::mailloc::metrics::Counter,
}

/// What other threads touch in a heap slot, kept on a line of its own.
struct Shared {
    _line: [CacheLine; 0],
    /// Single blocks and messages sent to this heap, as a push-only stack, with the claim on
    /// the slot in its [`HELD`] bit. The two are one word so that a sender learns from its
    /// push whether a thread holds the heap. See [`HeapData::post`].
    inbox: AtomicPtr<Block>,
}

/// What only the claimant touches in a heap slot. The fields the fast paths read come first.
#[repr(C)]
struct Private {
    _line: [CacheLine; 0],
    id: Cell<u32>,
    refills: Cell<u32>,
    /// Set while the inbox is being read, so that nothing reads it again from inside.
    draining: Cell<bool>,
    /// How many bytes of capacity the bins have grown by, against [`GROWTH_BUDGET`].
    grown: Cell<usize>,
    /// How many bytes of blocks the spilled batches of all classes hold, against
    /// [`SPILL_BUDGET`].
    spilled: Cell<usize>,
    /// The start of the managed memory and the chunk map of the region this slot was claimed from,
    /// so that the fast paths reach them without loading the region. They are set at every claim
    /// and valid while the claim lasts.
    base: Cell<*mut u8>,
    /// The length of the managed memory in bytes, so that a free without a layout can tell a block
    /// of the region from any other pointer.
    span: Cell<usize>,
    map: Cell<*const AtomicU64>,
    region: Cell<*const Region<'static>>,
    /// The NUMA node whose part of the region this heap takes its chunks from, and the bitmap word
    /// where single-chunk searches start.
    node: Cell<usize>,
    cursor: Cell<usize>,
    /// How many chunks this heap's slabs that have been filled once take up, which decides whether
    /// its chunks come from the zone of transparent huge pages. A slab that was never filled may
    /// have most of its pages untouched, so counting it would move heaps that are small in memory.
    held: Cell<usize>,
    /// How many chunks this heap has handed out in blocks of whole chunks, less those it has taken
    /// back by freeing or shrinking such blocks, and never below zero. A block counts where it is
    /// allocated and comes off where it is freed, so the count is exact only for a heap that frees
    /// what it allocates. It starts at zero when a thread claims the slot to keep, and a spare heap
    /// keeps it across borrows. It counts towards the size of the heap as `held` does.
    runs: Cell<usize>,
    /// Whether the heap counted as big the last time it was asked. See [`HeapData::is_big`].
    big: Cell<bool>,
    bins: [Bin; CLASSES],
    /// This heap's bin slots in the region, set at every claim.
    slots: Cell<*mut *mut Block>,
    outboxes: [Outbox; OUTBOXES],
    kept: [Cell<Kept>; HUGE_CACHE],
    classes: [Lists; CLASSES],
    #[cfg(feature = "mailloc-metrics")]
    events: crate::mailloc::metrics::HeapEvents,
}

/// What became of an attempt to take a heap slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    /// The slot is the caller's.
    Won,
    /// Another thread holds the slot.
    Held,
    /// The slot was free, but it was never used and the operating system refused the memory for
    /// its bins. It is free again.
    Refused,
}

/// The state of one heap slot in a region.
///
/// Everything but the inbox, which holds the claim, belongs to whichever thread has claimed the
/// slot. An all-zero value is a valid, unclaimed, empty heap.
///
/// `private` comes first, so the fields that the fast paths read sit at the smallest offsets
/// from the heap pointer, whatever the sizes of the two parts. Left to choose, the compiler may
/// put `shared` first, which moves every one of them a cache line further. Each part starts a
/// line of its own in either order.
#[repr(C)]
pub(crate) struct HeapData {
    private: Private,
    shared: Shared,
}

impl fmt::Debug for HeapData {
    /// Formats only what other threads may read. The rest belongs to the claimant.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeapData")
            .field("claimed", &self.is_claimed())
            .field("inbox", &self.shared.inbox)
            .finish_non_exhaustive()
    }
}

// SAFETY: the owner-only fields are used only by the thread that holds the claim, and the claim
// is acquired and released with the ordering needed to hand them from one thread to the next.
unsafe impl Sync for HeapData {}

impl HeapData {
    #[cfg(any(test, feature = "fuzz"))]
    #[allow(
        clippy::missing_const_for_fn,
        reason = "loom atomics have no const constructors"
    )]
    pub(crate) fn new() -> Self {
        Self {
            shared: Shared {
                _line: [],
                inbox: AtomicPtr::new(ptr::null_mut()),
            },
            private: Private {
                _line: [],
                id: Cell::new(0),
                refills: Cell::new(0),
                draining: Cell::new(false),
                grown: Cell::new(0),
                spilled: Cell::new(0),
                base: Cell::new(ptr::null_mut()),
                span: Cell::new(0),
                map: Cell::new(ptr::null()),
                region: Cell::new(ptr::null()),
                node: Cell::new(0),
                cursor: Cell::new(0),
                held: Cell::new(0),
                runs: Cell::new(0),
                big: Cell::new(false),
                bins: [const {
                    Bin {
                        top: Cell::new(ptr::null_mut()),
                        empty: Cell::new(0),
                        full: Cell::new(0),
                        capacity: Cell::new(0),
                        misses: Cell::new(0),
                        anywhere: Cell::new(false),
                        #[cfg(feature = "mailloc-metrics")]
                        allocs: crate::mailloc::metrics::Counter::new(),
                        #[cfg(feature = "mailloc-metrics")]
                        frees: crate::mailloc::metrics::Counter::new(),
                    }
                }; CLASSES],
                slots: Cell::new(ptr::null_mut()),
                outboxes: [const {
                    Outbox {
                        dest: Cell::new(0),
                        message: Cell::new(ptr::null_mut()),
                        bytes: Cell::new(0),
                    }
                }; OUTBOXES],
                kept: [const { Cell::new(Kept::NONE) }; HUGE_CACHE],
                classes: [const {
                    Lists {
                        active: Cell::new(ptr::null()),
                        active_last: Cell::new(ptr::null()),
                        filled: Cell::new(0),
                        spill: Cell::new(ptr::null_mut()),
                        unspilled: Cell::new(false),
                        #[cfg(feature = "mailloc-metrics")]
                        slabs: crate::mailloc::metrics::Counter::new(),
                    }
                }; CLASSES],
                #[cfg(feature = "mailloc-metrics")]
                events: crate::mailloc::metrics::HeapEvents::new(),
            },
        }
    }

    /// The allocations, frees and slabs this heap slot has counted for `class`.
    #[cfg(feature = "mailloc-metrics")]
    pub(crate) fn class_counts(&self, class: Class) -> (u64, u64, u64) {
        let bin = self.bin(class);
        (
            bin.allocs.get(),
            bin.frees.get(),
            self.lists(class).slabs.get(),
        )
    }

    /// The slow-path counts of this heap slot.
    #[cfg(feature = "mailloc-metrics")]
    pub(crate) const fn events(&self) -> &crate::mailloc::metrics::HeapEvents {
        &self.private.events
    }

    /// Tries to claim this slot as heap number `id` of the region, for a thread to keep.
    pub(crate) fn claim(&self, id: u32, region: &Region<'_>) -> Claim {
        if !self.try_take() {
            return Claim::Held;
        }
        self.adopt_or_release(id, region)
    }

    /// Tries to take this slot, as heap number `id` of the region, for as long as one operation
    /// takes. Unlike [`claim`](Self::claim), it keeps whatever the heap held when it was last
    /// released, which is what spare heaps want. Only the first taker sets it up, and only if
    /// `fresh`: otherwise a slot that was never used is refused without asking for its memory.
    #[cfg(any(test, not(feature = "loom")))]
    pub(crate) fn borrow(&self, id: u32, region: &Region<'_>, fresh: bool) -> Claim {
        if !self.try_take() {
            return Claim::Held;
        }
        if !self.private.region.get().is_null() {
            Claim::Won
        } else if fresh {
            self.adopt_or_release(id, region)
        } else {
            self.release_claim();
            Claim::Refused
        }
    }

    /// Tries to take this slot for one operation if a thread has ever used it, and returns
    /// whether it did. A slot that was never set up holds nothing, and is left alone.
    pub(crate) fn borrow_used(&self) -> bool {
        if !self.try_take() {
            return false;
        }
        let used = !self.private.region.get().is_null();
        if !used {
            self.release_claim();
        }
        used
    }

    /// Takes the slot if no one holds it, by setting the claim on its inbox.
    fn try_take(&self) -> bool {
        let inbox = &self.shared.inbox;
        let mut head = inbox.load(Ordering::Relaxed);
        loop {
            if head.addr() & HELD != 0 {
                return false;
            }
            let held = head.map_addr(|addr| addr | HELD);
            match inbox.compare_exchange_weak(head, held, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(actual) => head = actual,
            }
        }
    }

    /// Sets up a slot that was just taken as heap number `id` of the region, or gives it up
    /// again if the operating system refuses the memory for its bins.
    fn adopt_or_release(&self, id: u32, region: &Region<'_>) -> Claim {
        if self.adopt(id, region) {
            Claim::Won
        } else {
            self.release_claim();
            Claim::Refused
        }
    }

    /// Sets up a slot that was just taken as heap number `id` of the region. Returns false, and
    /// changes nothing, if the slot was never used and its bin slots cannot be made ready.
    fn adopt(&self, id: u32, region: &Region<'_>) -> bool {
        let private = &self.private;
        let slots = region.bin_slots(id);
        // The bin slots of a slot that was used before are ready, and its bins point at them.
        if private.slots.get() != slots && !region.back_bins(id) {
            return false;
        }
        private.id.set(id);
        private.region.set(ptr::from_ref(region).cast());
        private.base.set(region.chunk_ptr(0));
        private.span.set(region.span());
        private.map.set(region.map_ptr());
        private.slots.set(slots);
        // The blocks of whole chunks that the slot's last thread handed out are not this thread's.
        private.runs.set(0);
        self.settle_on(region, region.current_node());
        self.init_bins();
        true
    }

    /// Makes the heap take its chunks from the part of the region of NUMA node `node`.
    fn settle_on(&self, region: &Region<'_>, node: usize) {
        self.private.node.set(node);
        let home = region.home(self.slab_part(region, Class::from_index(0)));
        if !home.contains(&self.private.cursor.get()) {
            self.private.cursor.set(home.start);
        }
    }

    /// Whether the heap holds enough memory that its chunks come from the zone of transparent huge
    /// pages. See [`HUGE_ZONE_CHUNKS`]. A heap that became big stays big until it holds less than
    /// a quarter of that, so that a heap whose size swings around the threshold does not leave
    /// its new slabs on small pages half of the time.
    fn is_big(&self) -> bool {
        let size = self.private.held.get() + self.private.runs.get();
        let low = if self.private.big.get() {
            HUGE_ZONE_CHUNKS / 4
        } else {
            HUGE_ZONE_CHUNKS
        };
        let big = size >= low;
        self.private.big.set(big);
        big
    }

    /// The part of the region the next slab of `class` comes from. See [`Region::part`].
    ///
    /// Slabs of a big heap go to the zone of transparent huge pages when they will be dense. A
    /// single-chunk slab fills quickly and packs next to others. A slab of several chunks holds
    /// few blocks and may stay mostly untouched, where a huge page fault would back all of it, so
    /// it goes there only once the heap holds a slab of its class that it has filled. In a big
    /// process, see [`Region::is_big`], the slabs of a class that the heap fills go there too.
    fn slab_part(&self, region: &Region<'_>, class: Class) -> usize {
        let filled = self.lists(class).filled.get() > 0;
        let dense = class.slab_chunks() == 1 || filled;
        // In a big process, a class whose slabs this heap fills is dense whatever the heap's size,
        // so its next slabs take huge pages too. Many threads that each fill slabs of a few classes
        // would otherwise fault every page of those slabs in one by one.
        let huge = dense && (self.is_big() || (filled && region.is_big()));
        region.part(self.private.node.get(), huge)
    }

    /// Points every bin at its range of the slot array, empty and at its initial capacity. A slot
    /// that was claimed before has empty bins at the same place.
    fn init_bins(&self) {
        for (index, bin) in self.private.bins.iter().enumerate() {
            let class = Class::from_index(index);
            let end = self.bin_end(class);
            if bin.top.get().is_null() {
                bin.top.set(end);
            }
            debug_assert_eq!(bin.top.get(), end, "a released heap left blocks in a bin");
            bin.empty.set(end.addr() as u16);
            bin.misses.set(0);
            bin.anywhere.set(reusable_anywhere(class));
            self.set_capacity(class, class.bin_initial());
        }
        self.private.grown.set(0);
    }

    /// The end of the bin of `class` in the slot array, past its last slot.
    const fn bin_end(&self, class: Class) -> *mut *mut Block {
        self.slots()
            .wrapping_add(class.bin_start() + class.bin_max())
    }

    /// Sets how many blocks the bin of `class` may hold. It must hold no more than that already.
    fn set_capacity(&self, class: Class, capacity: usize) {
        let bin = self.bin(class);
        // A bin that held more than its capacity would let pushes run past its start.
        assert!(self.bin_len(class) <= capacity && capacity <= class.bin_max());
        bin.capacity.set(capacity as u16);
        bin.full
            .set(self.bin_end(class).wrapping_sub(capacity).addr() as u16);
    }

    /// Records that the bin of `class` missed in the way `kind` says, and grows it if the class
    /// alternates between running dry and overflowing, which is how TCMalloc sizes its per-CPU
    /// caches. Returns whether the bin grew.
    fn note_miss(&self, class: Class, kind: u8) -> bool {
        let bin = self.bin(class);
        let last = bin.misses.get() & (UNDERFLOW | OVERFLOW);
        let refilled = if kind == UNDERFLOW {
            REFILLED
        } else {
            bin.misses.get() & REFILLED
        };
        bin.misses.set(kind | MISSED | refilled);
        let capacity = usize::from(bin.capacity.get());
        if last == 0 || last == kind || capacity == class.bin_max() {
            return false;
        }
        let grown = (capacity * 2).min(class.bin_max());
        let bytes = (grown - capacity) * class.block_size();
        if self.private.grown.get() + bytes > GROWTH_BUDGET {
            return false;
        }
        self.private.grown.set(self.private.grown.get() + bytes);
        self.set_capacity(class, grown);
        count!(self, BinsGrown, 1);
        true
    }

    /// The first of this heap's bin slots, with provenance over all of them. They live in the
    /// region and not in the heap slot, so that the heap slot stays small.
    const fn slots(&self) -> *mut *mut Block {
        self.private.slots.get()
    }

    /// Hands over everything this heap holds that belongs to others and gives the slot up for
    /// another thread to claim.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, which [`Region::heap`] handed out.
    pub(crate) unsafe fn give_up(&self) {
        // SAFETY: the claim was made on this region.
        let region = unsafe { self.region() };
        // SAFETY: forwarded.
        unsafe { self.empty_caches(region) };
        let mail = self.release_claim();
        region.vacate();
        if mail {
            region.rescue(self);
        }
    }

    /// Gives the slot up for another thread to claim, and returns whether mail was waiting in
    /// its inbox at that moment. The caller then has to see to that mail, with
    /// [`Region::rescue`], because no later sender will: see [`post`](Self::post).
    pub(crate) fn release_claim(&self) -> bool {
        let inbox = &self.shared.inbox;
        let mut head = inbox.load(Ordering::Relaxed);
        loop {
            let free = head.map_addr(|addr| addr & !HELD);
            match inbox.compare_exchange_weak(head, free, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return !free.is_null(),
                Err(actual) => head = actual,
            }
        }
    }

    pub(crate) fn is_claimed(&self) -> bool {
        self.shared.inbox.load(Ordering::Relaxed).addr() & HELD != 0
    }

    /// Whether anything waits in the inbox.
    pub(crate) fn has_mail(&self) -> bool {
        self.shared.inbox.load(Ordering::Relaxed).addr() & !HELD != 0
    }

    /// Sends this heap one block of its own slabs, from any thread, and returns whether a
    /// thread held the heap, as [`post`](Self::post) does.
    ///
    /// # Safety
    ///
    /// `block` must be an in-use block of a slab owned by this heap, which the caller gives up.
    #[must_use]
    pub(crate) unsafe fn post_block(&self, block: *mut Block) -> bool {
        // SAFETY: forwarded.
        unsafe { self.post(block.map_addr(|addr| addr | SINGLE), block) }
    }

    /// Pushes an inbox node, whose untagged address is `raw`, onto this heap's inbox, and returns
    /// whether a thread held the heap at that moment.
    ///
    /// Mail waits for the thread that holds the heap to read it. A heap whose thread has exited,
    /// or a spare heap that nobody is borrowing, has no such thread, and the blocks in its inbox
    /// would keep their slabs in use until some thread claimed the slot. So that mail always
    /// has someone who answers for it, the claim on the heap is a bit of the inbox's head. The
    /// claim and the mail are one atomic word, and every change to either is a compare-and-swap
    /// on it, so they happen in one order:
    ///
    /// - A sender that swapped its node in over a head without the claim posted to a heap that
    ///   nobody held, and reads the mail for it. See [`Region::rescue`].
    /// - A sender that saw the claim posted before the holder let go. The holder either reads
    ///   the mail, or finds it in the word it swaps to give the claim up, and reads it then.
    ///
    /// # Safety
    ///
    /// `raw` must be a block that the caller owns and gives up, whose first word may be
    /// overwritten.
    #[must_use]
    unsafe fn post(&self, node: *mut Block, raw: *mut Block) -> bool {
        let inbox = &self.shared.inbox;
        let mut head = inbox.load(Ordering::Relaxed);
        loop {
            let held = head.addr() & HELD;
            // SAFETY: the node is ours until the compare-and-swap publishes it.
            unsafe { (*raw).next = head.map_addr(|addr| addr & !HELD) };
            let marked = node.map_addr(|addr| addr | held);
            match inbox.compare_exchange_weak(head, marked, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return held != 0,
                Err(actual) => head = actual,
            }
        }
    }

    const fn lists(&self, class: Class) -> &Lists {
        &self.private.classes[class.index()]
    }

    /// The region this slot is claimed from.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    #[inline(always)]
    const unsafe fn region(&self) -> &Region<'_> {
        // SAFETY: the claim was made on this region, which outlives every claim on its slots.
        unsafe { &*self.private.region.get() }
    }

    /// The chunk map entry of the chunk that holds `ptr`.
    #[inline(always)]
    fn entry_of(&self, ptr: *const u8) -> Entry {
        let index = (ptr.addr() - self.private.base.get().addr()) >> CHUNK_SHIFT;
        // SAFETY: the block lies in the region, which has an entry for every chunk.
        Entry(unsafe { &*self.private.map.get().add(index) }.load(Ordering::Relaxed))
    }

    /// The bin of `class`. Classes are always in range, so the fast paths skip the bounds check.
    #[inline(always)]
    fn bin(&self, class: Class) -> &Bin {
        debug_assert!(class.index() < CLASSES);
        // SAFETY: every class index is below `CLASSES`, the length of the array.
        unsafe { self.private.bins.get_unchecked(class.index()) }
    }

    /// The chunk map gives the bin offset directly, even for a block from another heap.
    #[inline(always)]
    const fn bin_for_entry(&self, entry: Entry) -> &Bin {
        // SAFETY: a slab entry records the byte offset of its class's bin. A huge
        // entry has offset zero, which selects the first bin.
        unsafe { &*self.private.bins.as_ptr().byte_add(entry.bin_offset()) }
    }

    /// Pops a block off the bin of `class`.
    #[inline(always)]
    fn pop(&self, class: Class) -> Option<*mut Block> {
        Self::pop_from(self.bin(class))
    }

    /// Pops a block off `bin`.
    #[inline(always)]
    fn pop_from(bin: &Bin) -> Option<*mut Block> {
        let top = bin.top.get();
        if top.addr() as u16 == bin.empty.get() {
            return None;
        }
        bin.top.set(top.wrapping_add(1));
        #[cfg(feature = "mailloc-metrics")]
        bin.allocs.add(1);
        // SAFETY: slots between the top and the end of a bin hold blocks, which are never null.
        // Saying so lets callers that turn the block into a nullable pointer skip a check.
        unsafe {
            let block = *top;
            core::hint::assert_unchecked(!block.is_null());
            Some(block)
        }
    }

    /// Pushes a block onto the bin of `class`, or returns false if the bin is full.
    #[inline(always)]
    fn push(&self, class: Class, block: *mut Block) -> bool {
        Self::push_to(self.bin(class), block)
    }

    /// Pushes a block onto `bin`, or returns false if the bin is full.
    #[inline(always)]
    fn push_to(bin: &Bin, block: *mut Block) -> bool {
        let top = bin.top.get();
        if top.addr() as u16 == bin.full.get() {
            return false;
        }
        let top = top.wrapping_sub(1);
        // SAFETY: the bin is not full, so the slot below the top is inside it.
        unsafe { *top = block };
        bin.top.set(top);
        true
    }

    /// How many blocks the bin of `class` holds.
    fn bin_len(&self, class: Class) -> usize {
        let end = self.bin_end(class);
        (end.addr() - self.bin(class).top.get().addr()) / size_of::<usize>()
    }

    /// Allocates memory for the layout, returning null if the region is out of room or the layout
    /// is not supported. Common requests take a table lookup and a pop from a bin.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot.
    #[inline(always)]
    pub(crate) unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if Class::is_table_request(layout) {
            // SAFETY: forwarded, and the table covers the size.
            return unsafe { self.alloc_table(layout.size(), layout.align() > STEP) };
        }
        // SAFETY: forwarded.
        unsafe { self.alloc_general(layout) }
    }
    /// Allocates `size` bytes for a size up to [`TABLE_MAX`], zero included, aligned to 16 if
    /// `wide` and to 8 otherwise. A wide request rounds the size up to a multiple of 16, whose
    /// class's blocks are 16-byte aligned.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, and `size` must be at most [`TABLE_MAX`].
    #[inline(always)]
    pub(crate) unsafe fn alloc_table(&self, size: usize, wide: bool) -> *mut u8 {
        if let Some(block) = self.pop_table(size, wide) {
            return block;
        }
        // SAFETY: forwarded.
        unsafe { self.refill(Class::for_size(Self::table_step(size, wide) * STEP)) }.cast()
    }

    /// Pops a block of `size` bytes, as [`alloc_table`](Self::alloc_table) places it, off its bin,
    /// or returns None if the bin is empty.
    ///
    /// The caller must hold the claim on this slot, and `size` must be at most [`TABLE_MAX`].
    #[inline(always)]
    pub(crate) fn pop_table(&self, size: usize, wide: bool) -> Option<*mut u8> {
        debug_assert!(size <= TABLE_MAX);
        let step = Self::table_step(size, wide);
        // SAFETY: the size is at most `TABLE_MAX`, so its step is in the table, and every offset in
        // it is that of a bin in the array.
        let bin = unsafe {
            let offset = *BIN_OFFSETS.get_unchecked(step);
            &*self.private.bins.as_ptr().byte_add(usize::from(offset))
        };
        Self::pop_from(bin).map(<*mut Block>::cast)
    }

    /// The index in [`BIN_OFFSETS`] of a request of `size` bytes. A wide request rounds the size
    /// up to a multiple of 16, whose class's blocks are 16-byte aligned.
    #[inline(always)]
    const fn table_step(size: usize, wide: bool) -> usize {
        if wide {
            size.div_ceil(2 * STEP) * 2
        } else {
            size.div_ceil(STEP)
        }
    }

    /// Allocates anything that the fast path in [`HeapData::alloc`] does not take.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot.
    #[inline(never)]
    unsafe fn alloc_general(&self, layout: Layout) -> *mut u8 {
        match classify(layout) {
            Some(Request::Small(class)) => {
                // Bins serve most of a quiet program's requests, and then nothing runs the purge
                // clock, which keeps memory that a burst left behind. Bigger blocks come through
                // here, which costs a load of a flag, and runs the clock when chunks are waiting.
                // SAFETY: the claim keeps the region alive.
                unsafe { self.region() }.purge_if_due();
                self.pop(class)
                    // SAFETY: forwarded.
                    .unwrap_or_else(|| unsafe { self.refill(class) })
                    .cast()
            }
            Some(Request::Huge { chunks, align }) => {
                // SAFETY: forwarded.
                unsafe { self.alloc_whole(layout.size(), chunks, align) }.0
            }
            None => ptr::null_mut(),
        }
    }

    /// Allocates a block of whole chunks and reports whether it already reads as zeros.
    /// `size` is the requested byte size; `chunks` and `align` are in chunks. Returns null if
    /// there is no room.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot. The run must be nonempty and the
    /// alignment a power of two no larger than 64 chunks.
    #[inline(never)]
    unsafe fn alloc_whole(&self, size: usize, chunks: usize, align: usize) -> (*mut u8, bool) {
        debug_assert!(
            chunks > 0 && align.is_power_of_two() && align <= 64,
            "invalid whole-chunk allocation request"
        );
        let dense = is_dense(size, chunks);
        // The heap has the base address and each kept block's zone flag, so a cache hit never
        // needs the region. Sparse requests skip cached blocks that touch a huge-page zone so
        // THP does not back their unused tails.
        for kept in &self.private.kept {
            let block = kept.get();
            // The alignment is a power of two, and a mask saves a division on every reuse.
            if block.chunks == chunks
                && (dense || !block.huge_zone)
                && block.first & (align - 1) == 0
            {
                kept.set(Kept::NONE);
                // The next kept block of this size in an eligible zone stays a while.
                self.mark_kept_reused(chunks, dense);
                count!(self, HugeCacheHits, 1);
                self.note_huge_alloc(chunks);
                let base = self.private.base.get();
                return (base.wrapping_add(block.first << CHUNK_SHIFT), false);
            }
        }

        // SAFETY: forwarded.
        unsafe { self.claim_whole(dense, chunks, align) }
    }

    /// Fills the empty bin of `class` and pops a block, or returns null if the region is out of
    /// room.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot.
    #[cold]
    #[inline(never)]
    unsafe fn refill(&self, class: Class) -> *mut Block {
        count!(self, Refills, 1);
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        // SAFETY: the caller holds the claim.
        if unsafe { self.read_mail(region, false) }
            && let Some(block) = self.pop(class)
        {
            return block;
        }
        // SAFETY: as above.
        unsafe { self.maintain(region) };
        // Maintenance may have allocated a message from this very class.
        if let Some(block) = self.pop(class) {
            return block;
        }
        self.note_miss(class, UNDERFLOW);
        if self.unspill(region, class)
            && let Some(block) = self.pop(class)
        {
            return block;
        }
        if self.fill(region, class) == 0 {
            // The region looks full, but this heap may be sitting on empty slabs. Give them back
            // and retry.
            // SAFETY: as above.
            unsafe { self.flush(region) };
            if self.fill(region, class) == 0 {
                return ptr::null_mut();
            }
        }
        self.pop(class).unwrap_or(ptr::null_mut())
    }

    /// Runs the clocks of a refill: the purge clock of the region, and every few refills a step
    /// that posts what the outboxes hold.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn maintain(&self, region: &Region<'_>) {
        region.purge_if_due();
        let refills = self.private.refills.get().wrapping_add(1);
        self.private.refills.set(refills);
        if refills.is_multiple_of(MAINTENANCE_INTERVAL) {
            for outbox in &self.private.outboxes {
                // SAFETY: forwarded.
                unsafe { self.post_outbox(region, outbox) };
            }
            // Huge blocks that nobody asked for since the last step go back to the region.
            for kept in &self.private.kept {
                let block = kept.get();
                if block.chunks != 0 && !block.reused {
                    kept.set(Kept::NONE);
                    region.free_chunks(block.first, block.chunks);
                } else {
                    kept.set(Kept {
                        reused: false,
                        ..block
                    });
                }
            }
            for (index, bin) in self.private.bins.iter().enumerate() {
                let class = Class::from_index(index);
                let capacity = usize::from(bin.capacity.get());
                if bin.misses.get() & MISSED == 0 && capacity > class.bin_initial() {
                    // A bin that has not missed for a while holds more than it needs.
                    let shrunk = (capacity / 2).max(class.bin_initial());
                    // SAFETY: forwarded. The bin holds no more than the new capacity afterwards,
                    // even when giving blocks back filed mail into it.
                    unsafe { self.flush_bin(class, shrunk) };
                    // Mail filed while giving blocks back may have grown the bin.
                    let capacity = usize::from(bin.capacity.get());
                    self.set_capacity(class, shrunk);
                    count!(self, BinsShrunk, 1);
                    let bytes = (capacity - shrunk) * class.block_size();
                    self.private.grown.set(self.private.grown.get() - bytes);
                }
                // A bin that has not missed for a whole interval forgets that it was refilled.
                let misses = bin.misses.get();
                bin.misses.set(if misses & MISSED == 0 {
                    misses & !REFILLED
                } else {
                    misses & !MISSED
                });
                // Batches that no refill wanted since the last step go back to their slabs. A bin
                // that shrank above has not missed since then, so no refill took one of its
                // batches, and they all go back. Unspilling relies on that.
                let lists = self.lists(class);
                if !lists.unspilled.replace(false) && !lists.spill.get().is_null() {
                    // SAFETY: forwarded.
                    unsafe { self.return_spill(region, class, false) };
                }
            }
        }
    }

    /// Moves blocks from the active slabs of `class` into its bin, which must be empty, until the
    /// bin is half full. Returns how many it moved, which is zero only if the region is out of
    /// room. The blocks come out of each slab in address order, and the bin hands them out in
    /// the same order.
    fn fill(&self, region: &Region<'_>, class: Class) -> usize {
        let bin = self.bin(class);
        let want = (usize::from(bin.capacity.get()) / 2).max(1);
        // The bin is empty, so its top is its end. Blocks are written upwards from `want` slots
        // below the end, lowest address first, so that the bin hands them out in address order.
        let end = bin.top.get();
        let first = end.wrapping_sub(want);
        let mut got = 0;
        while got < want {
            // SAFETY: slabs on our lists are ours.
            let Some(slab) = (unsafe { self.lists(class).active.get().as_ref() }) else {
                // SAFETY: the caller holds the claim.
                if unsafe { self.add_slab(region, class) } {
                    continue;
                }
                break;
            };
            // SAFETY: as above.
            let slab = unsafe { slab.owned() };
            let mut slot = first.wrapping_add(got);
            got += slab.take(want - got, |block| {
                // SAFETY: the slot lies in the bin, below its end.
                unsafe { *slot = block.cast() };
                slot = slot.wrapping_add(1);
            });
            self.after_take(slab, class);
        }
        let top = end.wrapping_sub(got);
        if got < want {
            // SAFETY: both ranges lie in the bin.
            unsafe { ptr::copy(first, top, got) };
        }
        bin.top.set(top);
        got
    }

    /// Takes a fresh slab of `class` from the chunk allocator and puts it at the front of the
    /// active list. Returns false if the region has no room.
    unsafe fn add_slab(&self, region: &Region<'_>, class: Class) -> bool {
        let chunks = class.slab_chunks();
        let part = self.slab_part(region, class);
        let home = region.home(part);
        let cursor = self.private.cursor.get();
        let cursor = if home.contains(&cursor) {
            cursor
        } else {
            home.start
        };
        let Some((first, zeroed)) = region.alloc_chunks_zeroed(chunks, chunks, cursor, part) else {
            return false;
        };
        count!(self, SlabsAdded, 1);
        #[cfg(feature = "mailloc-metrics")]
        self.lists(class).slabs.add(1);
        region.set_owner(first, chunks, self.private.id.get(), class);
        let slab = region.slab(first);
        // SAFETY: the chunks were just allocated to us, so nobody else uses this descriptor.
        let owned = unsafe { slab.owned() };
        // SAFETY: the chunks are a slab-sized, slab-aligned run that is ours alone.
        unsafe { owned.init(class, region.chunk_ptr(first), zeroed) };
        // The validator finds this heap's slabs by this record of the maker, apart from the map.
        #[cfg(any(test, feature = "fuzz"))]
        owned.set_maker(Some(self.id()));
        self.push_front(owned);
        if chunks == 1 && home.contains(&(first / 64)) {
            self.private.cursor.set(first / 64);
        }
        true
    }

    /// Takes a slab that blocks were just taken from off the active list if it has none left.
    fn after_take(&self, slab: Owned<'_>, class: Class) {
        if slab.is_exhausted() {
            self.unlink(slab);
            slab.set_list(List::Full);
            if slab.mark_filled() {
                self.private
                    .held
                    .set(self.private.held.get() + class.slab_chunks());
                let filled = &self.lists(class).filled;
                filled.set(filled.get() + 1);
            }
        }
    }

    /// Allocates zeroed memory for the layout, returning null if the region is out of room or the
    /// layout is not supported.
    ///
    /// Fresh memory already reads as zeros, so it is not written again, as mimalloc and jemalloc
    /// skip zeroing pages they know are fresh. A huge block knows from the chunk bitmap. A block
    /// of a slab is fresh if the slab was set up on zeroed memory and the block lies beyond every
    /// block the slab has handed out. Blocks in a bin may have been used, so a request that a bin
    /// can serve takes the block from the bin and clears it, while it is likely still in the cache.
    /// When the bin is empty the block comes straight from a slab instead, where it may be fresh.
    /// Small blocks are cleared without asking, which costs less than finding out.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot.
    pub(crate) unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        match classify(layout) {
            Some(Request::Small(class)) if class.block_size() >= ZERO_CHECK_MIN => {
                let (block, zeroed) = self.pop(class).map_or_else(
                    // SAFETY: forwarded.
                    || unsafe { self.take_zeroed(class) },
                    |block| (block.cast::<u8>(), false),
                );
                if !block.is_null() && !zeroed {
                    // SAFETY: the block holds at least `size` bytes and is ours.
                    unsafe { block.write_bytes(0, size) };
                }
                block
            }
            Some(Request::Huge { chunks, align }) => {
                // SAFETY: the caller holds the claim and classification checked the alignment.
                let (block, zeroed) = unsafe { self.alloc_whole(size, chunks, align) };
                #[cfg(feature = "mailloc-metrics")]
                if !block.is_null() && zeroed {
                    count!(self, ZeroedFresh, 1);
                }
                if !block.is_null() && !zeroed {
                    // SAFETY: as above.
                    unsafe { block.write_bytes(0, size) };
                }
                block
            }
            _ => {
                // SAFETY: forwarded.
                let block = unsafe { self.alloc(layout) };
                if !block.is_null() {
                    // SAFETY: as above.
                    unsafe { block.write_bytes(0, size) };
                }
                block
            }
        }
    }

    /// Takes one block of `class` straight from a slab for a zeroed request whose bin is empty,
    /// and tells whether it still holds the zeros of fresh memory. Falls back to an ordinary
    /// refill when the inbox has blocks to take in first.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    #[cold]
    unsafe fn take_zeroed(&self, class: Class) -> (*mut u8, bool) {
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        if self.has_mail() {
            // SAFETY: the caller holds the claim.
            return (unsafe { self.refill(class) }.cast(), false);
        }
        // SAFETY: as above.
        unsafe { self.maintain(region) };
        if let Some(block) = self.pop(class) {
            return (block.cast(), false);
        }
        loop {
            // SAFETY: slabs on our lists are ours.
            if let Some(slab) = unsafe { self.lists(class).active.get().as_ref() } {
                // SAFETY: as above.
                let slab = unsafe { slab.owned() };
                if let Some((block, zeroed)) = slab.take_one() {
                    self.after_take(slab, class);
                    #[cfg(feature = "mailloc-metrics")]
                    {
                        self.bin(class).allocs.add(1);
                        if zeroed {
                            count!(self, ZeroedFresh, 1);
                        }
                    }
                    return (block, zeroed);
                }
            }
            // SAFETY: as above.
            if !unsafe { self.add_slab(region, class) } {
                // SAFETY: as above.
                return (unsafe { self.refill(class) }.cast(), false);
            }
        }
    }

    /// Resizes a block, returning null and leaving the block untouched if there is no room.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, the block must be live with exactly the old
    /// layout, and the new size must be non-zero and, rounded up to the alignment, at most
    /// `isize::MAX`.
    pub(crate) unsafe fn realloc(&self, ptr: NonNull<u8>, old: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees the size is valid for the alignment.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, old.align()) };
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        match (classify(old), classify(new)) {
            (Some(Request::Small(_)), Some(Request::Small(_))) => {
                // The block keeps its place while the new size fits and wastes at most half of
                // it, as mimalloc decides. Frees read the class from the chunk map and not from
                // the layout, so the block is still freed as what it is.
                let size = self.entry_of(ptr.as_ptr()).class().block_size();
                if new_size <= size && new_size >= size / 2 {
                    return ptr.as_ptr();
                }
            }
            // A huge block grows and shrinks in place from where it starts, which keeps its
            // alignment.
            (
                Some(Request::Huge { chunks: had, .. }),
                Some(Request::Huge { chunks: wants, .. }),
            ) => {
                let first = region.chunk_index(ptr.as_ptr());
                if wants <= had {
                    if wants < had {
                        self.private
                            .runs
                            .set(self.private.runs.get().saturating_sub(had - wants));
                        count!(self, HugeBytesFreed, (had - wants) << CHUNK_SHIFT);
                        region.set_huge(first, wants);
                        region.free_chunks(first + wants, had - wants);
                        region.purge_if_due();
                    }
                    return ptr.as_ptr();
                }
                if region.grow_in_place(first, had, wants) {
                    self.private
                        .runs
                        .set(self.private.runs.get() + (wants - had));
                    count!(self, HugeBytesAllocated, (wants - had) << CHUNK_SHIFT);
                    region.set_huge(first, wants);
                    return ptr.as_ptr();
                }
            }
            _ => {}
        }
        // SAFETY: forwarded.
        let block = unsafe { self.alloc(new) };
        if block.is_null() {
            return block;
        }
        // SAFETY: both blocks are live and distinct, and the smaller size fits in each.
        unsafe {
            ptr::copy_nonoverlapping(ptr.as_ptr(), block, old.size().min(new_size));
            self.dealloc(ptr, old);
        }
        block
    }

    /// Frees a block.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, and the block must have been allocated from
    /// this region with exactly the layout and not be used again.
    #[inline(always)]
    pub(crate) unsafe fn dealloc(&self, ptr: NonNull<u8>, layout: Layout) {
        // A small size aligned past a chunk is a huge block, which the chunk map entry tells.
        if layout.size() <= MAX_SMALL {
            // SAFETY: forwarded.
            unsafe { self.free_small(ptr.as_ptr().cast()) };
        } else {
            // SAFETY: forwarded.
            unsafe { self.free_huge(ptr, layout) };
        }
    }

    /// Frees a huge block. A block of up to [`HUGE_CACHE_BLOCK`] is kept for the next request of
    /// its size if there is room, so a program that frees and allocates big buffers in a loop does
    /// not pay for the bitmap and the purge clock each time, as jemalloc and mimalloc keep large
    /// extents and segments around for a while. When the cache is full, freeing a sparse
    /// small-zone block can swap out a same-size single-word huge-zone cached block.
    ///
    /// # Safety
    ///
    /// As for [`dealloc`](Self::dealloc), and the layout must be a huge one.
    #[inline(never)]
    unsafe fn free_huge(&self, ptr: NonNull<u8>, layout: Layout) {
        let Some(Request::Huge { chunks, .. }) = classify(layout) else {
            // No caller passes the layout of a small block, so the region frees nothing here.
            // SAFETY: the claim keeps the region alive, and the call is forwarded.
            return unsafe { self.region().dealloc(ptr, layout) };
        };
        // SAFETY: forwarded, and `chunks` is the rounded extent of `layout`.
        unsafe { self.free_huge_chunks(ptr, chunks, !is_dense(layout.size(), chunks)) };
    }

    /// Frees a huge block of `chunks` chunks. `sparse` is true when the freed layout is known to
    /// be below the seven-eighths density threshold.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, and `ptr` must be a live huge block of
    /// `chunks` chunks that is not used again.
    #[inline(never)]
    unsafe fn free_huge_chunks(&self, ptr: NonNull<u8>, chunks: usize, sparse: bool) {
        debug_assert!(chunks > 0);
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        let bytes = chunks << CHUNK_SHIFT;
        self.private
            .runs
            .set(self.private.runs.get().saturating_sub(chunks));
        count!(self, HugeFrees, 1);
        count!(self, HugeBytesFreed, bytes);
        let mut release_first = region.chunk_index(ptr.as_ptr());
        if bytes <= HUGE_CACHE_BLOCK {
            let held: usize = self
                .private
                .kept
                .iter()
                .map(|kept| kept.get().chunks << CHUNK_SHIFT)
                .sum();
            let huge_zone =
                chunks < HUGE_PAGE_CHUNKS && region.touches_huge_zone(release_first, chunks);
            let empty = self.private.kept.iter().find(|kept| kept.get().chunks == 0);
            if let Some(empty) = empty
                && held + bytes <= HUGE_CACHE_BYTES
            {
                // A block kept now survives the next maintenance step, and goes at the one after
                // unless it is asked for in between.
                empty.set(Kept {
                    first: release_first,
                    chunks,
                    reused: true,
                    huge_zone,
                });
                return;
            }
            // A thread that allocates only whole chunks never runs maintenance. If its cache is
            // full of skipped huge-zone blocks of this size when freeing a sparse small-zone
            // block, swap it in for a single-word huge-zone victim so a sparse alloc/free loop
            // still hits the cache without disturbing dense-only workloads or cross-word runs.
            if sparse && chunks < HUGE_PAGE_CHUNKS && !huge_zone {
                let victim = self.private.kept.iter().find(|kept| {
                    let block = kept.get();
                    block.chunks == chunks
                        && block.huge_zone
                        && block.first / WORD == (block.first + chunks - 1) / WORD
                });
                if let Some(victim) = victim {
                    let evicted = victim.replace(Kept {
                        first: release_first,
                        chunks,
                        reused: true,
                        huge_zone: false,
                    });
                    release_first = evicted.first;
                }
            }
        }
        // Giving the chunks back can call the system.
        keeping_errno(move || {
            region.free_chunks(release_first, chunks);
            region.purge_if_due();
        });
    }

    /// Frees a block of at most [`MAX_SMALL`] bytes, which is a block of a slab unless it was
    /// aligned past a chunk. Its class and its owner both come from one load of the chunk map, so
    /// the layout does not matter beyond its size, a block that a realloc kept in place is freed as
    /// what it is, and the entry of a huge block sends it on to be freed as one.
    ///
    /// # Safety
    ///
    /// As for [`dealloc`](Self::dealloc).
    #[inline(always)]
    unsafe fn free_small(&self, block: *mut Block) {
        // SAFETY: forwarded.
        unsafe { self.free_entry(block, self.entry_of(block.cast())) };
    }

    /// Frees a block without its layout, as C's `free` does, and ignores a pointer outside the
    /// region. The chunk map tells a slab's block from a huge one, so this takes one load of the
    /// map where looking the layout up first and then freeing would take two.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, and a pointer inside the region must be the
    /// start of a live block that is not used again.
    #[inline(always)]
    pub(crate) unsafe fn free_unsized(&self, ptr: NonNull<u8>) {
        let Some(entry) = self.entry_in_region(ptr.as_ptr()) else {
            return;
        };
        // SAFETY: forwarded, and the entry is the block's.
        unsafe { self.free_with_entry(ptr, entry) };
    }

    /// Frees the block at `ptr`, of a slab or huge, whose chunk map entry is `entry`.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot, `entry` must be the entry of the block's chunk,
    /// and the block must be live and not used again.
    #[inline(always)]
    pub(crate) unsafe fn free_with_entry(&self, ptr: NonNull<u8>, entry: Entry) {
        if let Some(chunks) = entry.huge_chunks() {
            // Unsized frees do not know the original requested density, so stay conservative.
            // SAFETY: the block is live and spans `chunks` chunks, and the caller gives it up.
            return unsafe { self.free_huge_chunks(ptr, chunks, false) };
        }
        // SAFETY: the caller gives up a block of a slab.
        unsafe { self.free_entry(ptr.as_ptr().cast(), entry) };
    }

    /// The chunk map entry of the chunk that holds `ptr`, or `None` if `ptr` is not in the region.
    #[inline(always)]
    fn entry_in_region(&self, ptr: *const u8) -> Option<Entry> {
        let offset = ptr.addr().wrapping_sub(self.private.base.get().addr());
        (offset < self.private.span.get()).then(|| self.entry_of(ptr))
    }

    /// How many bytes the block at `ptr` holds, or `None` if `ptr` is not in the region. A
    /// pointer in the region must be the start of a live block, since the chunk map can only be
    /// read where chunks are in use.
    #[cfg(not(feature = "loom"))]
    #[inline(always)]
    pub(crate) fn usable_size(&self, ptr: NonNull<u8>) -> Option<usize> {
        let entry = self.entry_in_region(ptr.as_ptr())?;
        Some(
            entry
                .huge_chunks()
                .map_or_else(|| entry.class().block_size(), |n| n << CHUNK_SHIFT),
        )
    }

    /// Frees a block of a slab whose chunk map entry is `entry`, or a huge block of a small size
    /// aligned past a chunk, whose entry reads as a block of a heap that does not exist and so goes
    /// to [`send`](Self::send). See [`Entry::huge`].
    ///
    /// # Safety
    ///
    /// As for [`dealloc`](Self::dealloc), and `entry` must be the entry of the block's chunk.
    #[inline(always)]
    pub(crate) unsafe fn free_entry(&self, block: *mut Block, entry: Entry) {
        let bin = self.bin_for_entry(entry);
        #[cfg(feature = "mailloc-metrics")]
        bin.frees.add(1);
        // Testing the owner first keeps the common case, a block of this heap, on one branch that
        // predicts well. Whether the class allows reuse depends on the size, which is as random as
        // the program's requests.
        if entry.owner() != self.private.id.get() && !bin.anywhere.get() {
            // SAFETY: forwarded.
            return unsafe { self.send(block, entry.class(), entry.owner()) };
        }
        if !Self::push_to(bin, block) {
            // SAFETY: forwarded.
            unsafe { self.free_full(block, entry.class()) };
        }
    }

    /// Frees a block whose bin is full, by giving the older half of the bin back first.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the block must be an in-use block of `class` that is
    /// given up.
    #[cold]
    #[inline(never)]
    unsafe fn free_full(&self, block: *mut Block, class: Class) {
        let _errno = KeepErrno::new();
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        // A thread that only frees never refills, so this is where it takes in its mail.
        // SAFETY: the caller holds the claim.
        unsafe { self.read_mail(region, false) };
        if self.note_miss(class, OVERFLOW) && self.push(class, block) {
            return;
        }
        if self.spill(region, class) && self.push(class, block) {
            return;
        }
        let keep = usize::from(self.bin(class).capacity.get()) / 2;
        // SAFETY: forwarded.
        unsafe { self.flush_bin(class, keep) };
        // The flush leaves at most `keep` blocks, also when it files mail, and nothing it calls
        // shrinks the bin. The capacity is at least one, so `keep` is below it.
        let pushed = self.push(class, block);
        assert!(pushed, "a flushed bin has room");
    }

    /// Takes all but the `keep` newest blocks out of the bin of `class` and gives them back to
    /// their slabs or their owners.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn flush_bin(&self, class: Class, keep: usize) {
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        let bin = self.bin(class);
        let len = self.bin_len(class);
        if len <= keep {
            return;
        }
        // A bin that holds no block of another heap gives its blocks back in place. Returning a
        // block to a slab of this heap sends nothing and reads no mail, so nothing touches the
        // bin meanwhile.
        if !bin.anywhere.get() {
            let gone = len - keep;
            let top = bin.top.get();
            // SAFETY: the bin holds `len` blocks of this heap's slabs from `top`, which are in use
            // and ours to give back, and nothing writes the bin while they go back.
            unsafe {
                self.give_back(
                    region,
                    class,
                    core::slice::from_raw_parts(top.add(keep), gone),
                    false,
                );
                ptr::copy(top, top.add(gone), keep);
            }
            bin.top.set(top.wrapping_add(gone));
            return;
        }
        // SAFETY: forwarded.
        unsafe { self.flush_bin_anywhere(region, class, keep, len) };
    }

    /// Takes all but the `keep` newest of the `len` blocks out of a bin that may hold blocks of
    /// other heaps. The oldest blocks are at the end of the bin. They move out first and the
    /// rest down, so that the bin is consistent if giving the blocks back allocates a message
    /// or reads mail. A bin can be longer than the buffer, so this goes a buffer at a time.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    #[inline(never)]
    unsafe fn flush_bin_anywhere(
        &self,
        region: &Region<'_>,
        class: Class,
        keep: usize,
        mut len: usize,
    ) {
        let bin = self.bin(class);
        let mut out = [ptr::null_mut::<Block>(); FLUSH_BATCH];
        while len > keep {
            let gone = (len - keep).min(FLUSH_BATCH);
            let top = bin.top.get();
            // SAFETY: the bin holds `len` blocks from `top`, and `out` holds `gone` of them.
            unsafe {
                ptr::copy_nonoverlapping(top.add(len - gone), out.as_mut_ptr(), gone);
                ptr::copy(top, top.add(gone), len - gone);
            }
            bin.top.set(top.wrapping_add(gone));
            // SAFETY: the blocks were in the bin, so they are in use and ours to give back.
            unsafe { self.give_back(region, class, &out[..gone], false) };
            // Giving back may have filed blocks from the inbox into this bin.
            len = self.bin_len(class);
        }
    }

    /// Returns blocks to local slabs and sends the rest to their owners through the outboxes
    /// or, if `directly`, on their own.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the blocks must be distinct in-use blocks of `class`
    /// that are given up. A block of another heap must be [reusable anywhere](reusable_anywhere).
    unsafe fn give_back(
        &self,
        region: &Region<'_>,
        class: Class,
        blocks: &[*mut Block],
        directly: bool,
    ) {
        let id = self.private.id.get();
        let span = class.slab_chunks() << CHUNK_SHIFT;
        let anywhere = self.bin(class).anywhere.get();
        let mut rest = blocks;
        let mut probe_budget: u8 = 2;

        // Only a bin that accepts other heaps' blocks needs the chunk map to find the owner.
        while let Some((&block, more)) = rest.split_first() {
            if anywhere {
                let owner = self.entry_of(block.cast()).owner();
                if owner != id {
                    // SAFETY: forwarded. The map gives the owner of the first block.
                    let given = unsafe { self.give_away(region, class, rest, owner, directly) };
                    rest = &rest[given..];
                    continue;
                }
            } else {
                debug_assert_eq!(
                    self.entry_of(block.cast()).owner(),
                    id,
                    "a local-only class held a foreign block"
                );
            }

            // SAFETY: a local-only class has no foreign blocks in its bin or spills.
            // For other classes the chunk map gave us this heap's id.
            let slab = unsafe {
                region
                    .slab_of(NonNull::new_unchecked(block.cast()), class)
                    .owned()
            };

            // Allow one endpoint-probe miss so a short leading slab tail does not disable
            // batched returns for following full slabs, but stop immediately if a full range
            // scan finds a hole.
            let mut taken = None;
            if probe_budget > 0 && rest.len() >= 64 {
                // SAFETY: `span` is the slab's size, `block` belongs to it, and `rest` holds
                // distinct in-use blocks of `class`.
                match unsafe { slab.push_contiguous(class, span, rest) } {
                    Contiguous::Taken(count) => {
                        #[cfg(all(test, not(feature = "loom")))]
                        CONTIGUOUS_TAKEN.with(|n| n.set(n.get() + count));
                        probe_budget = 2;
                        taken = Some(count - 1);
                    }
                    Contiguous::ProbeMiss => probe_budget -= 1,
                    Contiguous::Mismatch => probe_budget = 0,
                }
            }
            let extra = taken.unwrap_or_else(|| {
                // SAFETY: the first block belongs to the slab and the batch is distinct and in use.
                unsafe { slab.push_run(class, span, block, more) }
            });
            self.settle(region, slab);
            rest = &more[extra..];
        }
    }

    /// Gives the first of `blocks`, which belongs to heap `owner`, back to it, with the blocks
    /// after it that belong to it too, and returns how many blocks it gave. This stays out of line
    /// so that the loop of [`give_back`](Self::give_back) over the heap's own blocks stays short.
    ///
    /// # Safety
    ///
    /// As for [`give_back`](Self::give_back), and the first block must belong to `owner`.
    #[inline(never)]
    unsafe fn give_away(
        &self,
        region: &Region<'_>,
        class: Class,
        blocks: &[*mut Block],
        owner: u32,
        directly: bool,
    ) -> usize {
        // The blocks that follow and belong to the same owner go with the first. Slabs are aligned
        // to their size, so blocks of one slab need no second look at the map.
        let mask = !((class.slab_chunks() << CHUNK_SHIFT) - 1);
        let mut slab = blocks[0].addr() & mask;
        let mut len = 1;
        while let Some(&next) = blocks.get(len) {
            if next.addr() & mask != slab {
                if self.entry_of(next.cast()).owner() != owner {
                    break;
                }
                slab = next.addr() & mask;
            }
            len += 1;
        }
        let others = &blocks[..len];
        if directly {
            // SAFETY: the blocks belong to `owner` and are given up.
            unsafe { region.post_blocks(owner, others) };
        } else {
            // SAFETY: as above.
            unsafe { self.send_run(others, class, owner) };
        }
        len
    }

    /// Moves or releases a slab that has just taken blocks back, as its occupancy says.
    fn settle(&self, region: &Region<'_>, slab: Owned<'_>) {
        if slab.list() == List::Full {
            // It has free blocks again, so it belongs where refills look.
            self.push_back(slab);
        }
        if slab.used() == 0 {
            self.retire(region, slab);
        }
    }

    /// Returns a block of one of this heap's slabs to the slab, and moves or releases the slab as
    /// its occupancy says.
    ///
    /// Keep the full-bin path out of line so that filing a group of blocks can unroll.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the block must be an in-use block of one of this heap's
    /// slabs of `class`, which is given up.
    #[inline(never)]
    unsafe fn free_to_slab(&self, region: &Region<'_>, block: *mut Block, class: Class) {
        // SAFETY: the chunk map says the slab is ours, and the caller gives the block up.
        let slab = unsafe {
            let slab = region
                .slab_of(NonNull::new_unchecked(block.cast()), class)
                .owned();
            slab.push(block);
            slab
        };
        self.settle(region, slab);
    }

    /// Appends a block of another heap's slab to the outbox for that heap.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the block must be an in-use block of `class` of a slab
    /// owned by heap `owner`, which is given up.
    #[cold]
    #[inline(never)]
    unsafe fn send(&self, block: *mut Block, class: Class, owner: u32) {
        if owner & Entry::HUGE_OWNER != 0 {
            // A huge block of a small size aligned past a chunk, freed with its layout. Its entry
            // reads as a block of the smallest class that belongs to no heap, so the fast free
            // sent it here and counted it as a free of that class. See `Entry::huge`.
            #[cfg(feature = "mailloc-metrics")]
            self.bin(class).frees.sub(1);
            let chunks = (owner & !Entry::HUGE_OWNER) as usize;
            // Every block of at most `MAX_SMALL` bytes in a whole-chunk run (>= 2 chunks) fills at
            // most half of it, so it is always sparse.
            // SAFETY: the block is live and spans `chunks` chunks, and the caller gives it up.
            return unsafe {
                self.free_huge_chunks(NonNull::new_unchecked(block.cast()), chunks, true)
            };
        }
        count!(self, BlocksSent, 1);
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        let outbox = &self.private.outboxes[owner as usize % OUTBOXES];
        // Opening a message, sending the block on its own and posting a full message can call the
        // system. Appending to a message that is open for the owner and has room cannot.
        let message = if outbox.message.get().is_null() || outbox.dest.get() != owner {
            // SAFETY: the caller holds the claim.
            keeping_errno(move || unsafe { self.open_outbox(region, outbox, class, owner) })
        } else {
            // SAFETY: as above.
            unsafe { self.open_outbox(region, outbox, class, owner) }
        };
        if message.is_null() {
            // SAFETY: the caller gives the block up, and it belongs to `owner`.
            return keeping_errno(move || unsafe { region.post_blocks(owner, &[block]) });
        }
        // SAFETY: an open message is ours until it is posted, and it is never left full.
        let count = unsafe {
            let count = (*message).count as usize;
            (&raw mut (*message).blocks)
                .cast::<*mut Block>()
                .add(count)
                .write(block);
            (*message).count = (count + 1) as u32;
            count + 1
        };
        let bytes = outbox.bytes.get() as usize + class.block_size();
        outbox.bytes.set(bytes as u32);
        if count == MESSAGE_BLOCKS || bytes >= OUTBOX_BYTES {
            // SAFETY: the caller holds the claim.
            keeping_errno(move || unsafe { self.post_outbox(region, outbox) });
        }
    }

    /// Appends blocks of `class` that all belong to heap `owner` to the outbox for that heap,
    /// posting the message each time it fills, so that a run of blocks costs one look at the
    /// outbox per message and not a call per block. A single block from a free takes
    /// [`send`](Self::send), which is shorter for one block.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the blocks must be distinct in-use blocks of `class` of
    /// slabs owned by heap `owner`, which are given up.
    unsafe fn send_run(&self, blocks: &[*mut Block], class: Class, owner: u32) {
        count!(self, BlocksSent, blocks.len());
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        let size = class.block_size();
        let outbox = &self.private.outboxes[owner as usize % OUTBOXES];
        let mut rest = blocks;
        while !rest.is_empty() {
            // SAFETY: the caller holds the claim.
            let message = unsafe { self.open_outbox(region, outbox, class, owner) };
            if message.is_null() {
                // SAFETY: the caller gives the blocks up, and they belong to `owner`.
                return unsafe { region.post_blocks(owner, rest) };
            }
            // SAFETY: an open message is ours until it is posted, and it is never left full.
            let mut count = unsafe { (*message).count as usize };
            let mut bytes = outbox.bytes.get() as usize;
            // Up to the block that fills the message or takes it past its byte limit.
            while let Some((&block, more)) = rest.split_first()
                && count < MESSAGE_BLOCKS
                && bytes < OUTBOX_BYTES
            {
                // SAFETY: the message has room for the block, as the loop condition says.
                unsafe {
                    (&raw mut (*message).blocks)
                        .cast::<*mut Block>()
                        .add(count)
                        .write(block)
                };
                count += 1;
                bytes += size;
                rest = more;
            }
            // SAFETY: as above.
            unsafe { (*message).count = count as u32 };
            outbox.bytes.set(bytes as u32);
            if count == MESSAGE_BLOCKS || bytes >= OUTBOX_BYTES {
                // SAFETY: the caller holds the claim.
                unsafe { self.post_outbox(region, outbox) };
            }
        }
    }

    /// Readies `outbox` to take blocks of `class` for heap `owner` and returns its message, or null
    /// if the blocks must travel on their own because they are too big to wait in an outbox or
    /// there is no memory for a message. It is inlined, so a caller that tested the outbox already,
    /// as [`send`](Self::send) does, does not test it again.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    #[inline(always)]
    unsafe fn open_outbox(
        &self,
        region: &Region<'_>,
        outbox: &Outbox,
        class: Class,
        owner: u32,
    ) -> *mut Message {
        if outbox.message.get().is_null() {
            // Messages come back to their sender once read, and a thread that only frees would
            // otherwise never take them in and keep allocating new ones. Reading the inbox may
            // send blocks too, so the outbox is looked at only after it.
            // SAFETY: the caller holds the claim.
            unsafe { self.read_mail(region, false) };
        }
        let mut message = outbox.message.get();
        if !message.is_null() && outbox.dest.get() != owner {
            // SAFETY: the caller holds the claim.
            unsafe { self.post_outbox(region, outbox) };
            message = outbox.message.get();
        }
        if message.is_null() {
            if class.block_size() >= OUTBOX_BYTES {
                return ptr::null_mut();
            }
            message = self.alloc_internal(region, MESSAGE_CLASS).cast();
            if message.is_null() {
                return message;
            }
            // SAFETY: the message is a fresh block of ours.
            unsafe { (*message).count = 0 };
            outbox.message.set(message);
            outbox.bytes.set(0);
        }
        outbox.dest.set(owner);
        // SAFETY: the message is ours until it is posted.
        unsafe {
            if (*message).count == 0 {
                (*message).class = class.index() as u32;
            } else if (*message).class != class.index() as u32 {
                (*message).class = MIXED;
            }
        }
        message
    }

    /// Posts what an outbox holds to its destination. A message with one block sends the block on
    /// its own and stays for reuse.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn post_outbox(&self, region: &Region<'_>, outbox: &Outbox) {
        let message = outbox.message.get();
        if message.is_null() {
            return;
        }
        let dest = region.heap_slot(outbox.dest.get());
        outbox.bytes.set(0);
        // SAFETY: the message is ours until it is posted.
        let held = match unsafe { (*message).count } {
            0 => return,
            1 => {
                // SAFETY: as above, and the block belongs to the destination.
                unsafe {
                    (*message).count = 0;
                    dest.post_block((*message).blocks[0])
                }
            }
            _ => {
                count!(self, MessagesPosted, 1);
                outbox.message.set(ptr::null_mut());
                // SAFETY: the message is a block of ours, given up here.
                unsafe { dest.post(message.cast(), message.cast()) }
            }
        };
        if !held {
            region.rescue(dest);
        }
    }

    /// Allocates a block of `class` for a message or a spilled batch from the bin or the slabs
    /// alone, so that it never reads the inbox or touches another bin. A message may be opened
    /// while the inbox is being read, and a batch while a full bin spills. Returns null if the
    /// region is out of room.
    fn alloc_internal(&self, region: &Region<'_>, class: Class) -> *mut Block {
        if let Some(block) = self.pop(class) {
            return block;
        }
        if self.fill(region, class) == 0 {
            return ptr::null_mut();
        }
        self.pop(class).unwrap_or(ptr::null_mut())
    }

    /// Reads the inbox if anything waits there and it is not being read already. Returns whether
    /// it read anything.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and must not be in the middle of returning blocks to one of
    /// this heap's slabs, which reading the inbox may also do.
    unsafe fn read_mail(&self, region: &Region<'_>, directly: bool) -> bool {
        if self.private.draining.get() || !self.has_mail() {
            return false;
        }
        self.private.draining.set(true);
        // SAFETY: forwarded.
        unsafe { self.drain_inbox(region, directly) };
        self.private.draining.set(false);
        true
    }

    /// Reads the inbox on behalf of a heap that no thread was holding, for the caller that has
    /// just borrowed it. A spare heap keeps what it reads in its bins for its next borrower. Any
    /// other heap is left as its last thread left it, with nothing outside its slabs, which is
    /// how the next thread to claim it expects to find it.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, with no operation on the heap under way.
    pub(crate) unsafe fn take_mail(&self, region: &Region<'_>, spare: bool) {
        // SAFETY: forwarded.
        unsafe {
            if spare {
                self.read_mail(region, true);
            } else {
                self.empty_caches(region);
            }
        }
    }

    /// The number of this heap among the slots of its region.
    ///
    /// The caller must hold the claim.
    pub(crate) const fn id(&self) -> u32 {
        self.private.id.get()
    }

    /// Takes everything in the inbox and files each block in its bin, or in its slab if the bin is
    /// full. Messages are then freed like any other block, except where `directly`: a message that
    /// finds its bin full goes home on its own, and no bin is flushed.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn drain_inbox(&self, region: &Region<'_>, directly: bool) {
        // The inbox is left empty and still claimed, which it is by the caller.
        let empty = ptr::without_provenance_mut(HELD);
        let mut node = self
            .shared
            .inbox
            .swap(empty, Ordering::Acquire)
            .map_addr(|addr| addr & !HELD);
        if !node.is_null() {
            count!(self, MailReads, 1);
        }
        while !node.is_null() {
            let raw = node.map_addr(|addr| addr & !SINGLE);
            // SAFETY: inbox nodes are blocks given to us, linked through their first words, and the
            // acquire above makes the sender's writes visible.
            let next = unsafe { (*raw).next };
            if node.addr() & SINGLE != 0 {
                // SAFETY: a single node is an in-use block of one of our slabs.
                unsafe { self.file(region, raw, self.entry_of(raw.cast())) };
            } else {
                let message = raw.cast::<Message>();
                // SAFETY: as above, a message holds `count` blocks of our slabs, of `class` unless
                // it is mixed, and the blocks are read before the message is freed.
                unsafe {
                    let blocks = core::slice::from_raw_parts(
                        (&raw const (*message).blocks).cast::<*mut Block>(),
                        (*message).count as usize,
                    );
                    match (*message).class {
                        MIXED => {
                            // Look up four entries before updating the bins. Each block
                            // keeps its slab live until we file it.
                            let (groups, tail) = blocks.as_chunks::<4>();
                            for group in groups {
                                let entries = group.map(|block| self.entry_of(block.cast()));
                                for (&block, entry) in group.iter().zip(entries) {
                                    self.file(region, block, entry);
                                }
                            }
                            for &block in tail {
                                self.file(region, block, self.entry_of(block.cast()));
                            }
                        }
                        class => self.file_run(region, Class::from_index(class as usize), blocks),
                    }
                    if directly {
                        // Flushing the bin could send a run to the next heap that nobody holds,
                        // which would be read from inside this call with the flush's buffer on
                        // the stack. A message that finds its bin full goes home on its own
                        // instead.
                        #[cfg(feature = "mailloc-metrics")]
                        self.bin(MESSAGE_CLASS).frees.add(1);
                        if !self.push(MESSAGE_CLASS, message.cast()) {
                            self.give_back(region, MESSAGE_CLASS, &[message.cast()], true);
                        }
                    } else {
                        self.free_small(message.cast());
                    }
                }
            }
            node = next;
        }
    }

    /// Takes in blocks of `class` of this heap's slabs that another thread sent back: as many as
    /// fit go into the bin with one copy, and the rest back to their slabs.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the blocks must be distinct in-use blocks of `class` of
    /// this heap's slabs, which are given up.
    unsafe fn file_run(&self, region: &Region<'_>, class: Class, blocks: &[*mut Block]) {
        count!(self, BlocksFiled, blocks.len());
        let bin = self.bin(class);
        let room = usize::from(bin.capacity.get()) - self.bin_len(class);
        let (kept, rest) = blocks.split_at(room.min(blocks.len()));
        let top = bin.top.get().wrapping_sub(kept.len());
        // SAFETY: the bin has room for `kept` blocks below its top.
        unsafe { ptr::copy_nonoverlapping(kept.as_ptr(), top, kept.len()) };
        bin.top.set(top);
        if !rest.is_empty() {
            // SAFETY: forwarded. The blocks are this heap's, so giving them back sends nothing.
            unsafe { self.give_back(region, class, rest, false) };
        }
    }

    /// Takes in a block of one of this heap's slabs that another thread sent back.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim, and the block must be an in-use block of one of this heap's
    /// slabs, which is given up. `entry` must be the block's chunk map entry.
    #[inline(always)]
    unsafe fn file(&self, region: &Region<'_>, block: *mut Block, entry: Entry) {
        count!(self, BlocksFiled, 1);
        debug_assert_eq!(
            entry.owner(),
            self.private.id.get(),
            "a block was sent to the wrong heap"
        );
        if !Self::push_to(self.bin_for_entry(entry), block) {
            // SAFETY: forwarded.
            unsafe { self.free_to_slab(region, block, entry.class()) };
        }
    }

    /// Hands back everything this heap holds that is not in a slab: the inbox, the bins and the
    /// outboxes. Blocks of other heaps go to them in the messages that already hold them, or else
    /// on their own, so this allocates nothing.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn empty_caches(&self, region: &Region<'_>) {
        // SAFETY: forwarded.
        unsafe { self.drain_inbox(region, true) };
        // Before the bins, because returning a spill frees its batches, which are blocks too.
        for index in 0..CLASSES {
            // SAFETY: forwarded.
            unsafe { self.return_spill(region, Class::from_index(index), true) };
        }
        for kept in &self.private.kept {
            let block = kept.replace(Kept::NONE);
            if block.chunks != 0 {
                region.free_chunks(block.first, block.chunks);
            }
        }
        for outbox in &self.private.outboxes {
            // SAFETY: forwarded.
            unsafe { self.post_outbox(region, outbox) };
            let message = outbox.message.replace(ptr::null_mut());
            if !message.is_null() {
                #[cfg(feature = "mailloc-metrics")]
                self.bin(MESSAGE_CLASS).frees.add(1);
                // SAFETY: the message is an empty block that we hold.
                unsafe { self.give_back(region, MESSAGE_CLASS, &[message.cast()], true) };
            }
        }
        for index in 0..CLASSES {
            let class = Class::from_index(index);
            let len = self.bin_len(class);
            let bin = &self.private.bins[index];
            let top = bin.top.get();
            bin.top.set(top.wrapping_add(len));
            // SAFETY: the bin held `len` blocks from `top`, which are in use and ours to give
            // back, and giving them back directly never touches a bin.
            unsafe { self.give_back(region, class, core::slice::from_raw_parts(top, len), true) };
            self.set_capacity(class, class.bin_initial());
            bin.misses.set(0);
        }
        self.private.grown.set(0);
    }

    /// Moves the oldest blocks of the full bin of `class`, up to half of it and at most a batch,
    /// into a spilled batch for the next refill of the class. A burst of frees bigger than the bin
    /// then costs a copy of pointers, where giving the blocks back costs a bitmap write per block
    /// now and a bitmap read per block when the class is refilled. Returns false, and moves
    /// nothing, if the class does not spill, its bin can still grow, the heap has spilled as much
    /// as it may, or there is no memory for a batch. In the third case the batches of the class go
    /// back to their slabs, because the burst outgrew them.
    fn spill(&self, region: &Region<'_>, class: Class) -> bool {
        let bin = self.bin(class);
        // Messages circulate between heaps, so they go home at once and are never held here.
        if class == BATCH_CLASS || class == MESSAGE_CLASS || bin.misses.get() & REFILLED == 0 {
            return false;
        }
        // Bursts that fit in a bin grown to its largest are the bin's to absorb, so a batch is
        // only for a bin that cannot grow any more.
        let capacity = usize::from(bin.capacity.get());
        let room = self.private.grown.get() + capacity * class.block_size() <= GROWTH_BUDGET;
        if capacity < class.bin_max() && room {
            return false;
        }
        let len = self.bin_len(class);
        let gone = (len - usize::from(bin.capacity.get()) / 2).min(BATCH_BLOCKS);
        let bytes = gone * class.block_size();
        if gone == 0 {
            return false;
        }
        if self.private.spilled.get() + bytes > SPILL_BUDGET {
            // A burst bigger than the budget is not one that the next refills take back. Its
            // oldest blocks, kept in batches, would hold on to a few blocks of every slab the burst
            // freed, which then could never be released, so they go back with the rest of it, and
            // the class spills again only after its next refill.
            bin.misses.set(bin.misses.get() & !REFILLED);
            // SAFETY: the caller holds the claim.
            unsafe { self.return_spill(region, class, false) };
            return false;
        }
        let batch = self.alloc_internal(region, BATCH_CLASS).cast::<Batch>();
        if batch.is_null() {
            return false;
        }
        count!(self, BlocksSpilled, gone);
        let lists = self.lists(class);
        // The oldest blocks are at the end of the bin. Taking them out moves the rest down.
        let top = bin.top.get();
        // SAFETY: the bin holds `len` blocks from `top`, the batch is a fresh block of ours with
        // room for `gone` of them, and allocating it touched no bin but that of `BATCH_CLASS`.
        unsafe {
            ptr::copy_nonoverlapping(top.add(len - gone), (&raw mut (*batch).blocks).cast(), gone);
            ptr::copy(top, top.add(gone), len - gone);
            (*batch).count = gone;
            (*batch).next = lists.spill.get();
        }
        bin.top.set(top.wrapping_add(gone));
        lists.spill.set(batch);
        self.private.spilled.set(self.private.spilled.get() + bytes);
        true
    }

    /// Fills the empty bin of `class` from its newest spilled batch, and returns whether there was
    /// one.
    fn unspill(&self, region: &Region<'_>, class: Class) -> bool {
        let lists = self.lists(class);
        let batch = lists.spill.get();
        if batch.is_null() {
            return false;
        }
        let bin = self.bin(class);
        debug_assert_eq!(
            self.bin_len(class),
            0,
            "a bin takes a batch only when it is empty"
        );
        // SAFETY: spilled batches are blocks of ours that only this heap uses.
        let count = unsafe { (*batch).count };
        // A batch holds at most the capacity its bin had when it spilled. A bin shrinks only at a
        // maintenance step that gives the batches of its class back, or when the heap empties its
        // caches, which gives them back first.
        assert!(count <= usize::from(bin.capacity.get()));
        let first = bin.top.get().wrapping_sub(count);
        // SAFETY: the bin is empty, so the `count` slots below its end are free, and the batch
        // holds `count` blocks.
        unsafe {
            ptr::copy_nonoverlapping((&raw const (*batch).blocks).cast(), first, count);
        }
        bin.top.set(first);
        count!(self, BlocksUnspilled, count);
        lists.unspilled.set(true);
        self.private
            .spilled
            .set(self.private.spilled.get() - count * class.block_size());
        // SAFETY: as above.
        lists.spill.set(unsafe { (*batch).next });
        self.free_batch(region, batch);
        true
    }

    /// Gives every spilled batch of `class` back: its blocks go to their slabs or owners as
    /// [`give_back`](Self::give_back) sends them, `directly` or through the outboxes, and the
    /// batches themselves to their slab.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    unsafe fn return_spill(&self, region: &Region<'_>, class: Class, directly: bool) {
        let lists = self.lists(class);
        loop {
            let batch = lists.spill.get();
            if batch.is_null() {
                return;
            }
            // SAFETY: spilled batches are blocks of ours that only this heap uses, and each holds
            // `count` distinct in-use blocks of the class.
            let blocks = unsafe {
                lists.spill.set((*batch).next);
                core::slice::from_raw_parts(
                    (&raw const (*batch).blocks).cast::<*mut Block>(),
                    (*batch).count,
                )
            };
            self.private
                .spilled
                .set(self.private.spilled.get() - blocks.len() * class.block_size());
            #[cfg(feature = "mailloc-metrics")]
            self.bin(BATCH_CLASS).frees.add(1);
            // SAFETY: the blocks are in use and ours to give back, and the batch is not read again.
            unsafe {
                self.give_back(region, class, blocks, directly);
                self.give_back(region, BATCH_CLASS, &[batch.cast()], true);
            }
        }
    }

    /// Frees a batch that a refill emptied, without spilling or reading the inbox.
    fn free_batch(&self, region: &Region<'_>, batch: *mut Batch) {
        #[cfg(feature = "mailloc-metrics")]
        self.bin(BATCH_CLASS).frees.add(1);
        if !self.push(BATCH_CLASS, batch.cast()) {
            // SAFETY: a batch is an in-use block of one of this heap's slabs of `BATCH_CLASS`,
            // which is given up here.
            unsafe { self.free_to_slab(region, batch.cast(), BATCH_CLASS) };
        }
    }

    /// Handles a slab with no live blocks. Its chunks are returned unless it is the only active
    /// slab of its class, in which case it is kept for the next allocation.
    fn retire(&self, region: &Region<'_>, slab: Owned<'_>) {
        debug_assert_eq!(slab.used(), 0);
        let sole_active =
            slab.list() == List::Active && slab.prev().is_null() && slab.next().is_null();
        if !sole_active {
            self.release(region, slab);
        }
    }

    /// Returns an empty slab's chunks to the chunk allocator.
    fn release(&self, region: &Region<'_>, slab: Owned<'_>) {
        self.unlink(slab);
        count!(self, SlabsReleased, 1);
        #[cfg(feature = "mailloc-metrics")]
        self.lists(slab.class()).slabs.sub(1);
        let first = region.chunk_index(slab.start());
        let chunks = slab.class().slab_chunks();
        if slab.was_filled() {
            self.private
                .held
                .set(self.private.held.get().saturating_sub(chunks));
            let filled = &self.lists(slab.class()).filled;
            filled.set(filled.get().saturating_sub(1));
        }
        // A slab names its maker only while the maker owns it, which lets the validator of any
        // heap read the record before it reads the rest of the descriptor.
        #[cfg(any(test, feature = "fuzz"))]
        slab.set_maker(None);
        region.free_chunks(first, chunks);
        region.purge_if_due();
        // Prefer the lowest free word of the home part next time, so slabs stay packed towards the
        // bottom of it.
        if region
            .home(self.slab_part(region, Class::from_index(0)))
            .contains(&(first / 64))
        {
            self.private
                .cursor
                .set(self.private.cursor.get().min(first / 64));
        }
    }

    /// Hands back everything this heap holds outside its slabs, then every empty slab.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim.
    pub(crate) unsafe fn flush(&self, region: &Region<'_>) {
        // SAFETY: forwarded.
        unsafe { self.empty_caches(region) };
        for index in 0..CLASSES {
            let class = Class::from_index(index);
            // Only the first active slab of a class can be empty. A slab that empties is
            // released unless it is the only active one, a slab that had run out joins the back
            // when a block comes back, and a fresh slab is added only when no active slab is
            // left. A slab on no list has no free block.
            // SAFETY: slabs on our active list are ours.
            if let Some(slab) = unsafe { self.lists(class).active.get().as_ref() } {
                // SAFETY: as above.
                let slab = unsafe { slab.owned() };
                if slab.used() == 0 {
                    self.release(region, slab);
                }
            }
        }
    }

    /// Claims a run from the region on a cache miss. Keeping the retry out of line
    /// saves the cache hit from having to preserve registers across a flush.
    ///
    /// When a sparse request skipped a matching cached block that touches a huge-page zone, it
    /// probes only its preferred small-page part (without waiting on unrelated purge passes)
    /// before falling back to that cached block. That avoids claiming fresh huge-page chunks (and
    /// fragmenting the huge-page zone) when the small-page zone has no immediately free run and an
    /// aligned cached block of the same size is already held.
    ///
    /// # Safety
    ///
    /// As for [`alloc_whole`](Self::alloc_whole).
    #[inline(never)]
    unsafe fn claim_whole(&self, dense: bool, chunks: usize, align: usize) -> (*mut u8, bool) {
        // SAFETY: the claim keeps the region alive.
        let region = unsafe { self.region() };
        // Dense whole runs pack together on huge pages once the heap is big; runs of at least one
        // huge page use them regardless of heap size. Sparse runs stay in the small-page zone.
        // Evaluate `is_big` on every miss (including sparse misses with a fallback) so the
        // heap-size hysteresis state stays current.
        let preferred_part = || {
            let huge = chunks >= HUGE_PAGE_CHUNKS || (self.is_big() && dense);
            region.part(self.private.node.get(), huge)
        };
        if let Some(slot) = (!dense).then(|| self.find_kept(chunks, align)).flatten() {
            debug_assert!(chunks < HUGE_PAGE_CHUNKS);
            let part = preferred_part();
            if let Some((first, zeroed)) =
                region.try_alloc_chunks_in_part_zeroed(chunks, align, 0, part)
            {
                self.note_huge_alloc(chunks);
                region.set_huge(first, chunks);
                return (region.chunk_ptr(first), zeroed);
            }
            let block = self.private.kept[slot].replace(Kept::NONE);
            self.mark_kept_reused(chunks, true);
            count!(self, HugeCacheHits, 1);
            self.note_huge_alloc(chunks);
            return (region.chunk_ptr(block.first), false);
        }

        let claim = || region.alloc_chunks_zeroed(chunks, align, 0, preferred_part());

        // A flush may free enough chunks for the request and change the heap's size.
        let Some((first, zeroed)) = claim().or_else(|| {
            // SAFETY: the caller holds the claim.
            unsafe { self.flush(region) };
            claim()
        }) else {
            return (ptr::null_mut(), false);
        };

        // Publish the length so a free without a layout can return the whole run.
        self.note_huge_alloc(chunks);
        region.set_huge(first, chunks);
        (region.chunk_ptr(first), zeroed)
    }

    /// Returns the index of the first kept block of `chunks` chunks aligned to `align` chunks.
    fn find_kept(&self, chunks: usize, align: usize) -> Option<usize> {
        self.private.kept.iter().position(|kept| {
            let block = kept.get();
            block.chunks == chunks && block.first & (align - 1) == 0
        })
    }

    /// Records that a huge block of `chunks` chunks was handed out.
    fn note_huge_alloc(&self, chunks: usize) {
        self.private.runs.set(self.private.runs.get() + chunks);
        count!(self, HugeAllocs, 1);
        count!(self, HugeBytesAllocated, chunks << CHUNK_SHIFT);
    }

    /// Marks the kept huge blocks of `chunks` chunks whose zone is eligible as wanted.
    fn mark_kept_reused(&self, chunks: usize, allow_huge: bool) {
        for kept in &self.private.kept {
            let block = kept.get();
            if block.chunks == chunks && (allow_huge || !block.huge_zone) {
                kept.set(Kept {
                    reused: true,
                    ..block
                });
            }
        }
    }

    fn push_front(&self, slab: Owned<'_>) {
        let lists = self.lists(slab.class());
        let head = &lists.active;
        let old = head.get();
        slab.set_prev(ptr::null());
        slab.set_next(old);
        // SAFETY: slabs on our lists are ours.
        if let Some(old) = unsafe { old.as_ref() } {
            // SAFETY: as above.
            unsafe { old.owned() }.set_prev(slab.slab());
        }
        head.set(slab.slab());
        if old.is_null() {
            lists.active_last.set(slab.slab());
        }
        slab.set_list(List::Active);
    }

    /// Puts a slab that is on no list at the back of the active list.
    ///
    /// A slab that becomes active again usually has a single free block. Refills keep using the
    /// slab at the front until it runs dry, and by the time the returning slab gets its turn it has
    /// collected many more blocks. At the front it would be drained and parked again after nearly
    /// every free. It would also stand ahead of an empty slab that was kept, which
    /// [`flush`](Self::flush) only looks for at the front.
    fn push_back(&self, slab: Owned<'_>) {
        let lists = self.lists(slab.class());
        let last = lists.active_last.get();
        // SAFETY: slabs on our lists are ours.
        let Some(last) = (unsafe { last.as_ref() }) else {
            return self.push_front(slab);
        };
        slab.set_prev(ptr::from_ref(last));
        slab.set_next(ptr::null());
        // SAFETY: as above.
        unsafe { last.owned() }.set_next(slab.slab());
        lists.active_last.set(slab.slab());
        slab.set_list(List::Active);
    }

    fn unlink(&self, slab: Owned<'_>) {
        // Only an active slab is linked.
        if slab.list() != List::Active {
            slab.set_list(List::None);
            return;
        }
        let lists = self.lists(slab.class());
        let (prev, next) = (slab.prev(), slab.next());
        // SAFETY: neighbours on our lists are ours.
        match unsafe { prev.as_ref() } {
            // SAFETY: as above.
            Some(prev) => unsafe { prev.owned() }.set_next(next),
            None => lists.active.set(next),
        }
        // SAFETY: as above.
        if let Some(next) = unsafe { next.as_ref() } {
            // SAFETY: as above.
            unsafe { next.owned() }.set_prev(prev);
        } else {
            lists.active_last.set(prev);
        }
        slab.set_prev(ptr::null());
        slab.set_next(ptr::null());
        slab.set_list(List::None);
    }

    /// Checks every structural invariant of this heap and panics on a violation. Every block it
    /// finds outside a slab goes into `seen`, which must not hold it already.
    ///
    /// It walks the active lists, the chunks in use, bins, outboxes and the inbox, so it is for
    /// tests. Each slab's counter must match its free list, a slab with free blocks must be active
    /// and an exhausted one on no list, an empty slab must be the first active one of its class,
    /// every block in a bin must be of the bin's class and may belong to another heap only if the
    /// class allows that, and every block in an outbox or in the inbox must belong to the heap it
    /// is for.
    /// An active slab must name this heap as its maker, and each chunk of a slab this heap made
    /// must have this heap's entry for the slab's class. The slabs it finds that were filled once
    /// must be as many, per class, as the heap counts, and take up the chunks it counts as held.
    ///
    /// # Safety
    ///
    /// The caller must hold the claim on this slot and must not run it concurrently with remote
    /// frees, which would change the inbox under the walk.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) unsafe fn validate(&self, seen: &mut std::collections::BTreeSet<usize>) {
        // SAFETY: the caller holds the claim.
        let region = unsafe { self.region() };
        let id = self.private.id.get();
        let mut claim = |block: *mut Block, what: &str| {
            assert!(
                seen.insert(block.addr()),
                "block {block:p} appears twice, last in {what}"
            );
        };
        let check = |block: *mut Block, what: &str| -> Entry {
            assert!(
                region.contains(block.cast()),
                "{what} holds a block outside the region"
            );
            let entry = self.entry_of(block.cast());
            let class = entry.class();
            let first = region.chunk_index(block.cast()) & !(class.slab_chunks() - 1);
            let offset = block.addr() - region.chunk_ptr(first).addr();
            assert!(
                offset.is_multiple_of(class.block_size())
                    && offset / class.block_size() < class.blocks_per_slab(),
                "{what} holds a pointer that is not a block of its slab"
            );
            if entry.owner() == id {
                // SAFETY: the slab is ours.
                let slab = unsafe {
                    region
                        .slab_of(NonNull::new_unchecked(block.cast()), class)
                        .owned()
                };
                assert!(
                    !slab.is_free(block.cast()),
                    "{what} holds a block its slab counts as free"
                );
            }
            entry
        };
        // The descriptor of a slab's first chunk records the heap that made it, apart from the
        // chunk map. Only the holder of that heap's claim sets the record, after it takes the
        // chunks, and clears it, before it gives them back. So the chunks in use whose record
        // names this heap start exactly the slabs it holds, whatever other heaps do with their
        // chunks meanwhile, and of any other descriptor only the record is read. An exhausted
        // slab is on no list, so only this scan finds it.
        let mut filled = [0_u32; CLASSES];
        let mut held = 0;
        for first in region.chunks_in_use() {
            let slab = region.slab(first);
            if slab.maker() != Some(id) {
                continue;
            }
            // SAFETY: this heap made the slab and has not released it, so it owns it.
            let owned = unsafe { slab.owned() };
            let class = owned.class();
            for chunk in first..first + class.slab_chunks() {
                let entry = region.entry(chunk);
                assert_eq!(
                    entry.owner(),
                    id,
                    "the chunk map disagrees with the heap that made a slab"
                );
                assert_eq!(
                    entry,
                    Entry::new(id, class),
                    "the chunk map disagrees with a slab"
                );
            }
            let list = owned.list();
            assert_ne!(list, List::None, "slab is on the wrong list");
            assert_eq!(
                owned.is_exhausted(),
                list == List::Full,
                "a slab with free blocks must be active and an exhausted one full"
            );
            assert_eq!(
                owned.start(),
                region.chunk_ptr(first),
                "a slab is not at its start"
            );
            // The walk of the active list below checks an active slab.
            if list == List::Active {
                continue;
            }
            assert!(
                owned.prev().is_null() && owned.next().is_null(),
                "an exhausted slab is linked"
            );
            assert!(owned.was_filled(), "an exhausted slab was never filled");
            assert_ne!(owned.used(), 0, "an empty slab is on no list");
            owned.check();
            filled[class.index()] += 1;
            held += class.slab_chunks();
        }
        let mut spilled = 0;
        let mut grown = 0;
        for index in 0..CLASSES {
            let class = Class::from_index(index);
            let lists = &self.private.classes[index];
            let mut prev: *const Slab = ptr::null();
            let mut current = lists.active.get();
            // SAFETY: slabs on our lists are ours.
            while let Some(slab) = unsafe { current.as_ref() } {
                // SAFETY: as above.
                let owned = unsafe { slab.owned() };
                assert_eq!(owned.list(), List::Active, "slab is on the wrong list");
                assert_eq!(owned.class(), class, "slab is on the wrong class");
                assert!(ptr::eq(owned.prev(), prev), "broken back link");
                let entry = self.entry_of(owned.start());
                assert_eq!(
                    entry,
                    Entry::new(id, class),
                    "the chunk map disagrees with a slab"
                );
                assert_eq!(
                    slab.maker(),
                    Some(id),
                    "an active slab does not name this heap as its maker"
                );
                assert!(!owned.is_exhausted(), "an exhausted slab is active");
                assert!(
                    owned.used() != 0 || prev.is_null(),
                    "an empty slab is kept behind another active slab"
                );
                owned.check();
                if owned.was_filled() {
                    filled[index] += 1;
                    held += class.slab_chunks();
                }
                prev = current;
                current = owned.next();
            }
            assert!(
                ptr::eq(lists.active_last.get(), prev),
                "wrong last active slab"
            );
            assert_eq!(
                filled[index],
                lists.filled.get(),
                "the filled slabs of a class disagree with the count"
            );
            let bin = &self.private.bins[index];
            assert!(
                self.bin_len(class) <= usize::from(bin.capacity.get()),
                "a bin is over capacity"
            );
            grown += (usize::from(bin.capacity.get()) - class.bin_initial()) * class.block_size();
            let mut slot = bin.top.get();
            for _ in 0..self.bin_len(class) {
                // SAFETY: slots from the top to the end of a bin hold blocks.
                let block = unsafe { *slot };
                let entry = check(block, "a bin");
                assert_eq!(entry.class(), class, "a bin holds a block of another class");
                assert!(
                    entry.owner() == id || bin.anywhere.get(),
                    "a bin holds another heap's block of a class that must go home"
                );
                claim(block, "a bin");
                slot = slot.wrapping_add(1);
            }
            let mut batch = lists.spill.get();
            while !batch.is_null() {
                assert_eq!(check(batch.cast(), "a spill").class(), BATCH_CLASS);
                claim(batch.cast(), "a spill");
                // SAFETY: spilled batches are blocks of ours, each holding `count` blocks.
                let blocks = unsafe { &(&(*batch).blocks)[..(*batch).count] };
                assert!(
                    !blocks.is_empty() && class != BATCH_CLASS,
                    "a spilled batch is wrong"
                );
                for &block in blocks {
                    let entry = check(block, "a spill");
                    assert_eq!(
                        entry.class(),
                        class,
                        "a spill holds a block of another class"
                    );
                    assert!(
                        entry.owner() == id || bin.anywhere.get(),
                        "a spill holds another heap's block of a class that must go home"
                    );
                    claim(block, "a spill");
                    spilled += class.block_size();
                }
                // SAFETY: as above.
                batch = unsafe { (*batch).next };
            }
        }
        assert_eq!(
            spilled,
            self.private.spilled.get(),
            "the spill budget disagrees"
        );
        assert_eq!(
            grown,
            self.private.grown.get(),
            "the growth budget disagrees"
        );
        assert_eq!(
            held,
            self.private.held.get(),
            "the chunks of filled slabs disagree with the count"
        );
        let mut kept_bytes = 0;
        for kept in &self.private.kept {
            let block = kept.get();
            if block.chunks == 0 {
                continue;
            }
            kept_bytes += block.chunks << CHUNK_SHIFT;
            assert_eq!(
                region.entry(block.first).huge_chunks(),
                Some(block.chunks),
                "a kept block's chunk map entry disagrees with its length"
            );
            assert_eq!(
                block.huge_zone,
                block.chunks < HUGE_PAGE_CHUNKS
                    && region.touches_huge_zone(block.first, block.chunks),
                "a kept block's huge_zone flag disagrees with the region"
            );
        }
        assert!(
            kept_bytes <= HUGE_CACHE_BYTES,
            "kept blocks exceed the cache budget"
        );
        for outbox in &self.private.outboxes {
            let message = outbox.message.get();
            if message.is_null() {
                continue;
            }
            assert_eq!(check(message.cast(), "an outbox").class(), MESSAGE_CLASS);
            claim(message.cast(), "an outbox");
            // SAFETY: the message is ours until it is posted.
            let blocks = unsafe { &(&(*message).blocks)[..(*message).count as usize] };
            assert!(
                blocks.len() < MESSAGE_BLOCKS,
                "a full message was not posted"
            );
            // SAFETY: as above.
            let class = unsafe { (*message).class };
            assert!(
                blocks.is_empty() ||
                    class == MIXED ||
                    blocks.iter().all(
                        |&block| self.entry_of(block.cast()).class().index() == class as usize
                    ),
                "a message of one class holds a block of another"
            );
            for &block in blocks {
                let entry = check(block, "an outbox");
                assert_eq!(
                    entry.owner(),
                    outbox.dest.get(),
                    "an outbox holds a block for another heap"
                );
                assert_ne!(entry.owner(), id, "an outbox holds a block of this heap");
                claim(block, "an outbox");
            }
        }
        let mut node = self
            .shared
            .inbox
            .load(Ordering::Acquire)
            .map_addr(|addr| addr & !HELD);
        while !node.is_null() {
            let raw = node.map_addr(|addr| addr & !SINGLE);
            if node.addr() & SINGLE != 0 {
                assert_eq!(
                    check(raw, "the inbox").owner(),
                    id,
                    "a block was sent to the wrong heap"
                );
                claim(raw, "the inbox");
            } else {
                let message = raw.cast::<Message>();
                claim(raw, "the inbox");
                // SAFETY: nothing frees remotely while this runs, so the inbox is stable.
                for &block in unsafe { &(&(*message).blocks)[..(*message).count as usize] } {
                    assert_eq!(
                        check(block, "the inbox").owner(),
                        id,
                        "a message went astray"
                    );
                    claim(block, "the inbox");
                }
            }
            // SAFETY: as above.
            node = unsafe { (*raw).next };
        }
    }
}

/// A claimed heap, which is one thread's handle for allocating from a [`Region`].
///
/// A heap is the unit of single-threaded access. It is `Send`, so it can move between threads, but
/// it is not `Sync`. Dropping it releases its slot and its slabs to the next claimant. Get one from
/// [`Region::heap`].
///
/// Blocks are not tied to the heap that allocated them. Any heap, or the region itself through
/// [`Region::dealloc`], can free them.
/// ```
/// use commonware_allocator::mailloc::{Capacity, Config, Mapping};
/// use core::alloc::Layout;
///
/// let mapping = Mapping::new(&Config::new().capacity(Capacity::Fixed(64 << 20)).max_heaps(4))?;
/// let region = mapping.region();
/// let heap = region.heap().expect("a free heap");
///
/// let layout = Layout::new::<[u64; 8]>();
/// let block = heap.alloc(layout).expect("memory");
/// // SAFETY: the block came from this region with this layout and is not used again.
/// unsafe { heap.dealloc(block, layout) };
/// # Ok::<(), commonware_allocator::mailloc::Error>(())
/// ```
#[derive(Debug)]
pub struct Heap<'r> {
    region: &'r Region<'r>,
    data: &'r HeapData,
    /// Heaps are used from one thread at a time.
    _not_sync: PhantomData<Cell<()>>,
}

// A heap moves between threads with its claim, as its docs promise, and its fields make it `Send`.
const _: () = {
    const fn is_send<T: Send>() {}
    is_send::<Heap<'static>>();
};

impl<'r> Heap<'r> {
    /// Wraps a slot that the caller has just claimed.
    pub(crate) const fn new(region: &'r Region<'r>, data: &'r HeapData) -> Self {
        Self {
            region,
            data,
            _not_sync: PhantomData,
        }
    }

    /// The region this heap allocates from.
    pub const fn region(&self) -> &'r Region<'r> {
        self.region
    }

    /// Allocates memory for `layout`, or returns `None` if the region has no room or the layout
    /// is not supported (alignment above [`MAX_ALIGN`](crate::mailloc::MAX_ALIGN)).
    ///
    /// The memory is uninitialised. Zero-sized layouts are served like one-byte ones.
    #[inline]
    pub fn alloc(&self, layout: Layout) -> Option<NonNull<u8>> {
        // SAFETY: this handle holds the claim.
        NonNull::new(unsafe { self.data.alloc(layout) })
    }

    /// As [`alloc`](Self::alloc), but the memory is zeroed.
    pub fn alloc_zeroed(&self, layout: Layout) -> Option<NonNull<u8>> {
        // SAFETY: this handle holds the claim.
        NonNull::new(unsafe { self.data.alloc_zeroed(layout) })
    }

    /// Frees a block.
    ///
    /// # Safety
    ///
    /// `ptr` must have been returned by [`alloc`](Self::alloc),
    /// [`alloc_zeroed`](Self::alloc_zeroed) or [`realloc`](Self::realloc) on this region with
    /// exactly `layout`, and must not be used or freed again.
    #[inline]
    pub unsafe fn dealloc(&self, ptr: NonNull<u8>, layout: Layout) {
        // SAFETY: this handle holds the claim, and the caller vouches for the block.
        unsafe { self.data.dealloc(ptr, layout) };
    }

    /// Frees a block without its layout, and ignores a pointer outside the region.
    ///
    /// # Safety
    ///
    /// A pointer inside the region must be the start of a live block of it, and must not be used
    /// or freed again.
    pub unsafe fn free_unsized(&self, ptr: NonNull<u8>) {
        // SAFETY: this handle holds the claim, and the caller vouches for the block.
        unsafe { self.data.free_unsized(ptr) };
    }

    /// Resizes a block, returning `None` (and leaving the block untouched) if there is no room.
    ///
    /// A block of a slab stays where it is while the new size fits in it and fills at least half
    /// of it. A block of whole chunks that shrinks gives back the chunks past its new end, and one
    /// that grows takes the chunks right after it if they are free. Otherwise the contents are
    /// copied to a new block.
    ///
    /// # Safety
    ///
    /// `ptr` must be a live block of this region allocated with exactly `old`, and `new_size` must
    /// be non-zero and, rounded up to `old.align()`, at most `isize::MAX`.
    pub unsafe fn realloc(
        &self,
        ptr: NonNull<u8>,
        old: Layout,
        new_size: usize,
    ) -> Option<NonNull<u8>> {
        // SAFETY: this handle holds the claim, and the caller vouches for the block and size.
        NonNull::new(unsafe { self.data.realloc(ptr, old, new_size) })
    }

    /// Makes this heap take its chunks from the part of the region of NUMA node `node`, as if its
    /// thread had started there.
    #[cfg(test)]
    pub(crate) fn settle_on(&self, node: usize) {
        self.data.settle_on(self.region, node);
    }

    /// Checks the heap's structural invariants. See `HeapData::validate`.
    #[cfg(test)]
    pub(crate) fn validate(&self) {
        self.validate_into(&mut std::collections::BTreeSet::new());
    }

    /// Checks the heap's structural invariants, adding every block found outside a slab to `seen`,
    /// which must not hold it already. Checking several heaps into one set finds a block held
    /// twice.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn validate_into(&self, seen: &mut std::collections::BTreeSet<usize>) {
        // SAFETY: this handle holds the claim. Tests do not free remotely while it runs.
        unsafe { self.data.validate(seen) };
    }

    /// Gives up this handle without releasing the claim, which the caller takes over. The slot
    /// stays claimed until [`give_up`](HeapData::give_up) is called on it.
    #[cfg(not(feature = "loom"))]
    pub(crate) const fn leak(self) -> &'r HeapData {
        let data = self.data;
        core::mem::forget(self);
        data
    }

    /// Hands back every block this heap holds outside its slabs, then every empty slab, so that
    /// other heaps (and large allocations) can use the memory. [`Region::trim`] does this for every
    /// idle heap.
    pub fn flush(&self) {
        // SAFETY: this handle holds the claim.
        unsafe { self.data.flush(self.region) };
    }
}

impl Drop for Heap<'_> {
    fn drop(&mut self) {
        // SAFETY: this handle holds the claim.
        unsafe { self.data.give_up() };
    }
}

#[cfg(all(test, not(feature = "loom")))]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use crate::mailloc::{
        MAX_ALIGN,
        chunks::CHUNK_SIZE,
        size_class::MIN_ALIGN,
        testing::{Harness, Rng, TestRegion, iterations, random_traffic},
    };
    use core::{
        alloc::Layout,
        mem::{MaybeUninit, align_of, offset_of, size_of},
        ptr::NonNull,
        slice,
    };
    use std::vec::Vec;

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    /// How much of the region is in use, in bytes.
    fn used(region: &Region<'_>) -> usize {
        let stats = region.stats();
        stats.capacity - stats.free
    }

    fn alloc_many(heap: &Heap<'_>, layout: Layout, count: usize) -> Vec<NonNull<u8>> {
        (0..count)
            .map(|_| heap.alloc(layout).expect("region has room"))
            .collect()
    }

    /// Frees blocks through `heap`.
    fn free_all(heap: &Heap<'_>, layout: Layout, blocks: Vec<NonNull<u8>>) {
        for block in blocks {
            // SAFETY: the blocks were allocated with this layout and are freed once.
            unsafe { heap.dealloc(block, layout) };
        }
    }

    /// Whether anything waits in the inbox of `heap`.
    fn has_mail(heap: &Heap<'_>) -> bool {
        heap.data.has_mail()
    }

    /// A size whose class shares cache lines between blocks, so its blocks always go home.
    const HOMEBOUND: usize = 100;

    /// A size whose class never shares a line, so any heap may reuse its blocks.
    const ANYWHERE: usize = 256;

    #[test]
    fn the_test_sizes_fall_on_both_sides_of_the_reuse_rule() {
        assert!(!Class::for_size(HOMEBOUND).reusable_anywhere());
        assert!(Class::for_size(ANYWHERE).reusable_anywhere());
        assert!(
            reusable_anywhere(MESSAGE_CLASS),
            "messages are recycled by whoever reads them"
        );
    }

    #[test]
    fn a_table_lookup_finds_the_bin_of_the_class_of_the_layout() {
        for size in 0..=TABLE_MAX {
            for align in [1, STEP, MIN_ALIGN] {
                let Some(Request::Small(class)) = classify(layout(size, align)) else {
                    panic!()
                };
                let offset = BIN_OFFSETS[HeapData::table_step(size, align > STEP)];
                assert_eq!(
                    usize::from(offset),
                    class.index() * BIN_SIZE,
                    "{size} {align}"
                );
            }
        }
    }

    #[test]
    fn a_heap_slot_keeps_what_other_threads_write_on_its_own_line() {
        let line = align_of::<CacheLine>();
        assert_eq!(align_of::<HeapData>(), line);
        assert_eq!(offset_of!(HeapData, shared) % line, 0);
        assert_eq!(offset_of!(HeapData, private) % line, 0);
        assert_ne!(offset_of!(HeapData, shared), offset_of!(HeapData, private));
        assert_eq!(size_of::<HeapData>() % line, 0);
    }

    #[test]
    fn blocks_are_distinct_aligned_and_keep_their_contents() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let mut harness = Harness::new(&region, 1);
        let mut rng = Rng::new(1);
        for _ in 0..iterations(2_000) {
            harness.alloc(0, rng.between(1, 3000), 1 << rng.below(8));
        }
        harness.finish();
    }

    #[test]
    fn a_freed_block_is_the_next_one_handed_out() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        for size in [16, HOMEBOUND, ANYWHERE, 5000, 100_000] {
            let layout = layout(size, 8);
            let block = heap.alloc(layout).unwrap();
            // SAFETY: allocated just above with this layout.
            unsafe { heap.dealloc(block, layout) };
            assert_eq!(heap.alloc(layout), Some(block), "{size}");
        }
    }

    #[test]
    fn allocation_and_free_in_a_loop_never_grows_the_region() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(200, 8);
        let block = heap.alloc(layout).unwrap();
        // SAFETY: allocated just above with this layout.
        unsafe { heap.dealloc(block, layout) };
        let baseline = used(&region);
        for _ in 0..iterations(10_000) {
            let block = heap.alloc(layout).unwrap();
            // SAFETY: as above.
            unsafe { heap.dealloc(block, layout) };
        }
        assert_eq!(used(&region), baseline);
    }

    #[test]
    fn empty_slabs_go_back_except_one_and_flush_returns_the_rest() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(64, 8);
        // 64-byte blocks are 1024 to a slab, so this spans three slabs.
        let blocks = alloc_many(&heap, layout, 3000);
        assert_eq!(used(&region), 3 * CHUNK_SIZE);

        free_all(&heap, layout, blocks);
        // The bin keeps a few blocks, which may hold a second slab, and one empty slab is kept.
        assert!(
            used(&region) <= 2 * CHUNK_SIZE,
            "empty slabs should be released"
        );
        heap.validate();
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn a_slab_that_gets_a_block_back_stays_behind_an_empty_one() {
        let test = TestRegion::new(64, 1);
        let region = test.region();
        // Blocks of 8 KiB are 8 to a slab of one chunk.
        let layout = layout(8192, 8);
        let heap = region.heap().unwrap();
        let mut blocks = alloc_many(&heap, layout, 8);
        let extra = heap.alloc(layout).unwrap();
        // SAFETY: the block is live with this layout and is freed once.
        unsafe { heap.dealloc(extra, layout) };
        // Giving the heap up empties its bin, which leaves the first slab full and the second
        // one empty and kept.
        drop(heap);
        let heap = region.heap().unwrap();
        assert_eq!(used(&region), 2 * CHUNK_SIZE);
        // A block of the full slab goes back, and the slab joins the active list.
        // SAFETY: as above.
        unsafe { heap.dealloc(blocks.pop().unwrap(), layout) };
        drop(heap);
        let heap = region.heap().unwrap();
        heap.validate();
        heap.flush();
        assert_eq!(used(&region), CHUNK_SIZE, "a flush left an empty slab");
        heap.validate();
        free_all(&heap, layout, blocks);
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    /// The block size of the spill tests. Their bursts are multiples of the class's largest bin,
    /// 2048 blocks of 64 bytes, which take Miri many minutes, so under Miri they use 2 KiB blocks,
    /// whose bin holds 64.
    const SPILL_SIZE: usize = if cfg!(miri) { 2048 } else { 64 };

    #[test]
    fn a_burst_bigger_than_the_bin_spills_and_the_next_burst_takes_it_back() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(SPILL_SIZE, 8);
        let burst = 4 * Class::for_size(SPILL_SIZE).bin_max();
        // Bursts that alternate with refills grow the bin to its largest, and only then does an
        // overflow spill.
        for _ in 0..8 {
            let blocks = alloc_many(&heap, layout, burst);
            free_all(&heap, layout, blocks);
        }
        heap.validate();
        assert!(
            heap.data.private.spilled.get() > 0,
            "an overflowing bin spills"
        );
        let slabs = used(&region);
        // The next burst takes the spilled blocks back before it touches a slab.
        let blocks = alloc_many(&heap, layout, burst);
        assert_eq!(
            used(&region),
            slabs,
            "the next burst reuses the last one's blocks"
        );
        heap.validate();
        free_all(&heap, layout, blocks);
        heap.flush();
        assert_eq!(heap.data.private.spilled.get(), 0);
        assert_eq!(
            used(&region),
            0,
            "a flush returns spilled blocks to their slabs"
        );
    }

    #[test]
    fn a_burst_bigger_than_the_spill_budget_keeps_no_batches() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(SPILL_SIZE, 8);
        let class = Class::for_size(SPILL_SIZE);
        for _ in 0..8 {
            let blocks = alloc_many(&heap, layout, 4 * class.bin_max());
            free_all(&heap, layout, blocks);
        }
        assert!(
            !heap.data.lists(class).spill.get().is_null(),
            "bursts that fit spill"
        );
        // Twice the budget: batches would pin a few blocks of every slab the burst freed.
        let burst = 2 * SPILL_BUDGET / class.block_size();
        let blocks = alloc_many(&heap, layout, burst);
        free_all(&heap, layout, blocks);
        heap.validate();
        assert!(
            heap.data.lists(class).spill.get().is_null(),
            "the burst outgrew the batches"
        );
        assert_eq!(heap.data.private.spilled.get(), 0);
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn spilled_batches_that_no_refill_takes_go_back_at_maintenance() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let (layout, other) = (layout(SPILL_SIZE, 8), layout(1024, 8));
        let class = Class::for_size(SPILL_SIZE);
        for _ in 0..8 {
            let blocks = alloc_many(&heap, layout, 4 * class.bin_max());
            free_all(&heap, layout, blocks);
        }
        assert!(!heap.data.lists(class).spill.get().is_null());
        // Refills of another class run maintenance steps, which return the idle class's batches.
        // Stopping as soon as they are back keeps the test short under Miri.
        for _ in 0..16 {
            if heap.data.lists(class).spill.get().is_null() {
                break;
            }
            let blocks = alloc_many(&heap, other, 16 * MAINTENANCE_INTERVAL as usize);
            free_all(&heap, other, blocks);
        }
        heap.validate();
        assert!(
            heap.data.lists(class).spill.get().is_null(),
            "idle batches go back"
        );
    }

    #[test]
    fn a_heap_that_only_frees_a_class_never_spills_it() {
        let test = TestRegion::new(128, 2);
        let region = test.region();
        let (owner, freer) = (region.heap().unwrap(), region.heap().unwrap());
        // Blocks of a class that is reusable anywhere stay in the freeing heap's bin, but that heap
        // never allocates them. Under Miri the largest such class and fewer bursts keep it short.
        let size = if cfg!(miri) { ANYWHERE } else { 64 };
        let layout = layout(size, 8);
        for _ in 0..if cfg!(miri) { 2 } else { 8 } {
            let blocks = alloc_many(&owner, layout, 4 * Class::for_size(size).bin_max());
            free_all(&freer, layout, blocks);
        }
        freer.validate();
        assert_eq!(
            freer.data.private.spilled.get(),
            0,
            "no refill would take a spill"
        );
        freer.flush();
        owner.flush();
    }

    #[test]
    fn a_full_bin_gives_back_its_older_half() {
        let test = TestRegion::new(16, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let class = Class::for_size(ANYWHERE);
        let layout = layout(ANYWHERE, 8);
        let blocks = alloc_many(&heap, layout, 4 * class.bin_max());
        let newest = *blocks.last().unwrap();
        free_all(&heap, layout, blocks);
        let capacity = usize::from(heap.data.private.bins[class.index()].capacity.get());
        assert!(
            capacity > class.bin_initial(),
            "a bin that runs dry and overflows grows"
        );
        let len = heap.data.bin_len(class);
        assert!(
            len > capacity / 2 && len <= capacity,
            "{len} blocks are left in the bin"
        );
        assert_eq!(heap.alloc(layout), Some(newest), "the newest blocks stay");
        heap.validate();
    }

    #[test]
    fn blocks_aligned_past_a_chunk_are_runs_that_start_on_their_alignment() {
        let test = TestRegion::new(320, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        // A freed run of two chunks that is not 2 MiB aligned stays in the heap's cache, where a
        // request of the same size that asks for 2 MiB must not take it.
        let loose = layout(2 * CHUNK_SIZE, 8);
        let kept = heap.alloc(loose).unwrap();
        assert!(!kept.as_ptr().addr().is_multiple_of(2 << 20));
        // SAFETY: the block is live with this layout.
        unsafe { heap.dealloc(kept, loose) };
        for align in [2 * CHUNK_SIZE, 2 << 20, MAX_ALIGN] {
            for size in [8, CHUNK_SIZE, 2 * CHUNK_SIZE] {
                let layout = layout(size, align);
                let block = heap.alloc(layout).unwrap();
                assert!(
                    block.as_ptr().addr().is_multiple_of(align),
                    "{size} aligned to {align}"
                );
                // SAFETY: the block holds `size` bytes.
                unsafe { block.as_ptr().write_bytes(1, size) };
                let grown_size = size + 3 * CHUNK_SIZE;
                // SAFETY: the block is live with this layout, and the new size is valid.
                let grown = unsafe { heap.realloc(block, layout, grown_size) }.unwrap();
                assert!(
                    grown.as_ptr().addr().is_multiple_of(align),
                    "a resize kept the alignment"
                );
                // A few bytes stand for all of them, which Miri would read one at a time.
                for at in [0, size / 2, size - 1] {
                    // SAFETY: the block holds at least `size` bytes.
                    let byte = unsafe { grown.as_ptr().add(at).read() };
                    assert_eq!(byte, 1, "byte {at} moved");
                }
                // SAFETY: the block is live with the grown layout.
                unsafe { heap.dealloc(grown, Layout::from_size_align(grown_size, align).unwrap()) };
            }
            let zeroed = heap.alloc_zeroed(layout(100, align)).unwrap();
            assert!(zeroed.as_ptr().addr().is_multiple_of(align));
            // SAFETY: the block holds 100 bytes.
            let bytes = unsafe { slice::from_raw_parts(zeroed.as_ptr(), 100) };
            assert!(bytes.iter().all(|&b| b == 0));
            // SAFETY: the block is live with this layout.
            unsafe { heap.dealloc(zeroed, layout(100, align)) };
        }
        // A free without a layout, as C's free does, tells the block from a slab block by its size.
        let block = heap.alloc(layout(100, 2 << 20)).unwrap();
        assert!(heap.data.usable_size(block).unwrap() > crate::mailloc::MAX_SMALL);
        // SAFETY: the block is live and not used again.
        unsafe { heap.free_unsized(block) };
        assert_eq!(
            heap.alloc(layout(8, MAX_ALIGN * 2)),
            None,
            "the limit is one bitmap word"
        );
        heap.validate();
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn huge_allocations_span_chunks_and_release_them() {
        let test = TestRegion::new(160, 1);
        let region = test.region();
        let mut harness = Harness::new(&region, 1);
        // The first spans nine chunks inside one bitmap word, the second needs two words.
        assert!(harness.alloc(0, 576 << 10, 1));
        assert!(harness.alloc(0, 5 << 20, 4096));
        assert_eq!(used(&region), (9 + 80) * CHUNK_SIZE);
        harness.finish();
    }

    #[test]
    fn blocks_freed_by_another_heap_go_home_and_are_reused_by_the_owner() {
        let test = TestRegion::new(128, 2);
        let region = test.region();
        let (owner, other) = (region.heap().unwrap(), region.heap().unwrap());
        let layout = layout(HOMEBOUND, 8);
        let blocks = alloc_many(&owner, layout, 500);

        free_all(&other, layout, blocks);
        other.flush();
        owner.validate();
        other.validate();
        let baseline = used(&region);
        let again = alloc_many(&owner, layout, 500);
        assert_eq!(
            used(&region),
            baseline,
            "the owner must recycle what the other heap freed"
        );
        free_all(&owner, layout, again);
    }

    #[test]
    fn a_heap_that_only_frees_takes_back_its_messages() {
        // Found by mimalloc-bench's xmalloc-test. A consumer sends blocks home in messages of its
        // own, which come back to it once read. A consumer that never allocates used to leave them
        // in its inbox and keep allocating new ones.
        let test = TestRegion::new(256, 2);
        let region = test.region();
        let (producer, consumer) = (region.heap().unwrap(), region.heap().unwrap());
        let layout = layout(HOMEBOUND, 8);
        for _ in 0..iterations(400) {
            let blocks = alloc_many(&producer, layout, 2000);
            free_all(&consumer, layout, blocks);
        }
        producer.validate();
        consumer.validate();
        assert!(
            used(&region) < 32 * CHUNK_SIZE,
            "{} chunks in use",
            used(&region) / CHUNK_SIZE
        );
    }

    #[test]
    fn a_heap_reuses_blocks_of_others_only_where_they_share_no_line() {
        let test = TestRegion::new(16, 2);
        let region = test.region();
        let (owner, other) = (region.heap().unwrap(), region.heap().unwrap());
        for (size, reused) in [(ANYWHERE, true), (HOMEBOUND, false)] {
            let layout = layout(size, 8);
            let block = owner.alloc(layout).unwrap();
            // SAFETY: allocated by the owner with this layout and freed once.
            unsafe { other.dealloc(block, layout) };
            let next = other.alloc(layout).unwrap();
            assert_eq!(next == block, reused, "{size}");
            owner.validate();
            other.validate();
        }
    }

    #[test]
    fn an_outbox_is_posted_when_its_message_fills_or_on_flush() {
        let test = TestRegion::new(16, 2);
        let region = test.region();
        let (owner, other) = (region.heap().unwrap(), region.heap().unwrap());
        let layout = layout(HOMEBOUND, 8);
        let blocks = alloc_many(&owner, layout, MESSAGE_BLOCKS + 1);
        let mut blocks = blocks.into_iter();
        free_all(
            &other,
            layout,
            blocks.by_ref().take(MESSAGE_BLOCKS - 1).collect(),
        );
        assert!(!has_mail(&owner), "a message is held back until it fills");
        free_all(&other, layout, blocks.by_ref().take(1).collect());
        assert!(has_mail(&owner), "a full message is posted");
        owner.validate();
        other.validate();

        free_all(&other, layout, blocks.collect());
        other.flush();
        let node = owner.data.shared.inbox.load(Ordering::Relaxed);
        assert_eq!(node.addr() & SINGLE, SINGLE, "one block is sent on its own");
        // The owner frees the messages, which belong to the other heap, and that heap takes them
        // back when it flushes.
        owner.flush();
        other.flush();
        assert_eq!(used(&region), 0, "everything came home and was released");
    }

    #[test]
    fn a_mixed_message_returns_each_block_to_its_bin() {
        // These seven classes go home on both architectures. One message has a full
        // group of four and a tail of three.
        let test = TestRegion::new(16, 2);
        let region = test.region();
        let (owner, other) = (region.heap().unwrap(), region.heap().unwrap());
        let blocks = [16, 24, 32, 40, 48, 56, 72].map(|size| {
            let layout = layout(size, 8);
            let block = owner.alloc(layout).unwrap();
            // SAFETY: the owner allocated this block with this layout and gives it up.
            unsafe { other.dealloc(block, layout) };
            (block, layout)
        });

        // Each block should be the next allocation of its size.
        other.flush();
        // SAFETY: the owner holds the claim and no other operation is in progress.
        assert!(unsafe { owner.data.read_mail(&region, false) });
        for (block, layout) in blocks {
            assert_eq!(owner.alloc(layout), Some(block));
        }
        owner.validate();
    }

    #[test]
    fn give_back_returns_a_contiguous_slab_after_a_short_leading_tail() {
        // A 96-byte slab holds 682 blocks with a 64-byte tail, so crossing a slab boundary
        // misses the endpoint probe even when both slabs occupy adjacent chunks.
        let test = TestRegion::new(8, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let class = Class::for_size(96);
        let cap = class.blocks_per_slab();
        let layout = layout(96, 8);
        let blocks = alloc_many(&heap, layout, cap + 128);

        // Build a batch with 10 trailing blocks of the first slab followed by 128 contiguous
        // blocks of the second slab.
        let batch: Vec<*mut Block> = blocks[cap - 10..]
            .iter()
            .map(|p| p.as_ptr().cast())
            .collect();
        CONTIGUOUS_TAKEN.with(|n| n.set(0));
        // SAFETY: the heap holds the claim and these blocks are distinct live blocks of `class`.
        unsafe { heap.data.give_back(&region, class, &batch, false) };
        assert_eq!(CONTIGUOUS_TAKEN.with(Cell::get), 128);
        heap.validate();

        // Return the remaining blocks of the first slab and verify every chunk is released.
        free_all(&heap, layout, blocks[..cap - 10].to_vec());
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn give_back_routes_an_interior_foreign_block_and_stops_probing() {
        // 128 B is reusable anywhere on both x86-64 and aarch64.
        let test = TestRegion::new(16, 2);
        let region = test.region();
        let (owner, other) = (region.heap().unwrap(), region.heap().unwrap());
        let class = Class::for_size(128);
        assert!(class.reusable_anywhere());
        let layout = layout(128, 8);
        let mine = alloc_many(&owner, layout, 128);
        let foreign = other.alloc(layout).unwrap();

        // Place a foreign block inside an otherwise contiguous run so the endpoint probe
        // succeeds and the full range scan rejects with Mismatch.
        let mut batch: Vec<*mut Block> = mine.iter().map(|p| p.as_ptr().cast()).collect();
        let replaced = core::mem::replace(&mut batch[5], foreign.as_ptr().cast());
        CONTIGUOUS_TAKEN.with(|n| n.set(0));
        // SAFETY: `owner` holds its claim and every block is live and of `class`.
        unsafe { owner.data.give_back(&region, class, &batch, true) };
        assert_eq!(CONTIGUOUS_TAKEN.with(Cell::get), 0);
        // SAFETY: `replaced` is a live block of `owner`.
        unsafe { owner.dealloc(NonNull::new(replaced.cast()).unwrap(), layout) };
        owner.validate();
        other.validate();
        owner.flush();
        other.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn a_message_for_another_heap_posts_what_the_outbox_holds() {
        let test = TestRegion::new(16, 3);
        let region = test.region();
        let heaps = [
            region.heap().unwrap(),
            region.heap().unwrap(),
            region.heap().unwrap(),
        ];
        // Ids 0 and 16 would share an outbox, but there are only three heaps, so make the third
        // heap's frees land in the outbox the first heap's use by freeing for two owners in turn.
        let layout = layout(HOMEBOUND, 8);
        let a = heaps[0].alloc(layout).unwrap();
        let b = heaps[1].alloc(layout).unwrap();
        // SAFETY: allocated with this layout and freed once.
        unsafe {
            heaps[2].dealloc(a, layout);
            heaps[2].dealloc(b, layout);
        }
        assert!(
            !has_mail(&heaps[0]) && !has_mail(&heaps[1]),
            "different outboxes hold them"
        );
        for heap in &heaps {
            heap.validate();
        }
        heaps[2].flush();
        assert!(has_mail(&heaps[0]) && has_mail(&heaps[1]));
    }

    #[test]
    fn formatting_a_region_does_not_read_state_owned_by_a_heap() {
        let test = TestRegion::new(8, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                heap.alloc(layout(8, 8)).unwrap();
            });
            // Miri flags this if formatting reads anything that only the heap's claimant may read.
            let _ = std::format!("{region:?}");
            let _ = std::format!("{test:?}");
        });
    }

    #[test]
    #[should_panic(expected = "at least one chunk")]
    fn a_test_region_needs_a_chunk() {
        let _ = TestRegion::new(0, 1);
    }

    #[test]
    fn an_exhausted_region_fails_cleanly_and_recovers() {
        let test = TestRegion::new(8, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(8192, 8);
        let mut blocks = Vec::new();
        while let Some(block) = heap.alloc(layout) {
            blocks.push(block);
        }
        // Eight one-chunk slabs of eight blocks each.
        assert_eq!(blocks.len(), 64);
        assert_eq!(region.stats().free, 0);
        assert!(heap.alloc(layout).is_none());

        free_all(&heap, layout, blocks.drain(..8).collect());
        assert!(heap.alloc(layout).is_some());
    }

    #[test]
    fn a_failed_allocation_reclaims_this_heaps_empty_slabs_and_retries() {
        // Nine chunks, so one small slab leaves eight, which cannot hold a nine-chunk request.
        let test = TestRegion::new(9, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let small = layout(16, 8);
        let block = heap.alloc(small).unwrap();
        // SAFETY: allocated above with this layout.
        unsafe { heap.dealloc(block, small) };
        assert_eq!(used(&region), CHUNK_SIZE, "the empty slab is retained");

        let huge = layout(9 * CHUNK_SIZE, 1);
        assert!(
            heap.alloc(huge).is_some(),
            "retained slabs must not block a large allocation"
        );
    }

    #[test]
    fn realloc_stays_in_place_within_a_class_and_copies_across_classes() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let old = layout(100, 8);
        let block = heap.alloc(old).unwrap();
        // SAFETY: the block holds 100 bytes.
        unsafe { block.as_ptr().write_bytes(0xAB, 100) };

        // SAFETY: the block is live with the layout given.
        let same = unsafe { heap.realloc(block, old, 104) }.unwrap();
        assert_eq!(same, block, "100 and 104 bytes share a size class");

        // SAFETY: the block is still live, now with the 104-byte layout.
        let grown = unsafe { heap.realloc(same, layout(104, 8), 5000) }.unwrap();
        assert_ne!(grown, block);
        // SAFETY: the grown block holds at least 100 initialised bytes.
        let copied = unsafe { core::slice::from_raw_parts(grown.as_ptr(), 100) };
        assert!(copied.iter().all(|&byte| byte == 0xAB));
        // SAFETY: allocated by the call above.
        unsafe { heap.dealloc(grown, layout(5000, 8)) };
    }

    #[test]
    fn a_block_that_shrinks_by_at_most_half_keeps_its_place_and_its_class() {
        let test = TestRegion::new(16, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let block = heap.alloc(layout(1000, 8)).unwrap();
        // SAFETY: the block is live with this layout.
        let same = unsafe { heap.realloc(block, layout(1000, 8), 600) }.unwrap();
        assert_eq!(
            same, block,
            "600 bytes waste less than half of a 1 KiB block"
        );
        // SAFETY: as above, now with 600 bytes.
        let moved = unsafe { heap.realloc(same, layout(600, 8), 300) }.unwrap();
        assert_ne!(moved, block, "300 bytes would waste more than half");
        // The kept block was freed with a 600-byte layout and still went back as a 1 KiB block.
        assert_eq!(heap.alloc(layout(1024, 8)), Some(block));
        heap.validate();
    }

    #[test]
    fn a_freed_huge_block_is_kept_for_the_next_request_of_its_size() {
        let test = TestRegion::new(320, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let big = layout(1 << 20, 8);
        let block = heap.alloc(big).unwrap();
        // SAFETY: allocated just above with this layout.
        unsafe { heap.dealloc(block, big) };
        assert_eq!(
            used(&region),
            16 * CHUNK_SIZE,
            "the block is kept, still claimed"
        );
        assert_eq!(heap.alloc(big), Some(block), "and handed out again");
        // SAFETY: as above.
        unsafe { heap.dealloc(block, big) };
        let other = layout(2 << 20, 8);
        let second = heap.alloc(other).unwrap();
        assert_ne!(second, block, "a request of another size does not take it");
        // SAFETY: as above.
        unsafe { heap.dealloc(second, other) };
        let giant = layout(12 << 20, 8);
        let third = heap.alloc(giant).unwrap();
        // SAFETY: as above.
        unsafe { heap.dealloc(third, giant) };
        assert_eq!(
            used(&region),
            48 * CHUNK_SIZE,
            "a block over 8 MiB is not kept"
        );
        heap.flush();
        assert_eq!(used(&region), 0, "a flush gives kept blocks back");
    }

    #[test]
    fn a_zeroed_run_reuses_a_dirty_block_and_retries_after_flushing_it() {
        // Even a small over-aligned request occupies two whole chunks.
        let test = TestRegion::new(4, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let aligned = layout(8, 2 * CHUNK_SIZE);
        let block = heap.alloc(aligned).unwrap();
        // SAFETY: the block is live with this layout until the free.
        unsafe {
            block.as_ptr().write(1);
            heap.dealloc(block, aligned);
        }

        // Reuse must clear the cached block before handing it out.
        let reused = heap.alloc_zeroed(aligned).unwrap();
        assert_eq!(reused, block);
        // SAFETY: the zeroed allocation is live with this layout until the free.
        unsafe {
            assert_eq!(reused.as_ptr().read(), 0);
            reused.as_ptr().write(1);
            heap.dealloc(reused, aligned);
        }

        // A run the size of the region can only fit after the cache is flushed.
        assert_eq!(used(&region), 2 * CHUNK_SIZE);
        let whole = heap.alloc_zeroed(layout(4 * CHUNK_SIZE, 8)).unwrap();
        let offset = block.as_ptr().addr() - whole.as_ptr().addr();
        // SAFETY: the whole region is now one live, zeroed allocation.
        let bytes = unsafe { slice::from_raw_parts(whole.as_ptr(), 4 * CHUNK_SIZE) };
        assert_eq!(bytes[offset], 0);
    }

    #[test]
    fn huge_blocks_shrink_in_place_and_grow_into_free_chunks() {
        let test = TestRegion::new(64, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let big = layout(20 * CHUNK_SIZE, 8);
        let block = heap.alloc(big).unwrap();
        assert_eq!(used(&region), 20 * CHUNK_SIZE);
        // SAFETY: the block is live with this layout.
        let shrunk = unsafe { heap.realloc(block, big, 12 * CHUNK_SIZE) }.unwrap();
        assert_eq!(
            (shrunk, used(&region)),
            (block, 12 * CHUNK_SIZE),
            "the tail goes back"
        );
        // SAFETY: as above, now with twelve chunks.
        let grown = unsafe { heap.realloc(shrunk, layout(12 * CHUNK_SIZE, 8), 18 * CHUNK_SIZE) };
        assert_eq!(grown, Some(block), "the chunks after the block were free");
        assert_eq!(used(&region), 18 * CHUNK_SIZE);
        // SAFETY: as above, now with eighteen chunks.
        unsafe { heap.dealloc(block, layout(18 * CHUNK_SIZE, 8)) };
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn heaps_take_chunks_from_their_own_node_first() {
        // Four bitmap words, two for each node.
        let test = TestRegion::with_nodes(256, 2, 2);
        let region = test.region();
        let (near, far) = (region.heap().unwrap(), region.heap().unwrap());
        near.settle_on(0);
        far.settle_on(1);
        let small = layout(8192, 8);
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());
        let mine = alloc_many(&near, small, 8 * 100);
        assert!(
            mine.iter().all(|&block| chunk(block) < 128),
            "node 0 owns chunks 0 to 127"
        );
        let theirs = alloc_many(&far, small, 8 * 100);
        assert!(
            theirs.iter().all(|&block| chunk(block) >= 128),
            "node 1 owns chunks 128 up"
        );
        // Node 0's part has 28 chunks left, so a request for 40 more falls back to node 1's part.
        let more = alloc_many(&near, small, 8 * 40);
        assert!(
            more.iter().any(|&block| chunk(block) >= 128),
            "a full part borrows from others"
        );
        let huge = far.alloc(layout(9 * CHUNK_SIZE, 8)).unwrap();
        assert!(
            chunk(huge) >= 128,
            "huge blocks come from the node's part too"
        );
        near.validate();
        far.validate();
    }
    #[test]
    fn frees_without_a_layout_find_small_and_huge_blocks_and_skip_others() {
        let test = TestRegion::new(256, 2);
        let region = test.region();
        let (heap, other) = (region.heap().unwrap(), region.heap().unwrap());
        let small = alloc_many(&heap, layout(48, 8), 100);
        let theirs = alloc_many(&other, layout(4000, 8), 10);
        let huge = heap.alloc(layout(9 * CHUNK_SIZE + 1, 8)).unwrap();
        let mut outside = 0_u64;
        // SAFETY: each block is live and freed once, and the last pointer is not in the region.
        unsafe {
            for &block in small.iter().chain(&theirs) {
                heap.free_unsized(block);
            }
            heap.free_unsized(huge);
            heap.free_unsized(NonNull::from(&mut outside).cast());
        }
        heap.flush();
        other.flush();
        // The other heap frees the messages it was sent, which are this heap's blocks.
        heap.flush();
        heap.validate();
        other.validate();
        assert_eq!(
            used(&region),
            0,
            "every block went back to its slab or the chunk allocator"
        );
    }
    #[test]
    fn shrinking_a_bin_that_takes_in_mail_while_it_shrinks_keeps_it_within_capacity() {
        // Found by mimalloc-bench's mstress. Shrinking an idle bin gives its oldest blocks back.
        // Sending another heap's block may read the inbox, and blocks filed from it land in the bin
        // being shrunk. Setting the smaller capacity after that let pushes run past the bin.
        let test = TestRegion::new(256, 2);
        let region = test.region();
        let (heap, other) = (region.heap().unwrap(), region.heap().unwrap());
        let class = Class::for_size(ANYWHERE);
        assert!(
            class.reusable_anywhere(),
            "the bin keeps the other heap's blocks"
        );
        let layout = layout(class.block_size(), 8);
        let max = class.bin_max();
        heap.data.set_capacity(class, max);
        heap.data
            .private
            .grown
            .set((max - class.bin_initial()) * class.block_size());
        // Blocks of this heap come back through its inbox once the other heap flushes them.
        let mine = alloc_many(&heap, layout, max);
        free_all(&other, layout, mine);
        other.flush();
        assert!(has_mail(&heap));
        // The bin fills with the other heap's blocks, which shrinking sends home.
        let theirs = alloc_many(&other, layout, max);
        free_all(&heap, layout, theirs);
        heap.data.bin(class).misses.set(0);
        heap.data.private.refills.set(MAINTENANCE_INTERVAL - 1);
        // SAFETY: the handle holds the claim.
        unsafe { heap.data.maintain(&region) };
        let capacity = usize::from(heap.data.bin(class).capacity.get());
        assert!(capacity < max, "the idle bin shrank");
        assert!(heap.data.bin_len(class) <= capacity);
        heap.validate();
        other.validate();
        heap.flush();
        other.flush();
        heap.flush();
        assert_eq!(used(&region), 0);
    }
    #[test]
    fn a_bin_that_grows_on_mail_while_it_shrinks_gives_its_growth_back() {
        // Shrinking the idle bin of messages sends the other heap's blocks home, which reads the
        // inbox. The messages read overflow the bin, which grows since it last ran dry. Setting the
        // smaller capacity afterwards gives that growth back to the budget too.
        let test = TestRegion::new(256, 2);
        let region = test.region();
        let (heap, other) = (region.heap().unwrap(), region.heap().unwrap());
        let class = MESSAGE_CLASS;
        let capacity = 2 * class.bin_initial();
        assert!(2 * capacity <= class.bin_max(), "the bin can grow again");
        let messages = class.bin_initial() + 16;

        // Enough of this heap's blocks to fill more messages than the shrunk bin has room for.
        let homebound = layout(HOMEBOUND, 8);
        let mine = alloc_many(&heap, homebound, messages * MESSAGE_BLOCKS);
        let theirs = alloc_many(&other, layout(MESSAGE_BYTES, 8), capacity);
        heap.flush();

        // The other heap sends this heap's blocks home, a message at a time.
        free_all(&other, homebound, mine);
        other.flush();
        assert!(has_mail(&heap));

        // The bin fills with the other heap's blocks, and it last missed by running dry.
        heap.data.set_capacity(class, capacity);
        heap.data
            .private
            .grown
            .set((capacity - class.bin_initial()) * class.block_size());
        free_all(&heap, layout(MESSAGE_BYTES, 8), theirs);
        assert_eq!(heap.data.bin_len(class), capacity);
        heap.data.bin(class).misses.set(UNDERFLOW);
        heap.data.private.refills.set(MAINTENANCE_INTERVAL - 1);
        // SAFETY: the handle holds the claim.
        unsafe { heap.data.maintain(&region) };
        assert!(!has_mail(&heap));
        assert_eq!(
            usize::from(heap.data.bin(class).capacity.get()),
            class.bin_initial()
        );
        assert_eq!(heap.data.private.grown.get(), 0);
        heap.validate();
        other.validate();
        heap.flush();
        other.flush();
        heap.flush();
        assert_eq!(used(&region), 0);
    }
    #[test]
    fn zeroed_requests_read_as_zeros_whether_memory_is_fresh_reused_or_cached() {
        let test = TestRegion::new(256, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let check = |block: NonNull<u8>, size: usize| {
            // SAFETY: the block holds `size` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(block.as_ptr(), size) };
            assert!(
                bytes.iter().all(|&byte| byte == 0),
                "a zeroed block of {size} has data"
            );
        };
        // Miri checks every byte it writes, so it takes the small sizes only.
        let sizes: &[usize] = if cfg!(miri) {
            &[24, 4096]
        } else {
            &[24, 2000, 4096, 20 << 10, 9 * CHUNK_SIZE + 5, 3 << 20]
        };
        for &size in sizes {
            let layout = layout(size, 8);
            for _ in 0..3 {
                let count = if size > CHUNK_SIZE { 3 } else { 40 };
                let blocks: Vec<_> = (0..count)
                    .map(|_| heap.alloc_zeroed(layout).unwrap())
                    .collect();
                for &block in &blocks {
                    check(block, size);
                    // SAFETY: the block holds `size` bytes.
                    unsafe { block.as_ptr().write_bytes(0xa5, size) };
                }
                free_all(&heap, layout, blocks);
                // The next round takes the same memory back, from the bin, the slab or the cache
                // of huge blocks, or after a flush from the chunk bitmap.
                if size > 4096 {
                    heap.flush();
                }
            }
        }
        heap.flush();
        heap.validate();
        assert_eq!(used(&region), 0);
    }
    #[test]
    fn blocks_are_as_aligned_as_their_layouts_ask() {
        let test = TestRegion::new(64, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        for size in [8, 24, 40, 56, 120, 136] {
            for align in [8, 16] {
                let blocks = alloc_many(&heap, layout(size, align), 50);
                assert!(
                    blocks
                        .iter()
                        .all(|block| block.as_ptr().addr() % align == 0)
                );
                free_all(&heap, layout(size, align), blocks);
            }
        }
    }

    #[test]
    fn big_heaps_and_big_blocks_take_chunks_from_the_huge_page_zone() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 2).with_huge_zone();
        let region = test.region();
        let (big, small) = (region.heap().unwrap(), region.heap().unwrap());
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());
        let blocks = layout(8192, 8);
        let first = alloc_many(&big, blocks, 8 * (HUGE_ZONE_CHUNKS - 4));
        assert!(
            first.iter().all(|&block| chunk(block) < 128),
            "a small heap uses small pages"
        );
        let later = alloc_many(&big, blocks, 8 * 16);
        assert!(
            chunk(*later.last().unwrap()) >= 128,
            "a big heap moves to the huge page zone"
        );
        let sparse = big.alloc(layout(20 << 10, 8)).unwrap();
        assert!(
            chunk(sparse) < 128,
            "a slab of several chunks of a big heap uses small pages"
        );
        let run = big.alloc(layout(9 * CHUNK_SIZE, 8)).unwrap();
        assert!(
            chunk(run) >= 128,
            "a block of whole chunks of a big heap uses huge pages"
        );
        let medium = small.alloc(layout(9 * CHUNK_SIZE, 8)).unwrap();
        assert!(chunk(medium) < 128, "and one of a small heap does not");
        let large = small
            .alloc(layout(HUGE_PAGE_CHUNKS * CHUNK_SIZE, 8))
            .unwrap();
        assert!(
            chunk(large) >= 128,
            "a block of a huge page or more uses huge pages"
        );
        let next = small.alloc(layout(9 * CHUNK_SIZE, 8)).unwrap();
        assert!(
            chunk(next) >= 128,
            "a heap is big once it holds big blocks too"
        );
        for block in first.into_iter().chain(later) {
            // SAFETY: allocated above with this layout.
            unsafe { big.dealloc(block, blocks) };
        }
        // SAFETY: as above.
        unsafe {
            big.dealloc(sparse, layout(20 << 10, 8));
            big.dealloc(run, layout(9 * CHUNK_SIZE, 8));
        }
        big.flush();
        let again = big.alloc(blocks).unwrap();
        assert!(
            chunk(again) < 128,
            "a heap that shrank to a quarter goes back to small pages"
        );
        big.validate();
        small.validate();
    }

    #[test]
    fn a_block_shrunk_in_place_and_freed_leaves_its_heap_small() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // A block of 40 chunks shrinks in place to 2 and is freed.
        let old = layout(40 * CHUNK_SIZE, 8);
        let block = heap.alloc(old).unwrap();
        // SAFETY: allocated above with this layout.
        let shrunk = unsafe { heap.realloc(block, old, 2 * CHUNK_SIZE) }.unwrap();
        assert_eq!(shrunk, block, "a block of whole chunks shrinks in place");
        // SAFETY: the block now has this layout and is freed once.
        unsafe { heap.dealloc(shrunk, layout(2 * CHUNK_SIZE, 8)) };
        heap.flush();

        // The heap holds nothing, so its next slab uses small pages.
        let slab = heap.alloc(layout(8192, 8)).unwrap();
        assert!(
            chunk(slab) < 128,
            "a heap that holds nothing put its slab at chunk {}",
            chunk(slab)
        );
        // SAFETY: allocated above with this layout and freed once.
        unsafe { heap.dealloc(slab, layout(8192, 8)) };
        heap.validate();
    }

    #[test]
    fn a_block_grown_in_place_makes_its_heap_big() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // A block of 10 chunks grows in place to 20, which makes the heap big.
        let old = layout(10 * CHUNK_SIZE, 8);
        let block = heap.alloc(old).unwrap();
        // SAFETY: allocated above with this layout.
        let grown = unsafe { heap.realloc(block, old, 20 * CHUNK_SIZE) }.unwrap();
        assert_eq!(grown, block, "the block grows in place");

        // The next block of whole chunks uses huge pages.
        let run = heap.alloc(layout(9 * CHUNK_SIZE, 8)).unwrap();
        assert!(
            chunk(run) >= 128,
            "a heap that holds 20 chunks put its run at chunk {}",
            chunk(run)
        );
        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(run, layout(9 * CHUNK_SIZE, 8));
            heap.dealloc(grown, layout(20 * CHUNK_SIZE, 8));
        }
        heap.validate();
    }

    #[test]
    fn a_slot_claimed_again_starts_small_after_the_region_frees_its_blocks() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // A heap allocates 16 chunks, which a thread without a heap frees.
        let first = region.heap().unwrap();
        let huge = layout(16 * CHUNK_SIZE, 8);
        let block = first.alloc(huge).unwrap();
        // SAFETY: allocated above with this layout and freed once.
        unsafe { region.dealloc(block, huge) };
        drop(first);

        // The next thread on the slot holds nothing, so its first slab uses small pages.
        let again = region.heap().unwrap();
        let slab = again.alloc(layout(8192, 8)).unwrap();
        assert!(
            chunk(slab) < 128,
            "a heap that holds nothing put its slab at chunk {}",
            chunk(slab)
        );
        // SAFETY: allocated above with this layout and freed once.
        unsafe { again.dealloc(slab, layout(8192, 8)) };
        again.validate();
    }

    #[test]
    fn a_slot_claimed_again_starts_small_after_another_heap_frees_its_blocks() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 2).with_huge_zone();
        let region = test.region();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // A heap allocates 16 chunks, which another heap frees.
        let (first, other) = (region.heap().unwrap(), region.heap().unwrap());
        let huge = layout(16 * CHUNK_SIZE, 8);
        let block = first.alloc(huge).unwrap();
        // SAFETY: allocated above with this layout and freed once.
        unsafe { other.dealloc(block, huge) };
        other.flush();
        drop(first);

        // The next thread on the slot holds nothing, so its first slab uses small pages.
        let again = region.heap().unwrap();
        assert_eq!(
            again.data.private.id.get(),
            0,
            "the first slot is claimed again"
        );
        let slab = again.alloc(layout(8192, 8)).unwrap();
        assert!(
            chunk(slab) < 128,
            "a heap that holds nothing put its slab at chunk {}",
            chunk(slab)
        );
        // SAFETY: allocated above with this layout and freed once.
        unsafe { again.dealloc(slab, layout(8192, 8)) };
        again.validate();
    }

    #[test]
    fn sparse_whole_chunk_blocks_stay_in_the_small_page_zone() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // Make the heap big so dense whole-chunk runs prefer the huge-page zone.
        let big = layout(16 * CHUNK_SIZE, 8);
        let seed = heap.alloc(big).unwrap();

        // 64 KiB + 8 B rounds to 128 KiB (50% tail), so it stays in the small-page zone.
        let sparse_layout = layout(CHUNK_SIZE + 8, 8);
        let sparse = heap.alloc(sparse_layout).unwrap();
        assert!(
            chunk(sparse) < 128,
            "sparse 2-chunk alloc landed in huge zone at chunk {}",
            chunk(sparse)
        );
        let sparse_zeroed = heap.alloc_zeroed(sparse_layout).unwrap();
        assert!(
            chunk(sparse_zeroed) < 128,
            "sparse zeroed 2-chunk alloc landed in huge zone at chunk {}",
            chunk(sparse_zeroed)
        );

        // Exact 7/8 boundary for 2 chunks (112 KiB) uses huge pages; 1 byte less stays small.
        let threshold = 2 * CHUNK_SIZE * 7 / 8;
        let below_layout = layout(threshold - 1, 8);
        let below = heap.alloc(below_layout).unwrap();
        assert!(
            chunk(below) < 128,
            "block below 7/8 density landed in huge zone at chunk {}",
            chunk(below)
        );
        let dense_layout = layout(threshold, 8);
        let dense = heap.alloc(dense_layout).unwrap();
        assert!(
            chunk(dense) >= 128,
            "block at 7/8 density stayed in small zone at chunk {}",
            chunk(dense)
        );

        // A run of at least one huge page uses huge pages regardless of the trailing chunk.
        let large_layout = layout(HUGE_PAGE_CHUNKS * CHUNK_SIZE + 8, 8);
        let large = heap.alloc(large_layout).unwrap();
        assert!(
            chunk(large) >= 128,
            "multi-megabyte block stayed in small zone at chunk {}",
            chunk(large)
        );

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(large, large_layout);
            heap.dealloc(dense, dense_layout);
            heap.dealloc(below, below_layout);
            heap.dealloc(sparse_zeroed, sparse_layout);
            heap.dealloc(sparse, sparse_layout);
            heap.dealloc(seed, big);
        }
        heap.validate();
    }

    #[test]
    fn sparse_request_does_not_reuse_a_kept_block_from_the_huge_page_zone() {
        // Four bitmap words: chunks 0 to 127 are the small zone and 128 up the huge one.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        let big = layout(16 * CHUNK_SIZE, 8);
        let seed = heap.alloc(big).unwrap();

        // Allocate and free a dense 2-chunk block so it sits in `kept` inside the huge zone.
        let dense_layout = layout(2 * CHUNK_SIZE, 8);
        let dense = heap.alloc(dense_layout).unwrap();
        assert!(chunk(dense) >= 128);
        // SAFETY: allocated above with this layout and freed once.
        unsafe { heap.dealloc(dense, dense_layout) };

        // A sparse 2-chunk request must skip the huge-zone cached block and take small pages.
        let sparse_layout = layout(CHUNK_SIZE + 8, 8);
        let sparse = heap.alloc(sparse_layout).unwrap();
        assert!(
            chunk(sparse) < 128,
            "sparse request reused huge-zone kept block at chunk {}",
            chunk(sparse)
        );

        // The next dense 2-chunk request still hits the huge-zone cached block.
        let reused_dense = heap.alloc(dense_layout).unwrap();
        assert_eq!(reused_dense, dense);

        // Freeing the sparse block caches it in the small zone, where a sparse request reuses it.
        // SAFETY: allocated above with this layout and freed once.
        unsafe { heap.dealloc(sparse, sparse_layout) };
        let reused_sparse = heap.alloc(sparse_layout).unwrap();
        assert_eq!(reused_sparse, sparse);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(reused_sparse, sparse_layout);
            heap.dealloc(reused_dense, dense_layout);
            heap.dealloc(seed, big);
        }
        heap.validate();
    }

    #[test]
    fn sparse_fallback_reuses_cached_cross_word_run_when_region_is_full() {
        // Three bitmap words (129 chunks): word 0 (0..64) is small-page, words 1..3 (64..129)
        // are huge-page. A 3-chunk run at 126..129 crosses the word 1 / word 2 boundary, so
        // flushing it would make a fresh 3-chunk search fail.
        let test = TestRegion::new(129, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // A 126-chunk multi-word run claims chunks 0..126, leaving only 126..129 free.
        let fill_layout = layout(126 * CHUNK_SIZE, 8);
        let fill = heap.alloc(fill_layout).unwrap();
        assert_eq!(chunk(fill), 0);
        assert_eq!(region.stats().free, 3 * CHUNK_SIZE);

        // Claim 126..128 and grow in place across word 2 into chunk 128.
        let two = layout(2 * CHUNK_SIZE, 8);
        let sparse_three = layout(2 * CHUNK_SIZE + 8, 8);
        let run = heap.alloc(two).unwrap();
        assert_eq!(chunk(run), 126);
        // SAFETY: allocated above with `two`.
        let grown = unsafe { heap.realloc(run, two, sparse_three.size()) }.unwrap();
        assert_eq!(
            grown, run,
            "the 2-chunk run grows in place across the word boundary"
        );
        assert_eq!(region.stats().free, 0);

        // Freeing caches 126..129 in `kept`. A sparse alloc must fall back to it rather than fail.
        // SAFETY: the block now has `sparse_three` and is freed once.
        unsafe { heap.dealloc(grown, sparse_three) };
        let reused = heap
            .alloc(sparse_three)
            .expect("fallback must reuse cached cross-word run");
        assert_eq!(reused, grown);

        // Dirty it, free back into `kept`, and verify `alloc_zeroed` also falls back and zeroes.
        // SAFETY: `reused` holds at least `sparse_three.size()` bytes.
        unsafe { reused.as_ptr().write_bytes(0xAA, sparse_three.size()) };
        // SAFETY: allocated above with `sparse_three` and freed once.
        unsafe { heap.dealloc(reused, sparse_three) };
        let zeroed = heap
            .alloc_zeroed(sparse_three)
            .expect("zeroed fallback must reuse cached cross-word run");
        assert_eq!(zeroed, grown);
        // SAFETY: `zeroed` holds `sparse_three.size()` initialized zero bytes.
        let bytes = unsafe { core::slice::from_raw_parts(zeroed.as_ptr(), sparse_three.size()) };
        assert!(bytes.iter().all(|&b| b == 0));

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(zeroed, sparse_three);
            heap.dealloc(fill, fill_layout);
        }
        heap.validate();
    }

    #[test]
    fn sparse_request_skips_kept_block_that_grew_into_the_huge_page_zone() {
        // Four bitmap words: chunks 0..128 are small-page and 128..256 are huge-page.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // On a small heap, the first 2-chunk run comes from the top of the small zone: 126..128.
        let two = layout(2 * CHUNK_SIZE, 8);
        let three = layout(3 * CHUNK_SIZE, 8);
        let sparse_three = layout(2 * CHUNK_SIZE + 8, 8);
        let run = heap.alloc(two).unwrap();
        assert_eq!(chunk(run), 126);

        // Growing in place to 3 chunks crosses into chunk 128 (the huge-page zone).
        // SAFETY: allocated above with `two`.
        let grown = unsafe { heap.realloc(run, two, three.size()) }.unwrap();
        assert_eq!(grown, run);
        assert!(!region.is_huge_zone(126));
        assert!(region.is_huge_zone(128));
        assert!(region.touches_huge_zone(126, 3));

        // Freeing caches 126..129. A sparse 3-chunk request must skip it despite chunk 126 being
        // in the small-page zone, and allocate purely inside the small-page zone instead.
        // SAFETY: the block now has `three` and is freed once.
        unsafe { heap.dealloc(grown, three) };
        let sparse = heap.alloc(sparse_three).unwrap();
        assert_ne!(sparse, grown);
        assert!(
            !region.touches_huge_zone(chunk(sparse), 3),
            "sparse alloc reused cross-zone kept block at chunk {}",
            chunk(sparse)
        );

        // A dense 3-chunk request still reuses the cached 126..129 block.
        let dense = heap.alloc(three).unwrap();
        assert_eq!(dense, grown);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(dense, three);
            heap.dealloc(sparse, sparse_three);
        }
        heap.validate();
    }

    #[test]
    fn sparse_hits_do_not_keep_skipped_huge_zone_kept_blocks_alive() {
        // Four bitmap words: chunks 0..128 are small-page and 128..256 are huge-page.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        let big = layout(16 * CHUNK_SIZE, 8);
        let seed = heap.alloc(big).unwrap();

        // Cache one huge-zone 2-chunk block and one small-zone 2-chunk block.
        let dense_two = layout(2 * CHUNK_SIZE, 8);
        let sparse_two = layout(CHUNK_SIZE + 8, 8);
        let huge_block = heap.alloc(dense_two).unwrap();
        let small_block = heap.alloc(sparse_two).unwrap();
        assert!(chunk(huge_block) >= 128);
        assert!(chunk(small_block) < 128);
        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(huge_block, dense_two);
            heap.dealloc(small_block, sparse_two);
        }

        // Trigger one maintenance step so `huge_block.reused` clears from true to false.
        for _ in 0..MAINTENANCE_INTERVAL {
            // SAFETY: heap holds its claim.
            unsafe { heap.data.maintain(&region) };
        }
        // Repeated sparse alloc/free hits reuse `small_block` and must not refresh `huge_block`.
        for _ in 0..4 {
            let b = heap.alloc(sparse_two).unwrap();
            assert_eq!(b, small_block);
            // SAFETY: allocated above with `sparse_two` and freed once.
            unsafe { heap.dealloc(b, sparse_two) };
        }
        // Next maintenance step must evict the unrefreshed `huge_block` back to the region.
        for _ in 0..MAINTENANCE_INTERVAL {
            // SAFETY: heap holds its claim.
            unsafe { heap.data.maintain(&region) };
        }
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .all(|k| k.get().chunks == 0 || k.get().first < 128),
            "skipped huge-zone kept block should have aged out"
        );

        // SAFETY: allocated above with `big` and freed once.
        unsafe { heap.dealloc(seed, big) };
        heap.validate();
    }

    #[test]
    fn sparse_fallback_refreshes_other_matching_kept_blocks() {
        // Three bitmap words (129 chunks): word 0 (0..64) is small-page, words 1..3 (64..129)
        // are huge-page. Two cached 3-chunk blocks live in the huge-page zone, with the second
        // grown across the word 1 / word 2 boundary (126..129).
        let test = TestRegion::new(129, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // Claim 0..121, leaving 121..128 in word 1 and 128 in word 2.
        let fill_layout = layout(121 * CHUNK_SIZE, 8);
        let fill = heap.alloc(fill_layout).unwrap();
        assert_eq!(chunk(fill), 0);

        // Claim 126..128 and grow in place into chunk 128 so B spans words 1 and 2 (126..129).
        let two = layout(2 * CHUNK_SIZE, 8);
        let three = layout(3 * CHUNK_SIZE, 8);
        let sparse_three = layout(2 * CHUNK_SIZE + 8, 8);
        let b2 = heap.alloc(two).unwrap();
        assert_eq!(chunk(b2), 126);
        // SAFETY: allocated above with `two`.
        let block_b = unsafe { heap.realloc(b2, two, three.size()) }.unwrap();
        assert_eq!(block_b, b2);

        // Claim A at 123..126, leaving only 121..123 (2 chunks) free in the region.
        let block_a = heap.alloc(three).unwrap();
        assert_eq!(chunk(block_a), 123);
        assert_eq!(region.stats().free, 2 * CHUNK_SIZE);

        // Free A first (slot 0) and B second (slot 1) so fallback takes A and leaves B cached.
        // SAFETY: allocated above with `three` and freed once.
        unsafe {
            heap.dealloc(block_a, three);
            heap.dealloc(block_b, three);
        }

        // First maintenance step clears `reused` on both cached blocks.
        for _ in 0..MAINTENANCE_INTERVAL {
            // SAFETY: heap holds its claim.
            unsafe { heap.data.maintain(&region) };
        }

        // Fallback takes A and must refresh B so the next maintenance step keeps B alive.
        let first = heap
            .alloc(sparse_three)
            .expect("first sparse fallback must take cached A");
        assert_eq!(first, block_a);

        for _ in 0..MAINTENANCE_INTERVAL {
            // SAFETY: heap holds its claim.
            unsafe { heap.data.maintain(&region) };
        }

        // Second sparse request must still find B rather than failing after B is evicted.
        let second = heap
            .alloc(sparse_three)
            .expect("second sparse fallback must still find refreshed cross-word B");
        assert_eq!(second, block_b);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(second, sparse_three);
            heap.dealloc(first, sparse_three);
            heap.dealloc(fill, fill_layout);
        }
        heap.validate();
    }

    #[test]
    fn sparse_fallback_reuses_kept_before_carving_huge_page_zone() {
        // Two bitmap words (128 chunks): word 0 (0..64) is small-page, word 1 (64..128) is
        // huge-page. When the small-page zone is full, a sparse request must reuse a matching
        // huge-zone block from `kept` instead of carving a free 3-chunk run in the huge zone.
        let test = TestRegion::new(128, 2).with_huge_zone();
        let region = test.region();
        let heap1 = region.heap().unwrap();
        let heap2 = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // Fill 0..121 (all of small-page word 0 plus 64..121 of huge-page word 1).
        let fill_layout = layout(121 * CHUNK_SIZE, 8);
        let fill = heap1.alloc(fill_layout).unwrap();
        assert_eq!(chunk(fill), 0);

        // Layout in word 1:
        //   126..128: `cached` (2 chunks, freed into heap1's `kept`)
        //   124..126: `spacer` (2 chunks, stays live so 121..124 and 126..128 cannot coalesce)
        //   121..124: `hole`   (3 chunks, freed on heap2 and flushed to the region bitmap)
        let two = layout(2 * CHUNK_SIZE, 8);
        let three = layout(3 * CHUNK_SIZE, 8);
        let sparse_two = layout(CHUNK_SIZE + 8, 8);

        let cached = heap1.alloc(two).unwrap();
        assert_eq!(chunk(cached), 126);
        let spacer = heap1.alloc(two).unwrap();
        assert_eq!(chunk(spacer), 124);
        let hole = heap2.alloc(three).unwrap();
        assert_eq!(chunk(hole), 121);
        assert_eq!(region.stats().free, 0);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap1.dealloc(cached, two);
            heap2.dealloc(hole, three);
        }
        heap2.flush();
        assert_eq!(region.stats().free, 3 * CHUNK_SIZE);

        // With the small-page zone full, the sparse 2-chunk request must reuse `cached` from
        // `kept` instead of splitting the free 3-chunk run at 121..124.
        let sparse = heap1.alloc(sparse_two).unwrap();
        assert_eq!(sparse, cached);

        // Because 121..124 stayed intact, a 3-chunk allocation still succeeds.
        let big = heap1
            .alloc(three)
            .expect("3-chunk free run must remain intact for subsequent allocation");
        assert_eq!(chunk(big), 121);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap1.dealloc(big, three);
            heap1.dealloc(sparse, sparse_two);
            heap1.dealloc(spacer, two);
            heap1.dealloc(fill, fill_layout);
        }
        heap1.validate();
        heap2.validate();
    }

    #[test]
    fn sparse_loop_evicts_skipped_huge_zone_kept_block_when_cache_is_full() {
        // Four bitmap words: chunks 0..128 are small-page and 128..256 are huge-page.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // Make the heap big without running any small allocations (no maintenance).
        let big = layout(16 * CHUNK_SIZE, 8);
        let seed = heap.alloc(big).unwrap();

        // Fill all 4 `kept` slots with huge-zone 2-chunk blocks.
        let dense_two = layout(2 * CHUNK_SIZE, 8);
        let sparse_two = layout(CHUNK_SIZE + 8, 8);
        let dense_blocks: [NonNull<u8>; HUGE_CACHE] =
            core::array::from_fn(|_| heap.alloc(dense_two).unwrap());
        for block in dense_blocks {
            assert!(chunk(block) >= 128);
            // SAFETY: allocated above with `dense_two` and freed once.
            unsafe { heap.dealloc(block, dense_two) };
        }

        // First sparse 2-chunk allocation lands in the small-page zone; freeing it swaps it into
        // `kept` by evicting one skipped huge-zone block, so the next sparse alloc hits the cache.
        let first = heap.alloc(sparse_two).unwrap();
        let first_chunk = chunk(first);
        assert!(first_chunk < 128);
        let free_before = region.stats().free;
        // SAFETY: allocated above with `sparse_two` and freed once.
        unsafe { heap.dealloc(first, sparse_two) };

        assert_eq!(
            region.stats().free,
            free_before + 2 * CHUNK_SIZE,
            "swapping into kept must release exactly one 2-chunk block to the region"
        );
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .any(|k| k.get().chunks == 2 && k.get().first == first_chunk),
            "freed small-zone block must be cached in kept"
        );
        assert_eq!(
            heap.data
                .private
                .kept
                .iter()
                .filter(|k| k.get().chunks == 2 && k.get().first >= 128)
                .count(),
            HUGE_CACHE - 1,
            "exactly one huge-zone kept block must be evicted"
        );

        let second = heap.alloc(sparse_two).unwrap();
        assert_eq!(second, first);
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .all(|k| k.get().chunks == 0 || k.get().first != first_chunk),
            "second sparse alloc must consume the cached small-zone block from kept"
        );

        // SAFETY: allocated above with `sparse_two` and freed once.
        unsafe { heap.dealloc(second, sparse_two) };
        heap.flush();

        // Also cover a sized free of a tiny over-aligned Request::Huge (<= MAX_SMALL, align >
        // CHUNK_SIZE), which routes through `free_small` -> `send`'s `HUGE_OWNER` sentinel.
        let aligned_dense: [NonNull<u8>; HUGE_CACHE] =
            core::array::from_fn(|_| heap.alloc(dense_two).unwrap());
        for block in aligned_dense {
            assert!(chunk(block) >= 128);
            // SAFETY: allocated above with `dense_two` and freed once.
            unsafe { heap.dealloc(block, dense_two) };
        }
        let tiny_aligned = layout(64, 2 * CHUNK_SIZE);
        let first_aligned = heap.alloc(tiny_aligned).unwrap();
        let aligned_chunk = chunk(first_aligned);
        assert!(aligned_chunk < 128 && aligned_chunk % 2 == 0);
        // SAFETY: allocated above with `tiny_aligned` and freed once.
        unsafe { heap.dealloc(first_aligned, tiny_aligned) };
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .any(|k| k.get().chunks == 2 && k.get().first == aligned_chunk),
            "freed over-aligned sparse small-zone block must swap into kept"
        );
        let second_aligned = heap.alloc(tiny_aligned).unwrap();
        assert_eq!(second_aligned, first_aligned);
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .all(|k| k.get().chunks == 0 || k.get().first != aligned_chunk),
            "second over-aligned sparse alloc must consume its block from kept"
        );

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(second_aligned, tiny_aligned);
            heap.dealloc(seed, big);
        }
        heap.validate();
    }

    #[test]
    fn free_huge_does_not_evict_cross_word_or_dense_only_kept_blocks() {
        // Part A: a cross-word huge-zone kept block (126..129) must never be evicted when freeing
        // a single-word small-zone 3-chunk block into a full cache.
        let test = TestRegion::new(129, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        let two = layout(2 * CHUNK_SIZE, 8);
        let three = layout(3 * CHUNK_SIZE, 8);
        let sixty_two = layout(62 * CHUNK_SIZE, 8);
        let sixty_four = layout(64 * CHUNK_SIZE, 8);

        // Claim 64..128, shrink to 64..126, then allocate 126..128 and grow in place to 126..129.
        let h64 = heap.alloc(sixty_four).unwrap();
        assert_eq!(chunk(h64), 64);
        // SAFETY: allocated above with `sixty_four`.
        let h62 = unsafe { heap.realloc(h64, sixty_four, sixty_two.size()) }.unwrap();
        assert_eq!(h62, h64);
        let b2 = heap.alloc(two).unwrap();
        assert_eq!(chunk(b2), 126);
        // SAFETY: allocated above with `two`.
        let cross_word = unsafe { heap.realloc(b2, two, three.size()) }.unwrap();
        assert_eq!(cross_word, b2);

        // Allocate sparse small-zone 3-chunk block A plus three 2-chunk fillers to fill `kept`.
        let sparse_three = layout(2 * CHUNK_SIZE + 8, 8);
        let small_three = heap.alloc(sparse_three).unwrap();
        let small_chunk = chunk(small_three);
        assert!(small_chunk < 64);
        let fillers: [NonNull<u8>; HUGE_CACHE - 1] =
            core::array::from_fn(|_| heap.alloc(two).unwrap());

        // Fill all 4 `kept` slots with `cross_word` and the 3 fillers, then free `small_three`.
        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(cross_word, three);
            for f in fillers {
                heap.dealloc(f, two);
            }
            heap.dealloc(small_three, sparse_three);
        }

        // `cross_word` (126..129) must remain in `kept`, and `small_three` was released instead.
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .any(|k| k.get().chunks == 3 && k.get().first == 126),
            "cross-word kept block must not be evicted by free_huge"
        );
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .all(|k| k.get().chunks != 3 || k.get().first != small_chunk),
            "incoming small-zone block should have been released instead of evicting cross-word B"
        );

        // SAFETY: allocated above with `sixty_two` and freed once.
        unsafe { heap.dealloc(h62, sixty_two) };
        heap.validate();

        // Part B: freeing a dense small-zone block (even of 2 chunks, from before the heap became
        // big) into a full cache of huge-zone blocks must not evict them.
        let test2 = TestRegion::new(256, 1).with_huge_zone();
        let region2 = test2.region();
        let heap2 = region2.heap().unwrap();
        let chunk2 = |block: NonNull<u8>| region2.chunk_index(block.as_ptr());

        let dense_two = layout(2 * CHUNK_SIZE, 8);
        // Allocated while the heap is still small, so it lands in the small-page zone.
        let small_dense = heap2.alloc(dense_two).unwrap();
        assert!(chunk2(small_dense) < 128);
        let seed2 = heap2.alloc(layout(16 * CHUNK_SIZE, 8)).unwrap();
        let huge_twos: [NonNull<u8>; HUGE_CACHE] =
            core::array::from_fn(|_| heap2.alloc(dense_two).unwrap());
        for block in huge_twos {
            assert!(chunk2(block) >= 128);
            // SAFETY: allocated above with `dense_two` and freed once.
            unsafe { heap2.dealloc(block, dense_two) };
        }
        // SAFETY: allocated above with `dense_two` and freed once.
        unsafe { heap2.dealloc(small_dense, dense_two) };

        assert!(
            heap2
                .data
                .private
                .kept
                .iter()
                .all(|k| k.get().chunks == 2 && k.get().first >= 128),
            "dense small-zone free must not evict huge-zone kept blocks"
        );

        // SAFETY: allocated above with `16 * CHUNK_SIZE` and freed once.
        unsafe { heap2.dealloc(seed2, layout(16 * CHUNK_SIZE, 8)) };
        heap2.validate();
    }

    #[test]
    fn sparse_fallback_does_not_wait_on_unrelated_purge_hold() {
        // Two bitmap words (128 chunks): word 0 (0..64) is small-page, word 1 (64..128) is
        // huge-page. When the small-page zone is full and a matching huge-zone block is in `kept`,
        // an active purge hold elsewhere must not block fallback to the already-owned `kept` block.
        let test = TestRegion::new(128, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        let fill_layout = layout(64 * CHUNK_SIZE, 8);
        let fill_small = heap.alloc(fill_layout).unwrap();
        // Make the heap big and fill the small-page zone (0..64).
        let fill_huge = heap.alloc(fill_layout).unwrap();
        assert!(chunk(fill_small) < 64 || chunk(fill_huge) < 64);
        // Free whichever landed in the huge-page zone so the small-page zone stays 100% full.
        let (small_fill, huge_fill) = if chunk(fill_small) < 64 {
            (fill_small, fill_huge)
        } else {
            (fill_huge, fill_small)
        };
        assert_eq!(chunk(small_fill), 0);
        assert_eq!(chunk(huge_fill), 64);
        // SAFETY: allocated above with `fill_layout` and freed once.
        unsafe { heap.dealloc(huge_fill, fill_layout) };
        heap.flush();

        // Cache a huge-zone 2-chunk block in `kept`.
        let dense_two = layout(2 * CHUNK_SIZE, 8);
        let sparse_two = layout(CHUNK_SIZE + 8, 8);
        let cached = heap.alloc(dense_two).unwrap();
        assert!(chunk(cached) >= 64);
        // SAFETY: allocated above with `dense_two` and freed once.
        unsafe { heap.dealloc(cached, dense_two) };

        // Hold the region-wide purge counter as if another thread is mid-purge; fallback must
        // return `cached` immediately rather than spinning.
        region.set_purge_held(true);
        let reused = heap.alloc(sparse_two).unwrap();
        region.set_purge_held(false);
        assert_eq!(reused, cached);

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(reused, sparse_two);
            heap.dealloc(small_fill, fill_layout);
        }
        heap.validate();
    }

    #[test]
    fn sparse_requests_reuse_kept_normally_without_huge_zones() {
        // Without huge zones (`zones == 1`) on a 2-node region, part 1 is an odd part that is NOT
        // a huge-page zone, so `touches_huge_zone` must stay false and sparse requests must reuse
        // any aligned matching `kept` block directly.
        let test = TestRegion::with_nodes(256, 1, 2);
        let region = test.region();
        let heap = region.heap().unwrap();
        heap.settle_on(1);

        let dense_two = layout(2 * CHUNK_SIZE, 8);
        let sparse_two = layout(CHUNK_SIZE + 8, 8);
        let block = heap.alloc(dense_two).unwrap();
        let block_chunk = region.chunk_index(block.as_ptr());
        assert!(block_chunk >= 128, "expected allocation on odd node part 1");
        assert!(!region.is_huge_zone(block_chunk));
        // SAFETY: allocated above with `dense_two` and freed once.
        unsafe { heap.dealloc(block, dense_two) };
        assert!(
            heap.data
                .private
                .kept
                .iter()
                .any(|k| k.get().chunks == 2 && k.get().first == block_chunk),
            "freed block must be cached in kept"
        );

        let reused = heap.alloc(sparse_two).unwrap();
        assert_eq!(reused, block);
        assert!(
            heap.data.private.kept.iter().all(|k| k.get().chunks == 0),
            "sparse alloc must consume the cached block directly from kept"
        );

        // SAFETY: allocated above with `sparse_two` and freed once.
        unsafe { heap.dealloc(reused, sparse_two) };
        heap.validate();
    }

    #[test]
    fn sparse_miss_with_fallback_updates_heap_size_hysteresis() {
        // Four bitmap words: chunks 0..128 are small-page and 128..256 are huge-page.
        let test = TestRegion::new(256, 1).with_huge_zone();
        let region = test.region();
        let heap = region.heap().unwrap();
        let chunk = |block: NonNull<u8>| region.chunk_index(block.as_ptr());

        // Grow past the 16-chunk threshold, claim a dense 4-chunk huge-zone block, then free both
        // so `runs == 0` while `big` is still true and the 4-chunk block sits in `kept`.
        let sixteen = layout(16 * CHUNK_SIZE, 8);
        let dense_four = layout(4 * CHUNK_SIZE, 8);
        let a = heap.alloc(sixteen).unwrap();
        let b = heap.alloc(dense_four).unwrap();
        assert!(chunk(b) >= 128);
        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(a, sixteen);
            heap.dealloc(b, dense_four);
        }

        // A sparse 4-chunk request skips `b`, probes the small zone while `runs == 0`, and
        // must update `big` to false before recording the new 4-chunk run.
        let sparse_four = layout(3 * CHUNK_SIZE + 1, 8);
        let c = heap.alloc(sparse_four).unwrap();
        assert!(chunk(c) < 128);

        // With `runs == 4` and `big == false`, a fresh dense 3-chunk allocation stays small.
        let dense_three = layout(3 * CHUNK_SIZE, 8);
        let d = heap.alloc(dense_three).unwrap();
        assert!(
            chunk(d) < 128,
            "dense 3-chunk alloc after hysteresis drop landed in huge zone at chunk {}",
            chunk(d)
        );

        // SAFETY: allocated above with these layouts and freed once.
        unsafe {
            heap.dealloc(d, dense_three);
            heap.dealloc(c, sparse_four);
        }
        heap.validate();
    }

    #[test]
    fn a_dropped_heaps_slot_and_slabs_pass_to_the_next_claimant() {
        let test = TestRegion::new(128, 2);
        let region = test.region();
        let (first, second) = (region.heap().unwrap(), region.heap().unwrap());
        assert!(region.heap().is_none(), "both slots are taken");
        assert_eq!(region.stats().heaps_in_use, 2);

        let layout = layout(48, 8);
        let blocks = alloc_many(&first, layout, 100);
        drop(first);
        let successor = region.heap().unwrap();
        // The successor owns the departed heap's slabs, so these are local frees.
        free_all(&successor, layout, blocks);
        successor.validate();
        drop((second, successor));
        assert_eq!(region.stats().heaps_in_use, 0);
    }

    #[test]
    fn spare_heaps_serve_one_borrower_at_a_time_keep_their_slabs_and_are_trimmed() {
        let test = TestRegion::new(128, 1).with_spare_heaps(2);
        let region = test.region();
        let bound = region.heap().unwrap();
        assert!(region.heap().is_none(), "spare heaps are never handed out");
        let (first, data) = region.borrow_spare(0).unwrap();
        let (second, other) = region.borrow_spare(0).unwrap();
        assert_eq!((first, second), (0, 1), "a borrowed spare is passed over");
        other.release_claim();

        let layout = layout(48, 8);
        // SAFETY: the spare is borrowed until its claim is released.
        let block = NonNull::new(unsafe { data.alloc(layout) }).unwrap();
        data.release_claim();
        let (again, data) = region.borrow_spare(first).unwrap();
        assert_eq!(again, first, "a free spare is taken where the hint says");
        // SAFETY: as above.
        let next = NonNull::new(unsafe { data.alloc(layout) }).unwrap();
        data.release_claim();
        let chunk = |block: NonNull<u8>| block.as_ptr().addr() / CHUNK_SIZE;
        assert_eq!(
            chunk(block),
            chunk(next),
            "the spare kept its slab for the next borrower"
        );
        assert_eq!(
            region.stats().heaps_in_use,
            1,
            "spare heaps are not heaps in use"
        );

        // Blocks of a spare go home to it like any other heap's, and trimming empties it.
        // SAFETY: both blocks are live with this layout and freed once.
        unsafe {
            bound.dealloc(block, layout);
            region.dealloc(next, layout);
        }
        bound.flush();
        drop(bound);
        region.trim();
        assert_eq!(used(&region), 0, "the spare gave its slab back");
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6291.
    #[test]
    fn trimming_returns_a_message_cached_by_a_spare_to_an_idle_heap() {
        let test = TestRegion::new(16, 1).with_spare_heaps(1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let (_, spare) = region.borrow_spare(0).unwrap();
        let small = layout(HOMEBOUND, 8);
        // SAFETY: the spare is borrowed for both allocations.
        let blocks = (0..2)
            .map(|_| NonNull::new(unsafe { spare.alloc(small) }).unwrap())
            .collect();
        region.release(spare);

        // Giving up the heap sends both blocks to the spare in a message of this heap.
        free_all(&heap, small, blocks);
        drop(heap);
        region.trim();
        assert_eq!(used(&region), 0, "the message slab is still held");
    }

    #[test]
    fn trimming_reads_mail_inherited_between_release_and_rescue() {
        let test = TestRegion::new(16, 2).with_spare_heaps(1);
        let region = test.region();
        let owner = region.heap().unwrap();
        let sender = region.heap().unwrap();
        let small = layout(HOMEBOUND, 8);
        let blocks = alloc_many(&owner, small, 2);
        owner.flush();

        // The sender uses a block of the spare for its message to the owner.
        let (_, spare) = region.borrow_spare(0).unwrap();
        let message = layout(MESSAGE_BYTES, 8);
        // SAFETY: the spare is borrowed and the sender frees its block once with its layout.
        unsafe {
            let envelope = NonNull::new(spare.alloc(message)).unwrap();
            sender.dealloc(envelope, message);
        }
        region.release(spare);
        free_all(&sender, small, blocks);
        drop(sender);

        // A fork in give_up after vacate but before rescue leaves the child with this inbox.
        let owner = owner.leak();
        assert!(owner.release_claim());
        region.vacate();
        region.trim();
        assert_eq!(used(&region), 0, "the spare kept the returned message");
    }

    #[test]
    fn trimming_returns_a_message_that_travels_through_two_spares() {
        let test = TestRegion::new(16, 1).with_spare_heaps(3);
        let region = test.region();
        let (_, owner) = region.borrow_spare(0).unwrap();
        let (_, recipient) = region.borrow_spare(1).unwrap();
        let (_, sender) = region.borrow_spare(2).unwrap();
        let message = layout(MESSAGE_BYTES, 8);
        let small = layout(HOMEBOUND, 8);
        // Give the sender a block of the owner to use for its message to the recipient.
        // SAFETY: all three spares are borrowed and each block is freed once with its layout.
        unsafe {
            let envelope = NonNull::new(owner.alloc(message)).unwrap();
            sender.dealloc(envelope, message);
            for _ in 0..2 {
                let block = NonNull::new(recipient.alloc(small)).unwrap();
                sender.dealloc(block, small);
            }
        }
        region.release(owner);
        region.release(recipient);
        region.release(sender);

        region.trim();
        assert_eq!(
            used(&region),
            0,
            "the message must reach its owner and be released"
        );
    }

    /// Frees into a chain of `n` idle spare heaps and checks that the rescue nests `depth` deep.
    /// Spare `i` holds a full message bin of blocks of spare `i + 1`, whose last miss was an
    /// overflow, and a bound heap posts two blocks to spare 0. If `foreign`, the message that
    /// carries them is a block of spare 1.
    fn free_into_a_chain_of_idle_spares(n: usize, foreign: bool, depth: usize) {
        let test = TestRegion::new(320, 1).with_spare_heaps(n);
        let region = test.region();
        let bound = region.heap().unwrap();
        let message = layout(MESSAGE_BYTES, 8);
        let homebound = layout(HOMEBOUND, 8);

        // Borrow every spare, and have each allocate messages until its bin is empty.
        let spares: Vec<&HeapData> = (0..n)
            .map(|i| {
                let (index, data) = region.borrow_spare(i).unwrap();
                assert_eq!(index, i);
                data
            })
            .collect();
        let mut own: Vec<Vec<NonNull<u8>>> = Vec::new();
        for data in &spares {
            let mut blocks = Vec::new();
            while blocks.len() < 129 || data.bin_len(MESSAGE_CLASS) != 0 {
                // SAFETY: the spare is borrowed.
                blocks.push(NonNull::new(unsafe { data.alloc(message) }).unwrap());
            }
            own.push(blocks);
        }
        // SAFETY: as above.
        let home: Vec<NonNull<u8>> = (0..2)
            .map(|_| NonNull::new(unsafe { spares[0].alloc(homebound) }).unwrap())
            .collect();

        // Spare i frees 128 blocks of spare i + 1, which fill its bin after one overflow.
        for i in 0..n - 1 {
            for block in own[i + 1].drain(..128) {
                // SAFETY: the block is live with this layout and freed once.
                unsafe { spares[i].dealloc(block, message) };
            }
            let bin = spares[i].bin(MESSAGE_CLASS);
            assert_eq!(spares[i].bin_len(MESSAGE_CLASS), 128);
            assert_eq!(usize::from(bin.capacity.get()), 128);
            assert_eq!(bin.misses.get() & (UNDERFLOW | OVERFLOW), OVERFLOW);
        }
        for data in &spares {
            assert!(!data.release_claim(), "no mail waits");
        }
        for data in &spares {
            assert!(!data.is_claimed() && !data.has_mail());
        }
        let before: Vec<usize> = spares.iter().map(|d| d.bin_len(MESSAGE_CLASS)).collect();

        // The bound heap sends the two blocks home and flushes. Its message is the newest block
        // of its message bin.
        if foreign {
            let block = own[1].pop().unwrap();
            // SAFETY: the block is live with this layout and freed once.
            unsafe { bound.dealloc(block, message) };
            assert_eq!(bound.data.bin_len(MESSAGE_CLASS), 1);
        }
        region.deepest_rescue.store(0, Ordering::Relaxed);
        free_all(&bound, homebound, home);
        bound.flush();
        assert_eq!(
            region.deepest_rescue.load(Ordering::Relaxed),
            depth,
            "how deep the rescues nested"
        );

        // Look at every spare, check the heaps together, and give everything back.
        let mut seen = std::collections::BTreeSet::new();
        for (i, data) in spares.iter().enumerate() {
            let (index, borrowed) = region.borrow_spare(i).unwrap();
            assert_eq!(index, i);
            assert!(core::ptr::eq(*data, borrowed));
            assert!(
                i < 2 || data.bin_len(MESSAGE_CLASS) == before[i],
                "the rescue went on to spare {i}"
            );
            // SAFETY: the spare is borrowed and no thread frees remotely.
            unsafe { data.validate(&mut seen) };
            data.release_claim();
        }
        bound.validate_into(&mut seen);
        for blocks in own {
            free_all(&bound, message, blocks);
        }
        bound.flush();
        drop(bound);
        region.trim();
        assert_eq!(used(&region), 0, "every block went back");
    }

    #[test]
    fn a_free_into_a_chain_of_idle_spares_reads_one_at_a_time() {
        free_into_a_chain_of_idle_spares(16, false, 1);
    }

    #[test]
    fn a_message_of_an_idle_spare_goes_home_on_its_own() {
        free_into_a_chain_of_idle_spares(16, true, 2);
    }

    #[test]
    fn a_given_up_heap_that_is_read_for_nobody_flushes_no_bin() {
        // A heap is given up while it has blocks out for one message more than its message bin
        // holds. The owner of the envelopes stays held.
        let test = TestRegion::new(64, 2);
        let region = test.region();
        let (given, owner) = (region.heap().unwrap(), region.heap().unwrap());
        let small = layout(HOMEBOUND, 8);
        let waiting = MESSAGE_CLASS.bin_initial() + 1;
        let filed = alloc_many(&given, small, waiting);
        let envelopes = alloc_many(&owner, layout(MESSAGE_BYTES, 8), waiting);
        let trigger = given.alloc(small).unwrap();
        let data = given.data;
        let id = data.id();
        drop(given);

        // Senders post one message more than the given-up heap's message bin holds, each with
        // one of its blocks in an envelope of the owner, and do not read it.
        let class = Class::for_size(HOMEBOUND).index() as u32;
        for (block, envelope) in filed.iter().zip(&envelopes) {
            let envelope = envelope.as_ptr().cast::<Message>();
            // SAFETY: the envelope is a live block of the owner that the test gives up, and the
            // block in it is a live block of the given-up heap.
            unsafe {
                (*envelope).count = 1;
                (*envelope).class = class;
                (*envelope).blocks[0] = block.as_ptr().cast();
                assert!(!data.post(envelope.cast(), envelope.cast()));
            }
        }

        // One more block reads the given-up heap for nobody.
        // SAFETY: the block is a live block of the given-up heap, given up here.
        unsafe { region.post_blocks(id, &[trigger.as_ptr().cast()]) };

        // Every envelope comes home on its own. A flushed bin would have sent a run.
        let mut node = owner
            .data
            .shared
            .inbox
            .load(Ordering::Acquire)
            .map_addr(|addr| addr & !HELD);
        let mut singles = 0;
        while !node.is_null() {
            assert_eq!(node.addr() & SINGLE, SINGLE, "a bin was flushed into a run");
            singles += 1;
            // SAFETY: inbox nodes are live blocks linked through their first words, and nothing
            // posts to the owner meanwhile.
            node = unsafe { (*node.map_addr(|addr| addr & !SINGLE)).next };
        }
        assert_eq!(singles, waiting);

        // The owner takes its envelopes in, and every block goes back.
        owner.flush();
        drop(owner);
        region.trim();
        assert_eq!(used(&region), 0, "every block went back");
    }

    #[test]
    fn a_thread_without_a_heap_can_still_free() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let (small, huge) = (layout(300, 8), layout(2 << 20, 1));
        let blocks = alloc_many(&heap, small, 50);
        let big = heap.alloc(huge).unwrap();
        for block in blocks {
            // SAFETY: allocated with this layout and freed once.
            unsafe { region.dealloc(block, small) };
        }
        // SAFETY: as above.
        unsafe { region.dealloc(big, huge) };
        heap.validate();
        heap.flush();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn blocks_freed_to_the_heap_of_a_thread_that_has_gone_are_not_stranded() {
        // A producer allocates and exits, and a consumer frees what it made. Nobody holds the
        // producer's heap, so nobody would read the mail that the frees send it.
        let test = TestRegion::new(512, 2);
        let region = test.region();
        let consumer = region.heap().unwrap();
        let producer = region.heap().unwrap();
        let layout = layout(1024, 8);
        // Miri runs enough of them to fill a few slabs.
        let count = if cfg!(miri) { 1000 } else { 16_000 };
        let blocks = alloc_many(&producer, layout, count);
        drop(producer);
        let held = used(&region);
        assert!(held >= count * 1024);
        free_all(&consumer, layout, blocks);
        consumer.flush();
        consumer.validate();
        // The producer's heap keeps what a heap keeps for its next thread, a slab of the class,
        // and the consumer the slab its messages were made of.
        assert!(
            used(&region) <= 4 * CHUNK_SIZE,
            "{} of {held} bytes are still held for a heap that nobody uses",
            used(&region)
        );
        // The next thread to take the slot finds a heap that works.
        let next = region.heap().unwrap();
        next.validate();
        let again = alloc_many(&next, layout, 100);
        free_all(&next, layout, again);
        drop(next);
        drop(consumer);
        region.trim();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn a_free_without_a_heap_to_a_heap_that_nobody_holds_is_taken_in() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(2048, 8);
        // Every free reads the heap's mail on its own, which Miri does slowly, so it gets the
        // blocks of two slabs.
        let count = if cfg!(miri) { 40 } else { 1000 };
        let blocks = alloc_many(&heap, layout, count);
        drop(heap);
        assert!(used(&region) >= count * 2048);
        for block in blocks {
            // SAFETY: allocated with this layout and freed once.
            unsafe { region.dealloc(block, layout) };
        }
        assert_eq!(
            used(&region),
            CHUNK_SIZE,
            "the heap keeps one slab of the class"
        );
    }

    #[test]
    fn mail_that_arrives_as_a_heap_is_let_go_is_read_by_whoever_lets_go() {
        let test = TestRegion::new(128, 2);
        let region = test.region();
        let sender = region.heap().unwrap();
        let owner = region.heap().unwrap();
        let layout = layout(2048, 8);
        let blocks = alloc_many(&owner, layout, 1000);
        // The mail arrives while the owner still holds its heap, so the sender leaves it to the
        // owner, and the owner then lets go without another look at its inbox, as a thread does
        // that exits between the two.
        free_all(&sender, layout, blocks);
        sender.flush();
        let owner = owner.leak();
        assert!(owner.has_mail());
        assert!(
            owner.release_claim(),
            "the mail was waiting as the heap was let go"
        );
        region.vacate();
        assert!(used(&region) >= 1000 * 2048);
        region.rescue(owner);
        assert!(!owner.has_mail() && !owner.is_claimed());
        assert!(used(&region) <= 4 * CHUNK_SIZE, "{} bytes", used(&region));
    }

    #[test]
    fn trimming_empties_idle_heaps() {
        let test = TestRegion::new(128, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        let layout = layout(1000, 8);
        let blocks = alloc_many(&heap, layout, 200);
        free_all(&heap, layout, blocks);
        let held = used(&region);
        assert!(held > 0);

        // A heap that is in use is skipped, an idle one is flushed.
        region.trim();
        assert_eq!(used(&region), held);
        drop(heap);
        region.trim();
        assert_eq!(used(&region), 0);
    }

    #[test]
    fn threads_that_start_together_each_get_a_heap() {
        // Found by the benchmarks. Sixteen threads starting at once could make a claim fail
        // although there were free slots, because the search window lagged behind the claims.
        const THREADS: usize = 16;
        for _ in 0..iterations(300) {
            let test = TestRegion::new(1, THREADS);
            let region = test.region();
            let barrier = std::sync::Barrier::new(THREADS);
            let claimed: usize = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            let heap = region.heap();
                            // Every thread holds its claim until all of them have tried.
                            barrier.wait();
                            heap.is_some()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| usize::from(handle.join().unwrap()))
                    .sum()
            });
            assert_eq!(claimed, THREADS, "a claim failed with free slots");
        }
    }

    #[test]
    fn threads_that_free_each_others_blocks_lose_nothing() {
        const THREADS: usize = 4;
        let test = TestRegion::new(256, THREADS);
        let region = test.region();
        let rounds = iterations(200);
        let (senders, receivers): (Vec<_>, Vec<_>) = (0..THREADS)
            .map(|_| std::sync::mpsc::channel::<Vec<(usize, usize)>>())
            .unzip();
        std::thread::scope(|scope| {
            for (id, receiver) in receivers.into_iter().enumerate() {
                let next = senders[(id + 1) % THREADS].clone();
                let region = &region;
                scope.spawn(move || {
                    let heap = region.heap().unwrap();
                    let mut rng = Rng::new(id as u64);
                    for _ in 0..rounds {
                        let batch: Vec<_> = (0..64)
                            .map(|_| {
                                let size = rng.between(1, 2000);
                                let block = heap.alloc(layout(size, 8)).unwrap();
                                // SAFETY: the block holds `size` bytes and is ours.
                                unsafe { block.as_ptr().write_bytes(id as u8, size) };
                                (block.as_ptr().addr(), size)
                            })
                            .collect();
                        next.send(batch).unwrap();
                        let batch = receiver.recv().unwrap();
                        for (addr, size) in batch {
                            let block = region.chunk_ptr(0).with_addr(addr);
                            // SAFETY: the sender allocated the block with this size and gave it up.
                            unsafe { heap.dealloc(NonNull::new(block).unwrap(), layout(size, 8)) };
                        }
                    }
                    heap
                });
            }
            drop(senders);
        });
        region.trim();
        assert_eq!(used(&region), 0, "every block came home");
    }

    #[test]
    fn oversized_alignment_is_refused() {
        let test = TestRegion::new(16, 1);
        let region = test.region();
        let heap = region.heap().unwrap();
        assert!(heap.alloc(layout(8, 2 * MAX_ALIGN)).is_none());
        assert!(heap.alloc(layout(8, MAX_ALIGN)).is_some());
    }

    #[test]
    fn an_all_zero_slot_is_an_unclaimed_heap() {
        // SAFETY: the claim under test. Miri verifies that no field is read while invalid.
        let data: HeapData = unsafe { MaybeUninit::zeroed().assume_init() };
        let test = TestRegion::new(4, 1);
        let region = test.region();
        assert!(!data.is_claimed());
        assert_eq!(data.claim(0, &region), Claim::Won);
        assert_eq!(
            data.claim(0, &region),
            Claim::Held,
            "a claimed slot cannot be claimed again"
        );
        data.release_claim();
        assert_eq!(data.claim(0, &region), Claim::Won);
    }

    #[test]
    fn random_traffic_across_three_heaps_keeps_every_invariant() {
        for seed in 0..iterations(20) as u64 {
            let test = TestRegion::new(160, 3);
            random_traffic(&test.region(), seed, iterations(4_000));
        }
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::*;
    use crate::mailloc::{
        sync::AtomicBool,
        testing::{TestRegion, forever, model_within},
    };
    use core::mem;
    use loom::thread;

    /// A pointer that may be moved to another thread.
    struct SendPtr(NonNull<u8>);
    // SAFETY: the pointers are only handed to allocator calls and compared, never dereferenced
    // concurrently.
    unsafe impl Send for SendPtr {}

    /// 8 KiB blocks, which come eight to a slab.
    fn layout() -> Layout {
        Layout::from_size_align(8192, 8).unwrap()
    }

    #[test]
    fn two_threads_never_claim_the_same_heap() {
        loom::model(|| {
            let test = TestRegion::new(1, 1);
            let region = test.region();
            // SAFETY: both threads are joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let other = thread::spawn(move || shared.heap());
            let mine = region.heap();
            let theirs = other.join().unwrap();
            // The winners hold their handles until here, so the single slot cannot be reused.
            assert!(mine.is_some() ^ theirs.is_some());
            assert_eq!(
                region.stats().heaps_in_use,
                1,
                "the count of free slots is off"
            );
        });
    }

    #[test]
    fn concurrent_claims_each_find_a_free_slot() {
        model_within(3, || {
            let test = TestRegion::new(1, 2);
            let region = test.region();
            // SAFETY: both threads are joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let other = thread::spawn(move || shared.heap());
            let mine = region.heap();
            let theirs = other.join().unwrap();
            assert!(
                mine.is_some() && theirs.is_some(),
                "a claim failed with a free slot"
            );
            assert_eq!(
                region.stats().heaps_in_use,
                2,
                "the count of free slots is off"
            );
        });
    }

    #[test]
    fn a_claim_racing_a_release_finds_the_slot_or_leaves_it_free() {
        loom::model(|| {
            let test = TestRegion::new(1, 1);
            let region = test.region();
            let held = region.heap().unwrap();
            // SAFETY: the thread is joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let other = thread::spawn(move || shared.heap());
            drop(held);
            let theirs = other.join().unwrap();
            // The release was counted exactly once, so the slot is either theirs or free.
            assert!(theirs.is_some() != region.heap().is_some());
        });
    }

    #[test]
    fn threads_without_a_heap_never_share_a_spare() {
        /// Borrows the spare and checks that no other thread is inside it.
        fn borrow_alone(region: &Region<'_>, inside: &AtomicBool) {
            let (_, data) = region.borrow_spare(0).unwrap();
            assert!(
                !inside.swap(true, Ordering::Relaxed),
                "two threads borrowed one spare"
            );
            inside.store(false, Ordering::Relaxed);
            data.release_claim();
        }
        loom::model(|| {
            let test = TestRegion::new(1, 1).with_spare_heaps(1);
            let region = test.region();
            let inside = loom::sync::Arc::new(AtomicBool::new(false));
            // SAFETY: the thread is joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let theirs = loom::sync::Arc::clone(&inside);
            let other = thread::spawn(move || borrow_alone(shared, &theirs));
            borrow_alone(&region, &inside);
            other.join().unwrap();
        });
    }

    #[test]
    fn blocks_sent_while_the_owner_allocates_are_never_lost() {
        loom::model(|| {
            // Two chunks, so the second slab takes the last of them and the region is full.
            let test = TestRegion::new(2, 1);
            let region = test.region();
            let owner = region.heap().unwrap();
            let layout = layout();
            let blocks: std::vec::Vec<_> = (0..16)
                .map(|_| owner.alloc(layout).expect("sixteen blocks fit"))
                .collect();
            let (x, y) = (blocks[2], blocks[5]);
            let (x_send, y_send) = (SendPtr(x), SendPtr(y));

            // SAFETY: the freeing thread is joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let freer = thread::spawn(move || {
                // SAFETY: both blocks are live, allocated with this layout, and freed once.
                unsafe {
                    shared.dealloc(x_send.0, layout);
                    shared.dealloc(y_send.0, layout);
                }
            });
            // This races with the frees. Whatever it finds must be one of the two freed blocks.
            let mut got = std::vec![owner.alloc(layout)];
            freer.join().unwrap();

            // Both frees have completed, so both blocks must be recoverable.
            while let Some(block) = owner.alloc(layout) {
                got.push(Some(block));
            }
            let mut found: std::vec::Vec<_> = got.into_iter().flatten().collect();
            found.sort();
            let mut expected = std::vec![x, y];
            expected.sort();
            assert_eq!(
                found, expected,
                "a freed block went missing or appeared twice"
            );
        });
    }

    #[test]
    fn mail_posted_as_its_heap_is_let_go_always_has_a_reader() {
        loom::model(|| {
            let test = TestRegion::new(2, 2);
            let region = test.region();
            let owner = region.heap().unwrap();
            let layout = layout();
            let block = SendPtr(owner.alloc(layout).unwrap());
            let slot = owner.data;
            mem::forget(owner);

            // SAFETY: the freeing thread is joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let freer = thread::spawn(move || {
                let block = block;
                // SAFETY: the block is live, allocated with this layout, and freed once.
                unsafe { shared.dealloc(block.0, layout) };
            });
            // The thread that owns the heap exits while the block is on its way home. Either it
            // finds the mail as it lets go, or the sender finds that nobody holds the heap.
            // SAFETY: the claim is this thread's, and nothing uses the heap afterwards.
            unsafe { slot.give_up() };
            freer.join().unwrap();
            assert!(!slot.is_claimed());
            assert!(
                !slot.has_mail(),
                "a block waits in the inbox of a heap that nobody holds or is coming for"
            );
            assert_eq!(region.stats().heaps_in_use, 0);
        });
    }

    #[test]
    fn mail_posted_while_a_sender_reads_for_nobody_has_a_reader() {
        model_within(2, || {
            let test = TestRegion::new(2, 2);
            let region = test.region();
            let owner = region.heap().unwrap();
            let layout = layout();
            let x = SendPtr(owner.alloc(layout).unwrap());
            let y = SendPtr(owner.alloc(layout).unwrap());
            let slot = owner.data;
            drop(owner);

            // Both blocks go home to a heap that nobody holds. A sender that reads the mail for it
            // finds what the other sent meanwhile as it lets go.
            // SAFETY: the threads are joined below, before the region goes away.
            let (one, two) = unsafe { (forever(&region), forever(&region)) };
            let first = thread::spawn(move || {
                let x = x;
                // SAFETY: the block is live, allocated with this layout, and freed once.
                unsafe { one.dealloc(x.0, layout) };
            });
            let second = thread::spawn(move || {
                let y = y;
                // SAFETY: as above.
                unsafe { two.dealloc(y.0, layout) };
            });
            first.join().unwrap();
            second.join().unwrap();
            assert!(!slot.is_claimed());
            assert!(
                !slot.has_mail(),
                "a block waits in the inbox of a heap that nobody holds or is coming for"
            );
        });
    }

    #[test]
    fn mail_posted_while_a_spare_is_borrowed_has_a_reader() {
        model_within(2, || {
            let test = TestRegion::new(2, 1).with_spare_heaps(1);
            let region = test.region();
            let layout = layout();
            let (_, spare) = region.borrow_spare(0).unwrap();
            // SAFETY: the borrow holds the claim.
            let block = SendPtr(NonNull::new(unsafe { spare.alloc(layout) }).unwrap());
            region.release(spare);

            // The block goes home while this thread borrows the spare. Either the borrower finds
            // the mail as it lets go, or the sender finds that nobody holds the spare.
            // SAFETY: the freeing thread is joined below, before the region goes away.
            let shared = unsafe { forever(&region) };
            let freer = thread::spawn(move || {
                let block = block;
                // SAFETY: the block is live, allocated with this layout, and freed once.
                unsafe { shared.dealloc(block.0, layout) };
            });
            let (_, borrowed) = region.borrow_spare(0).unwrap();
            region.release(borrowed);
            freer.join().unwrap();
            assert!(!spare.is_claimed());
            assert!(
                !spare.has_mail(),
                "a block waits in the inbox of a spare that nobody holds or is coming for"
            );
        });
    }

    #[test]
    fn two_senders_and_the_owner_reading_its_inbox_lose_nothing() {
        loom::model(|| {
            let test = TestRegion::new(1, 1);
            let region = test.region();
            let owner = region.heap().unwrap();
            let layout = layout();
            let blocks: std::vec::Vec<_> = (0..8)
                .map(|_| owner.alloc(layout).expect("eight blocks fit"))
                .collect();
            let (x, y) = (SendPtr(blocks[0]), SendPtr(blocks[1]));
            // SAFETY: the threads are joined below, before the region goes away.
            let (one, two) = unsafe { (forever(&region), forever(&region)) };
            let first = thread::spawn(move || {
                let x = x;
                // SAFETY: the block is live, allocated with this layout, and freed once.
                unsafe { one.dealloc(x.0, layout) };
            });
            let second = thread::spawn(move || {
                let y = y;
                // SAFETY: as above.
                unsafe { two.dealloc(y.0, layout) };
            });
            // SAFETY: this thread holds the owner's claim.
            unsafe { owner.data.drain_inbox(&region, false) };
            first.join().unwrap();
            second.join().unwrap();
            // SAFETY: as above.
            unsafe { owner.data.drain_inbox(&region, false) };
            let mut seen = std::collections::BTreeSet::new();
            owner.validate_into(&mut seen);
            assert!(
                seen.contains(&blocks[0].as_ptr().addr())
                    && seen.contains(&blocks[1].as_ptr().addr())
            );
        });
    }
}
