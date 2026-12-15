//! Drives `Bcmalloc`, the front end that a program installs as its allocator, from several
//! threads against a block model.
//!
//! One input runs one sequence of operations on a few allocators with different configurations.
//! Each operation runs on one of [`THREADS`] threads, one at a time and in the order of the
//! input: allocations through `GlobalAlloc` and the C-style calls, frees with a layout and
//! without, reallocations, queries, flushes and thread exits. A thread binds a heap of an
//! allocator on first use and gives it back when it exits, and a thread that finds no heap
//! borrows a spare one, so the same block is often allocated and freed by different heaps.
//!
//! The model knows every live block and how large its allocator says the whole block is. It
//! checks that a block is aligned, lies in the region of its allocator alone, overlaps no other
//! block over its whole size, reads as zeros when it was asked for zeroed, keeps its contents
//! until it is freed, and is at least as large as asked. It checks the occupancy that an
//! allocator reports against the blocks that are live.
//!
//! A request may get no block wherever it needs something that is not ready yet: a region, a
//! heap for its thread, a new slab, a run of chunks, memory that the system has still to commit,
//! or a block that the heap takes first for a message to another heap. So a refusal fails the
//! input only where the heap of the thread has a free block for the request. A heap that takes
//! chunks for a new slab still has the other blocks of that slab, and must serve them to the next
//! requests of the same thread for the same layout, while no block of the allocator has gone back
//! since its region last had nothing in use. A call in between on the same allocator, or from the
//! same thread on another allocator that has a region, can change the heap or the spare heap that
//! the thread reaches, and the blocks are then not asked for. Until a block goes back,
//! no heap holds a block of another heap, so it has nothing to send. A thread that binds a heap
//! in a call leaves the heap that it borrowed before, so the blocks of a slab that the borrowed
//! heap made are not asked of it.
//!
//! A resize that fits the block leaves the block where it is. A thread resizes on a heap, also
//! where the block stays, so such a resize must succeed only for a thread that is known to reach
//! a heap: the allocator served it before, or the count of claimed heaps shows that it bound one
//! in the call. Any other resize is an allocation. An allocator that returns no block and has no
//! region is held against a region that the same configuration maps, which the system may refuse
//! and which must not be refused as unusable.
//!
//! An allocator must refuse an unusable configuration, an alignment past [`MAX_ALIGN`], a
//! `calloc` whose size overflows, and a query or a free of another allocator's block. Each
//! refusal is paired with the accepted case: the same request from the same thread on an
//! allocator that differs only in a capacity that is usable, the same call at the alignment of a
//! slab whose free blocks the heap of the thread holds or with a count that fits, or on the
//! block's own allocator.
//!
//! # Shared state
//!
//! A `Bcmalloc` keeps its region and its thread key for the life of the process, so the
//! allocators are statics that all inputs of a process share. Every input starts and ends with
//! the same check: no block is live, no heap is claimed and every region is whole. An input
//! leaves no thread behind, and trims every allocator at its end.
//!
//! The check at the end is weaker than "whole after one trim". A trim flushes the idle heaps in
//! order, and a heap that it flushes later can hand a block back to a heap that it has passed,
//! whose slab then stays until the next trim. An input therefore trims up to [`SETTLE_TRIMS`]
//! times, and fails if a region is not whole then.
//!
//! What an earlier input still leaves is where it stopped the clocks of the allocator. A crash
//! input that is replayed alone in a new process can therefore differ in these points:
//!
//! - The region and the thread key of an allocator are created by the first input that
//!   allocates from it.
//! - Memory that an earlier input committed stays committed, and its pages may still be there.
//! - A heap keeps its count of refills and its place in the region, so a maintenance step can
//!   fall on another operation and a block can lie at another address.
//!
//! A crash that depends on one of them needs the inputs before it to replay.
//!
//! One more point comes from the host. A thread that finds no heap borrows a spare one. The
//! allocator makes a number of spares that follows the CPUs of the host, and picks the first
//! spare of a thread from the address of its thread storage. Two such threads can therefore
//! share a spare in one process and not in another.
//!
//! The wall clock decides nothing here. The allocators give pages back only when they are asked
//! (`Purge::Manual`), and the target asks with a trim, which does not wait for memory to age.
//! They take their chunks from one part whatever CPU a thread runs on (`numa(false)`).

#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_allocator::bcmalloc::{
    Bcmalloc, Capacity, Commit, Config, Error, MAX_ALIGN, MAX_SMALL, Mapping, Purge, Stats,
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    alloc::{GlobalAlloc, Layout},
    collections::BTreeMap,
    ptr::NonNull,
    sync::mpsc::{Sender, channel},
    thread::{self, JoinHandle},
};

/// Input bytes that seed the [`FuzzRng`] stream.
const SEED_BYTES: usize = 8;

/// Length of the stream that the operations are sampled from.
const STREAM_BYTES: usize = 1 << 12;

/// Threads that one input allocates from.
const THREADS: usize = 3;

/// Operations in one input.
const MAX_OPERATIONS: usize = 256;

/// Most blocks that the model keeps live.
const MAX_LIVE: usize = 1 << 12;

/// Most blocks that one burst allocates or frees.
const MAX_BURST: usize = 1 << 10;

/// Most trims of every allocator at the end of an input, after which every region must be whole.
const SETTLE_TRIMS: usize = 8;

/// Largest block of a slab of one chunk. The allocator rounds a request up to a block, and to a
/// power of two that is at least its alignment where it asks for more than [`C_ALIGN`].
const SLAB_BYTES: usize = 1 << 13;

/// Chunks of the slab of a block above [`SLAB_BYTES`].
const BIG_SLAB_CHUNKS: usize = 8;

/// Chunks that a region commits together.
const RUN_CHUNKS: usize = 64;

/// The unit of a region's capacity.
const CHUNK: usize = 1 << 16;

/// The alignment of a block from the C-style calls.
const C_ALIGN: usize = 16;

/// Bytes that the model writes and checks at each end of a block above [`MAX_SMALL`].
const EDGE_BYTES: usize = 1 << 12;

/// Sizes at which the allocator changes how it serves a request.
const EDGES: [usize; 10] = [
    1,
    16,
    1023,
    1024,
    8192,
    8193,
    MAX_SMALL,
    MAX_SMALL + 1,
    CHUNK + 1,
    2 * CHUNK,
];

/// The index in [`ALLOCATORS`] of the allocator whose region is backed up front.
const BACKED: usize = 4;

/// The index in [`ALLOCATORS`] of the allocator whose configuration is unusable: its capacity
/// is less than one chunk.
const REFUSED: usize = 5;

/// The index in [`ALLOCATORS`] of the allocator that differs from the unusable one only in its
/// capacity, which is usable.
const ACCEPTED: usize = 6;

/// The configuration that the unusable allocator and its usable twin share but for the capacity.
const TWIN: Config = Config::new().purge(Purge::Manual).numa(false);

/// Heaps of the allocator with fewer heaps than the input has threads.
const FEW_HEAPS: usize = 1;

/// The allocators under test, which every input of the process shares.
static ALLOCATORS: [Bcmalloc; 7] = [
    Bcmalloc::with_config(Config::new().purge(Purge::Manual).numa(false)),
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(64 << 20))
            .purge(Purge::Manual)
            .numa(false),
    ),
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(32 << 20))
            .max_heaps(FEW_HEAPS)
            .purge(Purge::Manual)
            .numa(false),
    ),
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(16 << 20))
            .pin(4 << 20)
            .prefault_pin(true)
            .purge(Purge::Manual)
            .numa(false),
    ),
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(8 << 20))
            .commit(Commit::Populate)
            .purge(Purge::Manual)
            .numa(false),
    ),
    Bcmalloc::with_config(TWIN.capacity(Capacity::Fixed(CHUNK - 1))),
    Bcmalloc::with_config(TWIN.capacity(Capacity::Fixed(2 * RUN_CHUNKS * CHUNK))),
];

/// How a block is freed.
#[derive(Clone, Copy, Debug)]
enum Release {
    /// With the layout it was allocated with.
    Layout,
    /// With the layout that the allocator tells for it.
    BlockLayout,
    /// Without a layout.
    Unsized,
}

/// One operation of a thread on an allocator.
#[derive(Clone, Copy, Debug)]
enum Operation {
    Alloc {
        size: usize,
        align: usize,
        zeroed: bool,
    },
    Malloc {
        size: usize,
    },
    Calloc {
        count: usize,
        size: usize,
    },
    AllocMany {
        size: usize,
        count: usize,
    },
    Free {
        slot: usize,
        release: Release,
    },
    FreeMany {
        count: usize,
    },
    FreeByStranger {
        slot: usize,
    },
    Realloc {
        slot: usize,
        size: usize,
        sized: bool,
    },
    Query {
        slot: usize,
    },
    FlushThread,
    Exit,
    Trim,
    Check,
}

/// An operation with the allocator and the thread that it runs on.
#[derive(Clone, Copy, Debug)]
struct Step {
    allocator: usize,
    thread: usize,
    operation: Operation,
}

/// A request size, weighted towards the small sizes that most programs ask for.
fn size(u: &mut Unstructured<'_>) -> Result<usize> {
    Ok(match u.int_in_range(0..=15_u8)? {
        0..=7 => u.int_in_range(1..=512)?,
        8..=10 => u.int_in_range(1..=8192 + 64)?,
        11..=12 => u.int_in_range(1..=MAX_SMALL + 4096)?,
        13..=14 => *u.choose(&EDGES)?,
        _ => u.int_in_range(1..=48)? * CHUNK - u.int_in_range(0..=CHUNK - 1)?,
    })
}

/// A request alignment, up to twice [`MAX_ALIGN`] and weighted towards the small ones.
fn align(u: &mut Unstructured<'_>) -> Result<usize> {
    let pick = u.arbitrary::<u8>()?;
    let shift = match pick {
        0..=159 => pick % 5,
        160..=239 => pick % 17,
        _ => 16 + pick % 8,
    };
    Ok(1 << shift)
}

/// The length of a burst, which is long enough now and then to overflow a heap's bins.
fn burst(u: &mut Unstructured<'_>, long: bool) -> Result<usize> {
    u.int_in_range(1..=if long { MAX_BURST } else { 128 })
}

impl<'a> Arbitrary<'a> for Step {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let allocator = u.choose_index(ALLOCATORS.len())?;
        let thread = u.choose_index(THREADS)?;
        let slot = usize::from(u.arbitrary::<u16>()?);
        let operation = match u.arbitrary::<u8>()? {
            0..=39 => Operation::Alloc {
                size: size(u)?,
                align: align(u)?,
                zeroed: slot % 4 == 0,
            },
            40..=64 => Operation::Malloc {
                size: if slot % 16 == 0 { 0 } else { size(u)? },
            },
            65..=79 => {
                let size = size(u)?;
                Operation::Calloc {
                    count: match slot % 16 {
                        0 => (usize::MAX / size).saturating_add(1),
                        1 => 0,
                        _ => u.int_in_range(1..=1 + 4096 / size)?,
                    },
                    size,
                }
            }
            80..=94 => Operation::AllocMany {
                size: u.int_in_range(1..=1024)?,
                count: burst(u, slot % 4 == 0)?,
            },
            95..=139 => Operation::Free {
                slot,
                release: match slot % 3 {
                    0 => Release::Layout,
                    1 => Release::BlockLayout,
                    _ => Release::Unsized,
                },
            },
            140..=154 => Operation::FreeMany {
                count: burst(u, slot % 4 == 0)?,
            },
            155..=160 => Operation::FreeByStranger { slot },
            161..=195 => Operation::Realloc {
                slot,
                size: size(u)?,
                sized: slot % 2 == 0,
            },
            196..=215 => Operation::Query { slot },
            216..=225 => Operation::FlushThread,
            226..=235 => Operation::Exit,
            236..=243 => Operation::Trim,
            _ => Operation::Check,
        };
        Ok(Self {
            allocator,
            thread,
            operation,
        })
    }
}

/// The steps of one scenario.
#[derive(Debug)]
struct FuzzInput {
    steps: Vec<Step>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        // libFuzzer starts from inputs of a few bytes and lengthens them slowly. The input's head
        // seeds a stream that the rest of the input overwrites from its start, so every input,
        // even an empty one, samples a whole scenario.
        let seed = u.bytes(u.len().min(SEED_BYTES))?.to_vec();
        let mut stream = vec![0; STREAM_BYTES];
        FuzzRng::new(seed).fill_bytes(&mut stream);
        let literal = u.bytes(u.len())?;
        let literal = &literal[..literal.len().min(STREAM_BYTES)];
        stream[..literal.len()].copy_from_slice(literal);
        let u = &mut Unstructured::new(&stream);

        let steps = (0..MAX_OPERATIONS)
            .map(|_| u.arbitrary())
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { steps })
    }
}

/// A call into an allocator that a thread runs.
type Job = Box<dyn FnOnce() + Send>;

/// A thread that runs one job at a time, as the scenario hands them to it.
struct Worker {
    jobs: Sender<Job>,
    handle: JoinHandle<()>,
}

impl Worker {
    fn spawn() -> Self {
        let (jobs, inbox) = channel::<Job>();
        let handle = thread::spawn(move || {
            for job in inbox {
                job();
            }
        });
        Self { jobs, handle }
    }

    /// Runs `job` on the thread and waits for what it returns.
    fn run<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> T {
        let (reply, result) = channel();
        self.jobs
            .send(Box::new(move || {
                reply.send(job()).expect("the scenario waits")
            }))
            .expect("the thread is alive");
        result.recv().expect("the thread ran the job")
    }

    /// Ends the thread, which gives its heaps back, and waits until it is gone.
    fn exit(self) {
        drop(self.jobs);
        self.handle.join().expect("the thread ended");
    }
}

/// The start of a block as its allocator returned it, which a job carries between the threads
/// of a scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Start(NonNull<u8>);

// SAFETY: a block belongs to no thread, and its allocator serves and frees it on any thread. The
// scenario runs one job at a time, so no two threads touch a block at once.
unsafe impl Send for Start {}

impl Start {
    const fn ptr(self) -> *mut u8 {
        self.0.as_ptr()
    }

    const fn non_null(self) -> NonNull<u8> {
        self.0
    }

    fn addr(self) -> usize {
        self.0.addr().get()
    }
}

/// What an allocator reported before a call and after it.
#[derive(Clone, Copy)]
struct Seen {
    before: Option<Stats>,
    after: Option<Stats>,
}

impl Seen {
    /// Whether the thread of the call bound a heap in it. No other thread runs meanwhile, so a
    /// heap that is claimed after the call and was not before it is the one of this thread. An
    /// allocator without a region has no heap claimed.
    fn bound(self) -> bool {
        let claimed = |stats: Option<Stats>| stats.map_or(0, |stats| stats.heaps_in_use);
        claimed(self.after) > claimed(self.before)
    }
}

/// A slab that the heap of a thread made for a layout, with blocks that it has not handed out.
#[derive(Clone, Copy)]
struct Fresh {
    allocator: usize,
    thread: usize,
    layout: Layout,
    unused: usize,
}

/// A block that the model holds.
#[derive(Clone, Copy)]
struct Live {
    allocator: usize,
    start: Start,
    /// The bytes of the whole block, as its allocator tells them.
    usable: usize,
    /// A layout that the block can be freed and resized with.
    layout: Layout,
    /// The bytes that were asked for, which is zero where the layout has one byte.
    len: usize,
    seed: u8,
}

/// The parts of a block of `size` bytes that the model writes and checks: all of a block up to
/// [`MAX_SMALL`], and both ends of a larger one.
fn stamped(size: usize) -> [(usize, usize); 2] {
    if size <= MAX_SMALL {
        [(0, size), (size, 0)]
    } else {
        [(0, EDGE_BYTES), (size - EDGE_BYTES, EDGE_BYTES)]
    }
}

impl Live {
    fn ptr(&self) -> *mut u8 {
        self.start.ptr()
    }

    fn addr(&self) -> usize {
        self.start.addr()
    }

    /// Fills the block with its seed.
    fn write(&self) {
        for (offset, len) in stamped(self.len) {
            if len == 0 {
                continue;
            }
            // SAFETY: the block is live and the part lies in it.
            unsafe { self.ptr().add(offset).write_bytes(self.seed, len) };
        }
    }

    /// Checks that the first `limit` bytes of the live block at `start`, which hold what this
    /// block held, still hold its seed. A part of this block past `limit` is not touched.
    fn verify(&self, start: Start, limit: usize) {
        for (offset, len) in stamped(self.len) {
            let len = len.min(limit.saturating_sub(offset));
            if len == 0 {
                continue;
            }
            // SAFETY: the block at `start` is live and at least `limit` bytes long, and the part
            // ends at or before `limit`.
            let bytes = unsafe { core::slice::from_raw_parts(start.ptr().add(offset), len) };
            assert!(
                bytes.iter().all(|&byte| byte == self.seed),
                "a live block changed"
            );
        }
    }
}

/// Checks that an allocator that no thread is using holds nothing: no heap is claimed and its
/// region is whole. An allocator that never allocated has no region yet.
fn check_idle() {
    for (index, allocator) in ALLOCATORS.iter().enumerate() {
        let Some(stats) = allocator.stats() else {
            continue;
        };
        assert_ne!(index, REFUSED, "an unusable configuration made a region");
        assert_eq!(
            stats.heaps_in_use, 0,
            "allocator {index} has a claimed heap"
        );
        assert_eq!(
            stats.free, stats.capacity,
            "allocator {index} holds memory with no block in use"
        );
    }
}

/// Checks an allocator that returned no block and has no region. The system may refuse a region
/// to a usable configuration, and then refuses or grants one that is mapped with the same
/// configuration. The allocator must not refuse the configuration as unusable.
fn check_unmapped(index: usize) {
    if index == REFUSED {
        return;
    }
    assert_ne!(
        Mapping::new(ALLOCATORS[index].config()).err(),
        Some(Error::InvalidConfig),
        "allocator {index} refused a usable configuration"
    );
}

/// Whether a resize of a block of `usable` bytes to `layout` needs no new block. A block of
/// whole chunks stays where it is while the request still takes whole chunks and no more of
/// them. A block of a slab stays while the new size fits in it and fills at least half of it.
fn stays(usable: usize, layout: Layout) -> bool {
    let run = layout.align() > CHUNK || layout.size() > MAX_SMALL;
    if usable > MAX_SMALL {
        run && layout.size().div_ceil(CHUNK).max(2) <= usable / CHUNK
    } else {
        !run && (usable / 2..=usable).contains(&layout.size())
    }
}

/// The blocks that a heap has left of a slab that it made. An allocation of a block of `block`
/// bytes that took `claimed` bytes of chunks from the region made a slab for it and handed out
/// one of its blocks.
const fn unused_blocks(block: usize, claimed: usize) -> usize {
    let slab = if block <= SLAB_BYTES {
        CHUNK
    } else {
        BIG_SLAB_CHUNKS * CHUNK
    };
    if block <= MAX_SMALL && claimed >= slab {
        slab / block - 1
    } else {
        0
    }
}

/// The threads of a scenario and the model of its blocks.
struct Scenario {
    workers: [Option<Worker>; THREADS],
    live: Vec<Live>,
    spans: BTreeMap<usize, usize>,
    seed: u8,
    /// The slab that the last allocation made or drew on, if it has blocks left.
    fresh: Option<Fresh>,
    /// Whether no block of an allocator has gone back since its region last had nothing in use.
    /// Every block of a slab is then either live or still with the heap that made the slab.
    pristine: [bool; ALLOCATORS.len()],
    /// For each thread, the allocators of which it is known to reach a heap without new memory
    /// from the system: it holds a heap of the allocator, or it borrowed one that stays ready.
    reach: [[bool; ALLOCATORS.len()]; THREADS],
}

impl Scenario {
    /// Runs `job` on `thread`, which starts if it is not running.
    fn run<T: Send + 'static>(
        &mut self,
        thread: usize,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        self.workers[thread]
            .get_or_insert_with(Worker::spawn)
            .run(job)
    }

    /// Checks what an allocator reports against the model.
    fn check(&self, index: usize) {
        let Some(stats) = ALLOCATORS[index].stats() else {
            assert!(
                self.live.iter().all(|block| block.allocator != index),
                "an allocator with live blocks has a region"
            );
            return;
        };
        assert_ne!(index, REFUSED, "an unusable configuration made a region");
        let running = self.workers.iter().flatten().count();
        let heaps = ALLOCATORS[index].config().heap_count();
        assert!(stats.heaps_in_use <= running.min(heaps));
        assert!(stats.free <= stats.capacity);
        assert!(stats.committed <= stats.capacity);
        assert!(stats.resident <= stats.capacity);
        if let Capacity::Fixed(bytes) = ALLOCATORS[index].config().capacity_mode() {
            assert_eq!(stats.capacity, bytes / CHUNK * CHUNK);
        }

        // Every chunk that a live block of the allocator touches is in use.
        let mut chunks: Vec<usize> = self
            .live
            .iter()
            .filter(|block| block.allocator == index)
            .flat_map(|block| block.addr() / CHUNK..=(block.addr() + block.usable - 1) / CHUNK)
            .collect();
        chunks.sort_unstable();
        chunks.dedup();
        let chunks = chunks.len();
        let used = stats.capacity - stats.free;
        assert!(
            used >= chunks * CHUNK,
            "{used} bytes in use, blocks in {chunks} chunks"
        );
        assert!(stats.committed >= used && stats.resident >= used);
    }

    /// Records a block that an allocator handed out, after checking where it lies, and returns
    /// the bytes of the whole block.
    fn track(&mut self, allocator: usize, start: Start, layout: Layout, len: usize) -> usize {
        let addr = start.addr();
        assert_ne!(
            allocator, REFUSED,
            "an unusable configuration served a block"
        );
        assert!(addr.is_multiple_of(layout.align()), "a misaligned block");
        // The allocator that served the block knows it, and no other allocator does.
        let mut usable = 0;
        for (index, other) in ALLOCATORS.iter().enumerate() {
            let known = other.block_layout(start.non_null());
            if index == allocator {
                usable = known.expect("a block of its allocator").size();
            } else {
                assert_eq!(
                    known, None,
                    "allocator {index} knows a block of {allocator}"
                );
            }
        }
        assert!(usable >= layout.size(), "a block shorter than its request");
        // Blocks do not overlap anywhere in what their allocators say they hold.
        let end = addr
            .checked_add(usable)
            .expect("a block in the address space");
        if let Some((_, &before)) = self.spans.range(..=addr).next_back() {
            assert!(before <= addr, "a block overlaps the one before it");
        }
        if let Some((&next, _)) = self.spans.range(addr..).next() {
            assert!(next >= end, "a block overlaps the one after it");
        }
        self.spans.insert(addr, end);
        // A seed is never zero, so that a block that should read as zeros cannot pass by keeping
        // what an earlier block held.
        self.seed = self.seed % 255 + 1;
        let block = Live {
            allocator,
            start,
            usable,
            layout,
            len,
            seed: self.seed,
        };
        block.write();
        self.live.push(block);
        usable
    }

    /// Takes the slab of the last allocation out of the model, unless a call of `thread` on
    /// `allocator` cannot change the heap that the thread of the slab reaches in the allocator of
    /// the slab: the call is on another allocator, and on another thread or on one that has no
    /// region. A thread asks first for the spare heap that it borrowed last from any allocator,
    /// so its call on another allocator can move it to another spare.
    fn take_fresh(&mut self, thread: usize, allocator: usize) -> Option<Fresh> {
        let apart = |fresh: &Fresh| {
            fresh.allocator != allocator
                && (fresh.thread != thread || ALLOCATORS[allocator].stats().is_none())
        };
        if self.fresh.as_ref().is_some_and(apart) {
            return None;
        }
        self.fresh.take()
    }

    /// Notes that blocks of `allocator` may go back to a heap or to its region in a call of
    /// `thread`, after which no heap of the allocator is known to hold all the blocks of a slab.
    fn returns(&mut self, thread: usize, allocator: usize) {
        self.take_fresh(thread, allocator);
        self.pristine[allocator] = false;
    }

    /// Checks a block of `len` bytes that the allocator of `step` returned to its thread, which
    /// reads as zeros if `zeroed` and can be freed with `layout`, and records it. An allocator
    /// may return none unless the heap of the thread holds free blocks of a slab for the layout.
    /// Returns whether the allocator had a block.
    fn admit(
        &mut self,
        step: Step,
        block: Option<Start>,
        layout: Layout,
        len: usize,
        zeroed: bool,
        seen: Seen,
    ) -> bool {
        let index = step.allocator;
        self.pristine[index] |= seen.before.is_none_or(|stats| stats.free == stats.capacity);
        let bound = seen.bound();
        self.reach[step.thread][index] |= bound || block.is_some();
        // Blocks that the heap of this thread has left of a slab that it made for this layout.
        // A heap that the thread binds in this call is not the one that made the slab.
        let owner = (index, step.thread, layout);
        let unused = self
            .take_fresh(step.thread, index)
            .filter(|fresh| !bound && (fresh.allocator, fresh.thread, fresh.layout) == owner)
            .map_or(0, |fresh| fresh.unused);
        let Some(start) = block else {
            assert_eq!(
                unused, 0,
                "allocator {index} refused a block of a slab that it made"
            );
            if seen.after.is_none() {
                check_unmapped(index);
            }
            return false;
        };
        assert!(
            layout.align() <= MAX_ALIGN,
            "an alignment that is not supported"
        );
        if zeroed {
            // SAFETY: the block is live and `len` bytes long.
            let bytes = unsafe { core::slice::from_raw_parts(start.ptr(), len) };
            assert!(bytes.iter().all(|&byte| byte == 0), "a zeroed block");
        }
        let usable = self.track(index, start, layout, len);
        let claimed = seen
            .before
            .zip(seen.after)
            .map_or(0, |(before, after)| before.free.saturating_sub(after.free));
        let unused = match unused {
            0 if self.pristine[index] => unused_blocks(usable, claimed),
            0 => 0,
            unused => unused - 1,
        };
        self.fresh = (unused > 0).then_some(Fresh {
            allocator: index,
            thread: step.thread,
            layout,
            unused,
        });
        true
    }

    /// The layout of the slab whose free blocks the heap of the thread of `step` holds, if the
    /// last allocation left one there.
    fn slab_of(&self, step: Step) -> Option<Layout> {
        self.fresh
            .filter(|fresh| (fresh.allocator, fresh.thread) == (step.allocator, step.thread))
            .map(|fresh| fresh.layout)
    }

    /// Runs a call that must get no block on the thread of `step`. A thread that binds a heap in
    /// the call leaves the heap that it borrowed before, and with it the slab of the last
    /// allocation.
    fn refuse(
        &mut self,
        step: Step,
        call: impl FnOnce() -> Option<Start> + Send + 'static,
        message: &str,
    ) {
        let allocator = &ALLOCATORS[step.allocator];
        let before = allocator.stats();
        let block = self.run(step.thread, call);
        let bound = Seen {
            before,
            after: allocator.stats(),
        }
        .bound();
        assert_eq!(block, None, "{message}");
        self.reach[step.thread][step.allocator] |= bound;
        if bound {
            self.fresh = None;
        }
    }

    /// Runs one allocation of `layout` on the thread of `step`, then checks and records what it
    /// returned. Returns whether the allocator had a block.
    fn request(
        &mut self,
        step: Step,
        layout: Layout,
        len: usize,
        zeroed: bool,
        call: impl FnOnce() -> Option<Start> + Send + 'static,
    ) -> bool {
        let allocator = &ALLOCATORS[step.allocator];
        let before = allocator.stats();
        let block = self.run(step.thread, call);
        let after = allocator.stats();
        self.admit(step, block, layout, len, zeroed, Seen { before, after })
    }

    /// Allocates a block through `GlobalAlloc` and returns whether the allocator had one.
    fn alloc(&mut self, step: Step, size: usize, align: usize, zeroed: bool) -> bool {
        if self.live.len() == MAX_LIVE {
            return false;
        }
        let layout = Layout::from_size_align(size, align).expect("a valid layout");
        let allocator = &ALLOCATORS[step.allocator];
        self.request(step, layout, size, zeroed, move || {
            // SAFETY: the layout has a size above zero.
            let block = unsafe {
                if zeroed {
                    allocator.alloc_zeroed(layout)
                } else {
                    allocator.alloc(layout)
                }
            };
            NonNull::new(block).map(Start)
        })
    }

    /// Takes the block at `slot` out of the model, after checking its contents.
    fn take(&mut self, slot: usize) -> Option<Live> {
        if self.live.is_empty() {
            return None;
        }
        let block = self.live.swap_remove(slot % self.live.len());
        self.forget(&block);
        Some(block)
    }

    /// Checks the contents of a block that leaves the model.
    fn forget(&mut self, block: &Live) {
        block.verify(block.start, block.len);
        self.spans.remove(&block.addr());
    }

    /// Frees a block on `thread`.
    fn free(&mut self, thread: usize, block: Live, release: Release) {
        let allocator = &ALLOCATORS[block.allocator];
        let start = block.start;
        let layout = match release {
            Release::Layout => Some(block.layout),
            Release::BlockLayout => {
                // The allocator tells a layout that covers the block and frees it.
                let layout = allocator
                    .block_layout(start.non_null())
                    .expect("a block of the allocator");
                assert!(layout.size() >= block.len);
                Some(layout)
            }
            Release::Unsized => None,
        };
        self.run(thread, move || {
            // SAFETY: the model held the block, which the allocator handed out, and has forgotten
            // it. The layout is the one it was allocated with or the one the allocator tells.
            unsafe {
                match layout {
                    Some(layout) => allocator.dealloc(start.ptr(), layout),
                    None => allocator.free_unsized(start.non_null()),
                }
            }
        });
    }

    /// Frees blocks that have left the list of live ones on `thread`, in their order.
    fn free_many(&mut self, thread: usize, blocks: Vec<Live>) {
        for block in &blocks {
            self.forget(block);
        }
        self.run(thread, move || {
            for block in blocks {
                // SAFETY: the model held the block, which its allocator handed out for this
                // layout, and has forgotten it.
                unsafe { ALLOCATORS[block.allocator].dealloc(block.ptr(), block.layout) };
            }
        });
    }

    fn realloc(&mut self, thread: usize, slot: usize, size: usize, sized: bool) {
        if self.live.is_empty() {
            return;
        }
        let slot = slot % self.live.len();
        let old = self.live[slot];
        old.verify(old.start, old.len);
        self.returns(thread, old.allocator);
        // A resize without a layout returns a block aligned as the C-style calls align it.
        let align = if sized { old.layout.align() } else { C_ALIGN };
        let layout = Layout::from_size_align(size, align).expect("a valid layout");
        let allocator = &ALLOCATORS[old.allocator];
        // A resize without a layout moves a block that is not aligned as the C-style calls
        // align it.
        let stays = stays(old.usable, layout) && (sized || old.usable.is_multiple_of(C_ALIGN));
        let before = allocator.stats();
        let block = self.run(thread, move || {
            // SAFETY: the block is live with this layout, and the new size is not zero and makes
            // a valid layout.
            let block = unsafe {
                if sized {
                    allocator.realloc(old.ptr(), old.layout, size)
                } else {
                    allocator.realloc_unsized(old.start.non_null(), size)
                }
            };
            NonNull::new(block).map(Start)
        });
        let after = allocator.stats();
        // A thread resizes on a heap, also where the block stays, and the system may refuse a
        // heap to a thread that has reached none.
        let reached = self.reach[thread][old.allocator] || Seen { before, after }.bound();
        self.reach[thread][old.allocator] = reached || block.is_some();
        let Some(start) = block else {
            // A thread with a heap is never refused a resize that needs no new block. A refused
            // resize leaves the block as it was.
            assert!(
                !(reached && stays),
                "a resize that needs no new block was refused"
            );
            old.verify(old.start, old.len);
            return;
        };
        assert!(
            !stays || start == old.start,
            "a resize that needs no new block moved the block"
        );
        // The new block holds what the old one held, up to the shorter of the two.
        old.verify(start, old.len.min(size));
        self.live.swap_remove(slot);
        self.spans.remove(&old.addr());
        self.track(old.allocator, start, layout, size);
    }

    /// Asks the block's allocator and the allocator of the step what they know of the block.
    fn query(&mut self, step: Step, slot: usize) {
        if self.live.is_empty() {
            return;
        }
        let block = self.live[slot % self.live.len()];
        let ptr = block.start.non_null();
        let usable = move |index: usize| {
            // SAFETY: the pointer is the start of a live block of its allocator, and outside the
            // region of any other.
            move || unsafe { ALLOCATORS[index].usable_size(block.start.non_null()) }
        };
        // The block's allocator tells its size by the thread's heap and by the region alike.
        let size = self.run(step.thread, usable(block.allocator));
        let layout = ALLOCATORS[block.allocator].block_layout(ptr);
        assert!(size.is_some_and(|size| size >= block.len));
        assert_eq!(layout.map(|layout| layout.size()), size);
        // Another allocator knows nothing of it.
        if step.allocator != block.allocator {
            assert_eq!(self.run(step.thread, usable(step.allocator)), None);
            assert_eq!(ALLOCATORS[step.allocator].block_layout(ptr), None);
        }
        block.verify(block.start, block.len);
    }

    /// Runs one step. An unusable configuration serves no request, which the model checks where
    /// it records a block. The same thread then sends the same request to the allocator that
    /// differs only in a capacity that is usable, which must not refuse its configuration and
    /// must serve it where the heap of the thread holds a free block for it.
    fn apply(&mut self, step: Step) {
        self.run_step(step);
        let request = matches!(
            step.operation,
            Operation::Alloc { .. }
                | Operation::Malloc { .. }
                | Operation::Calloc { .. }
                | Operation::AllocMany { .. }
        );
        if request && step.allocator == REFUSED {
            self.run_step(Step {
                allocator: ACCEPTED,
                ..step
            });
        }
    }

    fn run_step(&mut self, step: Step) {
        let allocator = &ALLOCATORS[step.allocator];
        match step.operation {
            Operation::Alloc {
                size,
                align,
                zeroed,
            } => {
                if self.live.len() == MAX_LIVE {
                    return;
                }
                if align <= MAX_ALIGN {
                    self.alloc(step, size, align, zeroed);
                    return;
                }
                // An alignment past `MAX_ALIGN` gets no block. Where the heap of the thread holds
                // free blocks of a slab that it made, the request takes that slab's size, and the
                // same request at that slab's alignment must then get one of its blocks, which
                // `admit` checks. Elsewhere only the request at an alignment that the allocator
                // serves is made, and it may get no block.
                let Some(layout) = self.slab_of(step) else {
                    let served = if size <= SLAB_BYTES {
                        C_ALIGN
                    } else {
                        MAX_ALIGN
                    };
                    self.alloc(step, size, served, zeroed);
                    return;
                };
                let refused = Layout::from_size_align(layout.size(), align).expect("a layout");
                let call = move || {
                    // SAFETY: the layout has a size above zero.
                    let block = unsafe {
                        if zeroed {
                            allocator.alloc_zeroed(refused)
                        } else {
                            allocator.alloc(refused)
                        }
                    };
                    NonNull::new(block).map(Start)
                };
                self.refuse(step, call, "an alignment that is not supported");
                self.alloc(step, layout.size(), layout.align(), zeroed);
            }
            Operation::Malloc { size } => {
                if self.live.len() < MAX_LIVE {
                    // A size of zero gets a block of its own.
                    let layout = Layout::from_size_align(size.max(1), C_ALIGN).expect("a layout");
                    self.request(step, layout, size, false, move || {
                        NonNull::new(allocator.malloc(size)).map(Start)
                    });
                }
            }
            Operation::Calloc { count, size } => {
                if self.live.len() == MAX_LIVE {
                    return;
                }
                let calloc = move |count: usize, size: usize| {
                    move || NonNull::new(allocator.calloc(count, size)).map(Start)
                };
                let fit = |count: usize, size: usize| {
                    let bytes = count.checked_mul(size)?;
                    let layout = Layout::from_size_align(bytes.max(1), C_ALIGN).ok()?;
                    Some((bytes, layout))
                };
                if let Some((bytes, layout)) = fit(count, size) {
                    self.request(step, layout, bytes, true, calloc(count, size));
                    return;
                }
                // A size that overflows, or that no layout has, gets no block. Where the heap of
                // the thread holds free blocks of a slab that it made for a layout aligned as
                // `calloc` aligns, the items take the size of that layout, and one such item must
                // then get a block, which `admit` checks. Elsewhere only one item of at most
                // `SLAB_BYTES` is asked for, and it may get no block.
                let item = match self.slab_of(step) {
                    Some(layout) if layout.align() == C_ALIGN => {
                        let item = layout.size();
                        let call = calloc((usize::MAX / item).saturating_add(1), item);
                        self.refuse(step, call, "a size that no block has");
                        item
                    }
                    _ => size.min(SLAB_BYTES),
                };
                let (bytes, layout) = fit(1, item).expect("a size that fits");
                self.request(step, layout, bytes, true, calloc(1, item));
            }
            Operation::AllocMany { size, count } => {
                let count = count.min(MAX_LIVE - self.live.len());
                let layout = Layout::from_size_align(size, 8).expect("a valid layout");
                // A burst ends at the first block that the allocator refuses.
                let calls = self.run(step.thread, move || {
                    let mut calls = Vec::with_capacity(count);
                    let mut before = allocator.stats();
                    for _ in 0..count {
                        // SAFETY: the layout has a size above zero.
                        let block = NonNull::new(unsafe { allocator.alloc(layout) }).map(Start);
                        let after = allocator.stats();
                        calls.push((block, Seen { before, after }));
                        if block.is_none() {
                            break;
                        }
                        before = after;
                    }
                    calls
                });
                for (block, seen) in calls {
                    self.admit(step, block, layout, size, false, seen);
                }
            }
            Operation::Free { slot, release } => {
                if let Some(block) = self.take(slot) {
                    self.returns(step.thread, block.allocator);
                    self.free(step.thread, block, release);
                }
            }
            Operation::FreeMany { count } => {
                let rest = self.live.len() - count.min(self.live.len());
                let blocks: Vec<Live> = self.live.drain(rest..).rev().collect();
                for block in &blocks {
                    self.returns(step.thread, block.allocator);
                }
                self.free_many(step.thread, blocks);
            }
            Operation::FreeByStranger { slot } => {
                if self.live.is_empty() {
                    return;
                }
                let block = self.live[slot % self.live.len()];
                self.returns(step.thread, block.allocator);
                if block.allocator == step.allocator {
                    let block = self.take(slot).expect("a live block");
                    self.free(step.thread, block, Release::Unsized);
                    return;
                }
                // An allocator ignores a free of a block that is not its own: the block and what
                // both allocators report stay as they were. The block's own allocator then
                // frees it.
                let owner = &ALLOCATORS[block.allocator];
                let ptr = block.start.non_null();
                let state = || (owner.block_layout(ptr), owner.stats(), allocator.stats());
                let before = state();
                self.run(step.thread, move || {
                    // SAFETY: the pointer is outside the region of this allocator.
                    unsafe { allocator.free_unsized(block.start.non_null()) };
                });
                assert_eq!(state(), before, "a refused free changed an allocator");
                let block = self.take(slot).expect("a live block");
                self.free(step.thread, block, Release::Unsized);
            }
            Operation::Realloc { slot, size, sized } => {
                self.realloc(step.thread, slot, size, sized);
            }
            Operation::Query { slot } => self.query(step, slot),
            Operation::FlushThread => {
                self.returns(step.thread, step.allocator);
                self.run(step.thread, move || allocator.flush_thread());
            }
            Operation::Exit => {
                if let Some(worker) = self.workers[step.thread].take() {
                    worker.exit();
                }
                // The thread gave its heaps of every allocator back, and the next one in its place
                // starts with none.
                self.fresh = None;
                self.pristine = [false; ALLOCATORS.len()];
                self.reach[step.thread] = [false; ALLOCATORS.len()];
            }
            Operation::Trim => {
                self.returns(step.thread, step.allocator);
                allocator.trim();
                self.check(step.allocator);
            }
            Operation::Check => {
                self.check(step.allocator);
                // An allocator has nothing to give back on a clock where it has no region or
                // keeps the pages of one that is backed up front.
                if step.allocator == BACKED || allocator.stats().is_none() {
                    assert!(!allocator.maintain());
                }
                // The allocator of this process is not a `Bcmalloc`.
                assert!(Bcmalloc::global().is_none());
            }
        }
    }

    /// Frees every block, ends every thread and checks that every allocator is idle again.
    fn finish(mut self) {
        for index in 0..ALLOCATORS.len() {
            self.check(index);
        }
        let blocks = core::mem::take(&mut self.live);
        if !blocks.is_empty() {
            self.free_many(0, blocks);
        }
        for worker in self.workers.iter_mut().filter_map(Option::take) {
            worker.exit();
        }
        // A heap that a trim has passed can get a block back from one that it flushes later, so
        // the next trim takes in what the one before it moved.
        for _ in 0..SETTLE_TRIMS {
            for allocator in &ALLOCATORS {
                allocator.trim();
            }
            let whole = |allocator: &Bcmalloc| {
                allocator
                    .stats()
                    .is_none_or(|stats| stats.free == stats.capacity)
            };
            if ALLOCATORS.iter().all(whole) {
                break;
            }
        }
        check_idle();
    }
}

fn fuzz(input: FuzzInput) {
    // What an earlier input left behind fails here, at the first input that meets it.
    check_idle();
    let mut scenario = Scenario {
        workers: [const { None }; THREADS],
        live: Vec::new(),
        spans: BTreeMap::new(),
        seed: 0,
        fresh: None,
        pristine: [true; ALLOCATORS.len()],
        reach: [[false; ALLOCATORS.len()]; THREADS],
    };
    for step in input.steps {
        scenario.apply(step);
    }
    scenario.finish();
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
