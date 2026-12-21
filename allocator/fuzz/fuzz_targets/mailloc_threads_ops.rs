//! Drives one mapped mailloc region from several threads at once against a block model.
//!
//! This is an explorative fuzz test. The threads of a round run at the same time, so the order
//! in which they reach the region decides which of them waits for another and where a block
//! lies. A crash input may not replay the same execution, and may not crash again at all.
//!
//! One input maps a region from its own [`Config`] and runs up to [`MAX_ROUNDS`] rounds on it.
//! Each of up to [`MAX_THREADS`] threads runs a heap of its own. The threads start once for the
//! process and serve every input, because a process that started threads for each input would
//! grow with every input. In a round each thread runs its own list of operations at the same time
//! as the others: allocations of every size and alignment, alone and in bursts, frees through its
//! heap or through the region, reallocations, flushes, the trims and maintenance passes of the
//! region, and locks of the pages under a block. All threads start a round together, and a round
//! may begin with one operation that every thread makes at once. Threads then contend for the
//! turn to commit memory, for the chunks that a purge pass holds and for the purge lock itself.
//! Between rounds a share of each thread's blocks moves to another thread, which frees it through
//! its own heap and so sends it home.
//!
//! The model knows every live block and how large the allocator makes it: the size class of a
//! request, or whole chunks. It writes and checks every byte of a block up to [`MAX_SMALL`], and
//! the start of every chunk and the end of a larger block, which takes whole chunks. Each thread
//! checks its own blocks: a block is aligned, lies in the region, overlaps no other block of the
//! thread, reads as zeros where the model checks it when it was asked for zeroed, and keeps its
//! contents until it is freed, and a resize that fits the block is never refused and leaves the
//! block where it is. After the threads of a round are done, the scenario checks all live blocks
//! together: no two overlap, each still holds its contents, and the occupancy that the region
//! reports covers them. At the end every block is freed, and the region must be whole again.
//!
//! On Linux a thread may lock the pages under the start of a block in memory, until the region
//! is unmapped at the end of the input. The system then refuses to discard them, and the region
//! must not take them for discarded: they keep what the freed block held, so a zeroed block that
//! the region placed on them without clearing them would fail the zero check.
//!
//! A request may get no block while threads run: other threads take memory at the same time, the
//! system may refuse to commit more, and a heap may take a block first for a message to another
//! heap. Such a refusal is not judged. At the end, a region that is backed whole and has no block
//! in use must give a small block to a new heap.
//!
//! A region has a capacity of a few chunks to a few thousand, or one that the allocator picks, or
//! [`HUGE`] bytes. A system grants a huge region whole, or refuses its address space or the
//! memory of its header. On Linux a capacity that the allocator picks can be asked for under a
//! limit on the address space that the input sets for that one call: the capacity must be at
//! least [`AUTO_CAPACITY_MIN`] and at most half the room that the limit leaves, if that is more,
//! a refused reservation must be [`Error::OutOfAddressSpace`] or [`Error::OutOfMemory`], and a
//! limit that leaves `ROOMY` bytes must not refuse the address space of a region reserved as
//! memory that cannot be used. A limit on locked memory
//! is set for the same call, only so that a refused reservation reads it. When the system refuses
//! such a region, the rounds run on a region of a few chunks to a few thousand.
//!
//! A thread that does not report within [`JOIN_TIMEOUT`] stops the process, so that a thread that
//! waits for ever does not hang it.

#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_allocator::mailloc::{
    Capacity, Commit, Config, Error, Heap, MAX_ALIGN, MAX_SMALL, Mapping, Purge, Region, testing,
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    alloc::Layout,
    collections::BTreeMap,
    ptr::NonNull,
    sync::{Arc, Barrier, OnceLock, mpsc},
    thread,
    time::Duration,
};

/// Input bytes that seed the [`FuzzRng`] stream.
const SEED_BYTES: usize = 8;

/// Length of the stream that the region and the rounds are sampled from.
const STREAM_BYTES: usize = 1 << 13;

/// Fewest threads that run a round.
const MIN_THREADS: usize = 2;

/// Most threads that run a round.
const MAX_THREADS: usize = 4;

/// Most rounds in one input.
const MAX_ROUNDS: usize = 6;

/// Most operations of one thread in one round.
const MAX_STEPS: usize = 24;

/// Most blocks that one thread keeps live. A thread allocates no more, and a hand-over gives it
/// no more.
const MAX_LIVE: usize = 1 << 9;

/// Most bytes of the blocks that one thread keeps live, which bounds the memory of a scenario on
/// a region whose capacity is large to [`MAX_THREADS`] times this. A thread allocates no more,
/// and a hand-over gives it no more.
const MAX_LIVE_BYTES: usize = 64 << 20;

/// Most blocks that one burst allocates or frees.
const MAX_BURST: usize = 1 << 8;

/// The unit of a region's capacity.
const CHUNK: usize = 1 << 16;

/// Chunks that a region commits together. The allocator places a run of up to this many chunks
/// within one such unit.
const RUN_CHUNKS: usize = 64;

/// The alignment that C's malloc promises, which the allocator serves for a block of any size.
const SMALL_ALIGN: usize = 16;

/// Capacities of a region, in chunks. The small ones run out, and the large ones commit their
/// memory in several steps at each end of a part.
const CAPACITIES: [usize; 6] = [16, 64, 160, 512, 2048, 4096];

/// Most chunks of a region that is backed up front, and of a pin.
const MAX_BACKED: usize = 256;

/// The largest capacity that a configuration may ask for, just below 128 TiB. With the region's
/// metadata it needs more than the 47 bits of address space that most systems give a process.
const HUGE: usize = (1 << 47) - CHUNK;

/// Most room that a limit on the address space leaves for a capacity that the allocator picks.
const MAX_HEADROOM: usize = 4 << 30;

/// Most room of a tight limit on the address space, in which the smallest capacity that the
/// allocator picks may not fit.
const TIGHT_HEADROOM: usize = 128 << 20;

/// Room that a limit on the address space leaves in which a capacity that the allocator picks
/// must fit.
#[cfg(target_os = "linux")]
const ROOMY: usize = 1 << 30;

/// Sizes at which the allocator changes how it serves a request.
const EDGES: [usize; 10] = [
    0,
    1,
    16,
    1024,
    8192,
    8193,
    MAX_SMALL,
    MAX_SMALL + 1,
    2 * CHUNK,
    MAX_ALIGN,
];

/// Bytes that the model writes and checks at the start of each chunk of a block above
/// [`MAX_SMALL`], and at its end.
const EDGE_BYTES: usize = 1 << 8;

/// The least capacity that the allocator picks for a region, as the allocator's module docs say
/// under "Limits".
const AUTO_CAPACITY_MIN: usize = 64 << 20;

/// How long the scenario waits for a thread to report. A round takes milliseconds.
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

/// How much address space a region asks for.
#[derive(Clone, Copy, Debug)]
enum Room {
    /// [`Setup::chunks`] chunks.
    Fixed,
    /// As much as the allocator picks.
    Auto,
    /// [`HUGE`] bytes.
    Huge,
    /// As much as the allocator picks, under a limit that leaves this many bytes of address space.
    Limited(usize),
}

/// How the region is configured.
#[derive(Clone, Copy, Debug)]
struct Setup {
    threads: usize,
    room: Room,
    /// Chunks of a region of [`Room::Fixed`] capacity.
    chunks: usize,
    slack: usize,
    pin: usize,
    prefault: bool,
    huge_pages: bool,
    numa: bool,
    commit: Commit,
    purge: Purge,
    stepped: Option<bool>,
}

impl Setup {
    /// The configuration of the region with a capacity of [`Setup::chunks`], backed as `commit`
    /// says.
    fn config(&self, commit: Commit) -> Config {
        let config = Config::new()
            .capacity(Capacity::Fixed(self.chunks * CHUNK + self.slack))
            .pin(self.pin)
            .prefault_pin(self.prefault)
            .max_heaps(self.threads)
            .huge_pages(self.huge_pages)
            .numa(self.numa)
            .commit(commit)
            .purge(self.purge);
        match self.stepped {
            Some(stepped) => testing::stepped(config, stepped),
            None => config,
        }
    }
}

impl<'a> Arbitrary<'a> for Setup {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let chunks = *u.choose(&CAPACITIES)?;
        let room = match u.int_in_range(0..=15_u8)? {
            0..=11 => Room::Fixed,
            12 => Room::Auto,
            13 => Room::Huge,
            _ => Room::Limited(if u.arbitrary()? {
                u.int_in_range(0..=TIGHT_HEADROOM)?
            } else {
                u.int_in_range(0..=MAX_HEADROOM)?
            }),
        };
        Ok(Self {
            threads: u.int_in_range(MIN_THREADS..=MAX_THREADS)?,
            room,
            chunks,
            slack: u.int_in_range(0..=CHUNK - 1)?,
            pin: if u.arbitrary()? {
                u.int_in_range(0..=(chunks.min(MAX_BACKED) + 1) * CHUNK)?
            } else {
                0
            },
            prefault: u.arbitrary()?,
            huge_pages: u.arbitrary()?,
            numa: u.arbitrary()?,
            commit: match u.int_in_range(0..=7_u8)? {
                0 if chunks <= MAX_BACKED => Commit::Populate,
                1 if chunks <= MAX_BACKED => Commit::Lock,
                _ => Commit::Lazy,
            },
            purge: if u.arbitrary()? {
                Purge::Manual
            } else {
                Purge::Inline
            },
            stepped: match u.int_in_range(0..=3_u8)? {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            },
        })
    }
}

/// One operation of a thread.
#[derive(Clone, Copy, Debug)]
enum Operation {
    Alloc {
        size: usize,
        align: usize,
        zeroed: bool,
    },
    AllocMany {
        size: usize,
        count: usize,
    },
    Free {
        slot: usize,
        sized: bool,
    },
    FreeMany {
        count: usize,
    },
    FreeByRegion {
        slot: usize,
    },
    Realloc {
        slot: usize,
        size: usize,
    },
    Flush,
    Trim,
    Maintain,
    Lock {
        slot: usize,
    },
}

/// A request size, weighted towards the small sizes that most programs ask for.
fn size(u: &mut Unstructured<'_>) -> Result<usize> {
    Ok(match u.int_in_range(0..=15_u8)? {
        0..=6 => u.int_in_range(0..=512)?,
        7..=9 => u.int_in_range(0..=8192 + 64)?,
        10..=11 => u.int_in_range(0..=MAX_SMALL + 4096)?,
        12..=13 => *u.choose(&EDGES)?,
        14 => u.int_in_range(1..=RUN_CHUNKS)? * CHUNK - u.int_in_range(0..=CHUNK - 1)?,
        _ => u.int_in_range(RUN_CHUNKS..=3 * RUN_CHUNKS)? * CHUNK,
    })
}

/// A request alignment up to [`MAX_ALIGN`], weighted towards the small ones.
fn align(u: &mut Unstructured<'_>) -> Result<usize> {
    let pick = u.arbitrary::<u8>()?;
    let shift = match pick {
        0..=191 => pick % 5,
        _ => pick % (MAX_ALIGN.trailing_zeros() as u8 + 1),
    };
    Ok(1 << shift)
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let slot = usize::from(u.arbitrary::<u16>()?);
        Ok(match u.arbitrary::<u8>()? {
            0..=79 => Self::Alloc {
                size: size(u)?,
                align: align(u)?,
                zeroed: slot % 4 == 0,
            },
            80..=99 => Self::AllocMany {
                size: u.int_in_range(1..=1024)?,
                count: u.int_in_range(1..=MAX_BURST)?,
            },
            100..=144 => Self::Free {
                slot,
                sized: slot % 3 != 0,
            },
            145..=164 => Self::FreeMany {
                count: u.int_in_range(1..=MAX_BURST)?,
            },
            165..=176 => Self::FreeByRegion { slot },
            177..=209 => Self::Realloc {
                slot,
                size: size(u)?,
            },
            210..=224 => Self::Flush,
            225..=239 => Self::Trim,
            240..=247 => Self::Maintain,
            _ => Self::Lock { slot },
        })
    }
}

/// What the threads do in one round.
#[derive(Debug)]
struct Round {
    /// The operation that every thread makes first, at once.
    lead: Option<Operation>,
    /// The operations of each thread, of which the threads that run take the first ones.
    steps: [Vec<Operation>; MAX_THREADS],
    /// How many threads further on the blocks that move after the round go.
    shift: usize,
    /// The quarters of each thread's blocks that move after the round: none to all of them.
    share: u8,
}

impl<'a> Arbitrary<'a> for Round {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let lead = if u.ratio(1, 2)? {
            Some(u.arbitrary()?)
        } else {
            None
        };
        let mut steps = [const { Vec::new() }; MAX_THREADS];
        for thread in &mut steps {
            let count = u.int_in_range(1..=MAX_STEPS)?;
            *thread = (0..count)
                .map(|_| u.arbitrary())
                .collect::<Result<Vec<_>>>()?;
        }
        Ok(Self {
            lead,
            steps,
            shift: u.int_in_range(1..=MAX_THREADS - 1)?,
            share: u.int_in_range(0..=4)?,
        })
    }
}

/// The region of one scenario and the rounds on it.
#[derive(Debug)]
struct FuzzInput {
    setup: Setup,
    rounds: Vec<Round>,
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

        let setup = u.arbitrary()?;
        let rounds = u.int_in_range(1..=MAX_ROUNDS)?;
        let rounds = (0..rounds)
            .map(|_| u.arbitrary())
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { setup, rounds })
    }
}

/// The bytes of the block that serves a request, by the allocator's documented geometry: whole
/// chunks for a request above [`MAX_SMALL`] or aligned past a chunk, which takes at least two,
/// and else a size class. Classes are 8 bytes apart up to 128 bytes and eight to a doubling
/// above. A request aligned to 16 is rounded up to a multiple of 16 first, and one aligned to
/// more to a power of two that is at least its alignment.
fn block_bytes(size: usize, align: usize) -> usize {
    if align > CHUNK {
        return size.div_ceil(CHUNK).max(2) * CHUNK;
    }
    if size > MAX_SMALL {
        return size.div_ceil(CHUNK) * CHUNK;
    }
    let size = match align {
        ..=8 => size,
        SMALL_ALIGN => size.next_multiple_of(SMALL_ALIGN),
        _ => size.next_power_of_two().max(align),
    };
    if size <= 128 {
        size.max(16).next_multiple_of(8)
    } else {
        size.next_multiple_of(size.next_power_of_two() / 16)
    }
}

/// Whether a resize of a block of `block` bytes to `layout` needs no new block. A block of whole
/// chunks stays where it is while the request still takes whole chunks and no more of them. A
/// block of a slab stays while the new size fits in it and fills at least half of it.
fn stays(block: usize, layout: Layout) -> bool {
    let run = layout.align() > CHUNK || layout.size() > MAX_SMALL;
    if block > MAX_SMALL {
        run && layout.size().div_ceil(CHUNK).max(2) <= block / CHUNK
    } else {
        !run && (block / 2..=block).contains(&layout.size())
    }
}

/// The parts of a block of `size` bytes that the model writes and checks, as offsets and
/// lengths: all of a block up to [`MAX_SMALL`], and the first [`EDGE_BYTES`] of every chunk and
/// the last [`EDGE_BYTES`] of a larger block, which starts at a chunk.
fn stamped(size: usize) -> impl Iterator<Item = (usize, usize)> {
    let (step, len) = if size <= MAX_SMALL {
        (size.max(1), size)
    } else {
        (CHUNK, EDGE_BYTES)
    };
    let end = (size > MAX_SMALL).then(|| (size - EDGE_BYTES, EDGE_BYTES));
    (0..size)
        .step_by(step)
        .map(move |offset| (offset, len.min(size - offset)))
        .chain(end)
}

/// The start of a block as the region returned it, which moves between the threads of a
/// scenario with the model of the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Start(NonNull<u8>);

// SAFETY: a block belongs to no thread, and any heap of its region frees it on any thread. One
// thread at a time holds the model of a block, and only that thread touches the block.
unsafe impl Send for Start {}

/// A block that the model holds.
#[derive(Clone, Copy, Debug)]
struct Live {
    start: Start,
    layout: Layout,
    /// The bytes of the whole block, which are at least those of the layout.
    block: usize,
    seed: u8,
}

impl Live {
    const fn ptr(&self) -> NonNull<u8> {
        self.start.0
    }

    fn addr(&self) -> usize {
        self.ptr().addr().get()
    }

    /// Fills the parts of the block that the model checks with its seed.
    fn write(&self) {
        for (offset, len) in stamped(self.layout.size()) {
            // SAFETY: the block is live and the part lies in it.
            unsafe { self.ptr().add(offset).write_bytes(self.seed, len) };
        }
    }

    /// Checks that the first `limit` bytes of the live block at `ptr`, which hold what this
    /// block held, still hold its seed. A part of this block past `limit` is not touched.
    fn verify(&self, ptr: NonNull<u8>, limit: usize) {
        for (offset, len) in stamped(self.layout.size()) {
            let len = len.min(limit.saturating_sub(offset));
            if len == 0 {
                continue;
            }
            // SAFETY: the block at `ptr` is live and at least `limit` bytes long, and the part
            // ends at or before `limit`.
            let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr().add(offset), len) };
            assert!(
                bytes.iter().all(|&byte| byte == self.seed),
                "a live block changed"
            );
        }
    }
}

/// The blocks that one thread holds and how it stamps them. They move to the thread for a round
/// and back to the scenario after it.
#[derive(Debug, Default)]
struct Blocks {
    live: Vec<Live>,
    /// The bytes of the blocks in `live`.
    bytes: usize,
    /// The start and end of each live block, by address.
    spans: BTreeMap<usize, usize>,
    /// The seed of the last block, which steps by the number of threads from a start of its own,
    /// so that no two threads stamp blocks with the same seed at the same step.
    seed: u8,
    threads: u8,
    /// Whether the region was backed up front and keeps its pages.
    keeps_pages: bool,
}

/// A thread of the scenario while it runs a round: its region, its heap and its blocks.
struct Worker<'a, 'r> {
    region: &'r Region<'r>,
    heap: &'a Heap<'r>,
    blocks: &'a mut Blocks,
}

impl Worker<'_, '_> {
    /// The next seed of this thread, which is never zero, so that a block that should read as
    /// zeros cannot pass by keeping what an earlier block held.
    const fn next_seed(&mut self) -> u8 {
        self.blocks.seed =
            ((self.blocks.seed as usize + self.blocks.threads as usize - 1) % 255 + 1) as u8;
        self.blocks.seed
    }

    /// Records a block of `block` bytes that the region handed out for `layout`, after checking
    /// where it lies.
    fn track(&mut self, ptr: NonNull<u8>, layout: Layout, block: usize) {
        assert!(layout.size() <= block, "a block shorter than its request");
        assert!(
            ptr.addr().get().is_multiple_of(layout.align()),
            "a misaligned block"
        );
        assert!(
            self.region.contains(ptr.as_ptr()),
            "a block outside the region"
        );
        assert!(
            self.region.contains(ptr.as_ptr().wrapping_add(block - 1)),
            "a block that ends outside the region"
        );
        let (start, end) = (ptr.addr().get(), ptr.addr().get() + block);
        if let Some((_, &before)) = self.blocks.spans.range(..=start).next_back() {
            assert!(before <= start, "a block overlaps the one before it");
        }
        if let Some((&next, _)) = self.blocks.spans.range(start..).next() {
            assert!(next >= end, "a block overlaps the one after it");
        }
        self.blocks.spans.insert(start, end);
        self.blocks.bytes += block;
        let block = Live {
            start: Start(ptr),
            layout,
            block,
            seed: self.next_seed(),
        };
        block.write();
        self.blocks.live.push(block);
    }

    /// Allocates a block and returns whether the region had one.
    fn alloc(&mut self, size: usize, align: usize, zeroed: bool) -> bool {
        let bytes = block_bytes(size, align);
        if self.blocks.live.len() >= MAX_LIVE || self.blocks.bytes + bytes > MAX_LIVE_BYTES {
            return false;
        }
        let layout = Layout::from_size_align(size, align).expect("a valid layout");
        let block = if zeroed {
            self.heap.alloc_zeroed(layout)
        } else {
            self.heap.alloc(layout)
        };
        let Some(ptr) = block else {
            return false;
        };
        if zeroed {
            for (offset, len) in stamped(size) {
                // SAFETY: the block is live and the part lies in its `size` bytes.
                let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr().add(offset), len) };
                assert!(bytes.iter().all(|&byte| byte == 0), "a zeroed block");
            }
        }
        self.track(ptr, layout, bytes);
        true
    }

    /// Takes the block at `slot` out of the model, after checking its contents.
    fn take(&mut self, slot: usize) -> Option<Live> {
        if self.blocks.live.is_empty() {
            return None;
        }
        let block = self.blocks.live.swap_remove(slot % self.blocks.live.len());
        block.verify(block.ptr(), block.layout.size());
        self.blocks.spans.remove(&block.addr());
        self.blocks.bytes -= block.block;
        Some(block)
    }

    /// Frees a block through this thread's heap, with its layout or without.
    fn free(&self, block: Live, sized: bool) {
        // SAFETY: the model held the block, which the region handed out for this layout, and
        // has forgotten it.
        unsafe {
            if sized {
                self.heap.dealloc(block.ptr(), block.layout);
            } else {
                self.heap.free_unsized(block.ptr());
            }
        }
    }

    fn realloc(&mut self, slot: usize, size: usize) {
        if self.blocks.live.is_empty() {
            return;
        }
        let slot = slot % self.blocks.live.len();
        let old = self.blocks.live[slot];
        old.verify(old.ptr(), old.layout.size());
        let size = size.max(1);
        let layout = Layout::from_size_align(size, old.layout.align()).expect("a valid layout");
        if self.blocks.bytes - old.block + block_bytes(size, layout.align()) > MAX_LIVE_BYTES {
            return;
        }
        let stays = stays(old.block, layout);
        // SAFETY: the block is live with this layout, and the new size is not zero and makes a
        // valid layout.
        let Some(ptr) = (unsafe { self.heap.realloc(old.ptr(), old.layout, size) }) else {
            // A resize that needs no new block is never refused. A refused resize leaves the
            // block as it was.
            assert!(!stays, "a resize that needs no new block was refused");
            old.verify(old.ptr(), old.layout.size());
            return;
        };
        assert!(
            !stays || ptr == old.ptr(),
            "a resize that needs no new block moved the block"
        );
        // A block of a slab that stays where it is keeps its bytes.
        let block = if ptr == old.ptr() && old.block <= MAX_SMALL {
            old.block
        } else {
            block_bytes(size, layout.align())
        };
        // The new block holds what the old one held, up to the shorter of the two.
        old.verify(ptr, old.layout.size().min(size));
        self.blocks.live.swap_remove(slot);
        self.blocks.spans.remove(&old.addr());
        self.blocks.bytes -= old.block;
        self.track(ptr, layout, block);
    }

    fn apply(&mut self, operation: Operation) {
        match operation {
            Operation::Alloc {
                size,
                align,
                zeroed,
            } => {
                self.alloc(size, align, zeroed);
            }
            Operation::AllocMany { size, count } => {
                for _ in 0..count {
                    if !self.alloc(size, 8, false) {
                        break;
                    }
                }
            }
            Operation::Free { slot, sized } => {
                if let Some(block) = self.take(slot) {
                    self.free(block, sized);
                }
            }
            Operation::FreeMany { count } => {
                for _ in 0..count.min(self.blocks.live.len()) {
                    let block = self.take(self.blocks.live.len() - 1).expect("a live block");
                    self.free(block, true);
                }
            }
            Operation::FreeByRegion { slot } => {
                if let Some(block) = self.take(slot) {
                    // SAFETY: the model held the block, which the region handed out for this
                    // layout, and has forgotten it.
                    unsafe { self.region.dealloc(block.ptr(), block.layout) };
                }
            }
            Operation::Realloc { slot, size } => self.realloc(slot, size),
            Operation::Flush => self.heap.flush(),
            Operation::Trim => self.region.trim(),
            Operation::Maintain => {
                let waiting = self.region.maintain();
                // A region that keeps its pages has nothing to give back on a clock.
                assert!(
                    !(self.blocks.keeps_pages && waiting),
                    "a region that keeps its pages purges"
                );
            }
            Operation::Lock { slot } => self.lock(slot),
        }
    }

    /// Locks the pages under the start of a live block in memory, up to one chunk of them. The
    /// lock outlives the block and ends when the region is unmapped. A refused lock is not
    /// judged: the system may limit locked memory.
    fn lock(&self, slot: usize) {
        if self.blocks.live.is_empty() {
            return;
        }
        let block = &self.blocks.live[slot % self.blocks.live.len()];
        // The system call itself: sanitizer runtimes replace `mlock` with a function that locks
        // nothing, because locking all of their shadow memory may stall the kernel. One chunk of
        // the region is not that.
        #[cfg(target_os = "linux")]
        {
            // SAFETY: the range lies in the region's live mapping, and the call only keeps the
            // pages that hold it in memory without changing a byte of them.
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_mlock,
                    block.ptr().as_ptr(),
                    block.block.min(CHUNK),
                )
            };
        }
        #[cfg(not(target_os = "linux"))]
        let _ = block;
    }

    /// Runs the operations of one round.
    fn run(&mut self, lead: Option<Operation>, steps: &[Operation]) {
        for &operation in lead.iter().chain(steps) {
            self.apply(operation);
        }
    }
}

/// An order to a thread of the crew.
enum Order {
    /// Claim a heap of the region of a new input and report to the sender whether the region had
    /// one.
    Claim(Arc<Mapping>, mpsc::Sender<(usize, Report)>),
    /// Run a round on the blocks once every thread of the round has reached the barrier: the
    /// operation that every thread makes first, then the thread's own operations.
    Run {
        blocks: Blocks,
        lead: Option<Operation>,
        steps: Vec<Operation>,
        barrier: Arc<Barrier>,
    },
    /// Flush the heap.
    Flush,
    /// Give the heap back, at the end of an input.
    Release,
}

/// What a thread of the crew reports, with its index.
#[derive(Debug)]
enum Report {
    Claimed(bool),
    Ran(Blocks),
    Flushed,
    Released,
}

/// The threads that run the rounds of every input, one for each heap that an input may have,
/// started by the first input. Each takes orders from its own channel.
fn crew() -> &'static [mpsc::Sender<Order>; MAX_THREADS] {
    static CREW: OnceLock<[mpsc::Sender<Order>; MAX_THREADS]> = OnceLock::new();
    CREW.get_or_init(|| {
        core::array::from_fn(|thread| {
            let (orders, inbox) = mpsc::channel();
            thread::spawn(move || serve(thread, &inbox));
            orders
        })
    })
}

/// Serves the inputs as thread `thread` of the crew. For each input it claims a heap of the
/// input's region, runs rounds and flushes on it, and gives it back before it lets go of the
/// region.
fn serve(thread: usize, inbox: &mpsc::Receiver<Order>) {
    while let Ok(order) = inbox.recv() {
        let Order::Claim(mapping, reports) = order else {
            panic!("an order to a thread without a heap");
        };
        let report = |report| {
            reports
                .send((thread, report))
                .expect("a scenario that waits for the report");
        };
        let region = mapping.region();
        // The system may refuse the memory of a heap slot that was never used.
        let Some(heap) = region.heap() else {
            // Let go of the region before the report, so that it is unmapped before the
            // scenario may return and the next input map memory.
            drop(mapping);
            report(Report::Claimed(false));
            continue;
        };
        report(Report::Claimed(true));
        loop {
            match inbox.recv().expect("an order for the heap") {
                Order::Run {
                    mut blocks,
                    lead,
                    steps,
                    barrier,
                } => {
                    barrier.wait();
                    Worker {
                        region,
                        heap: &heap,
                        blocks: &mut blocks,
                    }
                    .run(lead, &steps);
                    report(Report::Ran(blocks));
                }
                Order::Flush => {
                    heap.flush();
                    report(Report::Flushed);
                }
                Order::Release => break,
                Order::Claim(..) => panic!("a claim by a thread that holds a heap"),
            }
        }
        drop(heap);
        drop(mapping);
        report(Report::Released);
    }
}

/// The region of a scenario, its threads and what the model expects of it.
struct Scenario<'r> {
    region: &'r Region<'r>,
    setup: Setup,
    commit: Commit,
    /// The blocks of each thread of the crew that holds a heap of the region.
    blocks: Vec<Blocks>,
    /// Where those threads report.
    reports: mpsc::Receiver<(usize, Report)>,
    /// The barrier at which those threads start each round.
    barrier: Arc<Barrier>,
    capacity: usize,
    committed: usize,
}

impl Scenario<'_> {
    /// The next report of a thread. A failed check in a thread aborts the process, so a thread
    /// that reports nothing within the bound waits for ever, and the process stops without
    /// waiting for it.
    fn report(&self) -> (usize, Report) {
        self.reports.recv_timeout(JOIN_TIMEOUT).unwrap_or_else(|_| {
            eprintln!("a thread did not report within {JOIN_TIMEOUT:?}");
            std::process::abort()
        })
    }

    /// Runs one round: each thread runs its own `steps` on its blocks, all starting together
    /// after `lead`, and the scenario takes the blocks back once every thread is done.
    fn round(&mut self, lead: Option<Operation>, steps: &[Vec<Operation>]) {
        let threads = self.blocks.len();
        let blocks = core::mem::take(&mut self.blocks);
        for ((blocks, orders), steps) in blocks.into_iter().zip(crew()).zip(steps) {
            let order = Order::Run {
                blocks,
                lead,
                steps: steps.clone(),
                barrier: Arc::clone(&self.barrier),
            };
            orders.send(order).expect("a thread that takes orders");
        }
        let mut back: Vec<Option<Blocks>> = (0..threads).map(|_| None).collect();
        for _ in 0..threads {
            match self.report() {
                (thread, Report::Ran(blocks)) => back[thread] = Some(blocks),
                (thread, report) => panic!("thread {thread} reported {report:?} for a round"),
            }
        }
        self.blocks = back
            .into_iter()
            .map(|blocks| blocks.expect("the blocks of every thread"))
            .collect();
    }

    /// Makes every thread that holds a heap do `order` at once, and waits until each has
    /// reported what `expected` accepts.
    fn all(&self, order: fn() -> Order, expected: fn(&Report) -> bool) {
        for orders in crew().iter().take(self.blocks.len()) {
            orders.send(order()).expect("a thread that takes orders");
        }
        for _ in 0..self.blocks.len() {
            let (thread, report) = self.report();
            assert!(expected(&report), "thread {thread} reported {report:?}");
        }
    }

    /// Checks what the region reports against the model, while no thread runs.
    fn check(&mut self) {
        let stats = self.region.stats();
        assert_eq!(stats.capacity, self.capacity);
        assert_eq!(stats.heaps_in_use, self.blocks.len());
        // A region that is backed up front keeps all of its memory and ignores the pin.
        let pinned = match self.commit {
            Commit::Lazy => (self.setup.pin / CHUNK * CHUNK).min(self.capacity),
            Commit::Populate | Commit::Lock => 0,
        };
        assert_eq!(stats.pinned, pinned);
        assert!(stats.free <= stats.capacity);
        assert!(stats.resident <= stats.capacity);
        assert!(stats.committed <= stats.capacity);
        assert!(stats.committed >= self.committed, "committed memory shrank");
        self.committed = stats.committed;
        if self.setup.stepped == Some(false) {
            assert_eq!(stats.committed, stats.capacity);
        }

        // No two live blocks overlap, and each still holds its contents.
        let mut spans = BTreeMap::new();
        for block in self.blocks.iter().flat_map(|blocks| &blocks.live) {
            block.verify(block.ptr(), block.layout.size());
            let (start, end) = (block.addr(), block.addr() + block.block);
            if let Some((_, &before)) = spans.range(..=start).next_back() {
                assert!(before <= start, "a block overlaps the one before it");
            }
            if let Some((&next, _)) = spans.range(start..).next() {
                assert!(next >= end, "a block overlaps the one after it");
            }
            spans.insert(start, end);
        }

        // Every chunk that a live block touches is in use.
        let (mut chunks, mut last) = (0, None);
        for (&start, &end) in &spans {
            let first = (start / CHUNK).max(last.map_or(0, |last| last + 1));
            let end = (end - 1) / CHUNK;
            if end >= first {
                chunks += end - first + 1;
                last = Some(end);
            }
        }
        let used = stats.capacity - stats.free;
        assert!(
            used >= chunks * CHUNK,
            "{used} bytes in use, blocks in {chunks} chunks"
        );
        assert!(stats.committed >= used && stats.resident >= used);
    }

    /// Moves `share` quarters of each thread's blocks to the thread `shift` further on. A block
    /// stays with its thread where the thread that would get it would then hold more than
    /// [`MAX_LIVE`] blocks or [`MAX_LIVE_BYTES`] bytes, so that no thread holds more at any time.
    fn hand_over(&mut self, shift: usize, share: u8) {
        let threads = self.blocks.len();
        // The blocks that each thread gives are the last of those that it held before the
        // hand-over. Blocks that it gets go after them.
        let held: Vec<usize> = self.blocks.iter().map(|blocks| blocks.live.len()).collect();
        for (from, held) in held.into_iter().enumerate() {
            let to = (from + shift) % threads;
            if to == from {
                continue;
            }
            let count = held * usize::from(share) / 4;
            let giving: Vec<Live> = self.blocks[from].live.drain(held - count..held).collect();
            for block in giving {
                let room = &self.blocks[to];
                if room.live.len() >= MAX_LIVE || room.bytes + block.block > MAX_LIVE_BYTES {
                    self.blocks[from].live.push(block);
                    continue;
                }
                let giver = &mut self.blocks[from];
                giver.spans.remove(&block.addr());
                giver.bytes -= block.block;
                let taker = &mut self.blocks[to];
                taker.spans.insert(block.addr(), block.addr() + block.block);
                taker.bytes += block.block;
                taker.live.push(block);
            }
        }
    }

    /// Frees every block on the threads that hold them, and checks that the region is whole
    /// again once its heaps are given back, and that a region that is backed whole serves a new
    /// heap.
    fn finish(&mut self) {
        let most = self.blocks.iter().map(|blocks| blocks.live.len()).max();
        let free_all = Operation::FreeMany {
            count: most.unwrap_or(0),
        };
        let steps = vec![Vec::new(); self.blocks.len()];
        self.round(Some(free_all), &steps);
        self.check();
        // The first flush of every heap sends what it holds for the others, and the next ones let
        // every owner take it in and send back the messages that carried it.
        for _ in 0..3 {
            self.all(|| Order::Flush, |report| matches!(report, Report::Flushed));
        }
        self.all(
            || Order::Release,
            |report| matches!(report, Report::Released),
        );
        self.blocks.clear();
        self.region.trim();
        let stats = self.region.stats();
        assert_eq!(stats.heaps_in_use, 0);
        assert_eq!(stats.free, stats.capacity, "a region with no block in use");
        // All of the region is free and backed, so nothing is left to refuse a small block for:
        // the system has no memory to commit for it, and no other heap holds a chunk.
        if self.commit != Commit::Lazy || self.setup.stepped == Some(false) {
            let heap = self
                .region
                .heap()
                .expect("a heap of a region with none in use");
            let layout = Layout::from_size_align(SMALL_ALIGN, SMALL_ALIGN).expect("a valid layout");
            let block = heap
                .alloc(layout)
                .expect("a small block of a free region that is backed");
            assert!(
                self.region.contains(block.as_ptr()),
                "a block outside the region"
            );
            // SAFETY: the heap handed out the block for this layout, and nothing else holds it.
            unsafe { heap.dealloc(block, layout) };
            drop(heap);
            self.region.trim();
            let stats = self.region.stats();
            assert_eq!(stats.heaps_in_use, 0);
            assert_eq!(stats.free, stats.capacity, "a region with no block in use");
        }
        self.check();
    }
}

/// Maps the region that `setup` describes, and returns it with how it is backed and the capacity
/// that it keeps. A region of a capacity that the allocator picks, and a huge one, are backed
/// lazily, as the configuration requires, and when the system refuses one, the region of
/// [`Setup::chunks`] chunks is mapped instead. The system may refuse to back or lock that one up
/// front, and the scenario then runs on the same region backed lazily. A system that refuses its
/// reservation too leaves no region, which is `None`. A usable configuration is never refused as
/// unusable.
fn map(setup: &Setup) -> Option<(Mapping, Commit, usize)> {
    if let Some((mapping, capacity)) = ask_for_room(setup) {
        return Some((mapping, Commit::Lazy, capacity));
    }
    for commit in [setup.commit, Commit::Lazy] {
        match Mapping::new(&setup.config(commit)) {
            Ok(mapping) => return Some((mapping, commit, setup.chunks * CHUNK)),
            Err(error) => assert_ne!(error, Error::InvalidConfig, "a usable configuration"),
        }
    }
    None
}

/// Maps the region that `setup.room` describes if it is not [`Room::Fixed`], and returns it with
/// its capacity, or `None` if the system refused it.
fn ask_for_room(setup: &Setup) -> Option<(Mapping, usize)> {
    let lazy = setup.config(Commit::Lazy);
    let mapped = match setup.room {
        Room::Fixed => return None,
        Room::Auto => Mapping::new(&lazy.capacity(Capacity::Auto)),
        Room::Huge => Mapping::new(&lazy.capacity(Capacity::Fixed(HUGE))),
        Room::Limited(headroom) => limited(
            &lazy.capacity(Capacity::Auto),
            headroom,
            setup.stepped != Some(false),
        ),
    };
    match mapped {
        Ok(mapping) => {
            let capacity = mapping.region().stats().capacity;
            if matches!(setup.room, Room::Huge) {
                assert_eq!(capacity, HUGE, "a capacity that was asked for");
            } else {
                assert!(
                    capacity >= AUTO_CAPACITY_MIN,
                    "an automatic capacity of {capacity} bytes"
                );
            }
            Some((mapping, capacity))
        }
        // The system refused the address space, or the memory of the region's header.
        Err(error) => {
            assert!(
                matches!(error, Error::OutOfAddressSpace | Error::OutOfMemory),
                "a reservation refused with {error:?}"
            );
            None
        }
    }
}

/// Maps `config`, which asks for a capacity that the allocator picks, while a limit on the
/// address space leaves `headroom` bytes of it. The limits hold for this call alone, and nothing
/// else of the process maps memory meanwhile: no thread of the crew holds a region of an earlier
/// input, and nothing here allocates until the limits are back. `stepped` tells whether the
/// region is reserved as memory that cannot be used. Only then is the address space the one
/// limit on the reservation: a system may also charge usable memory that is reserved, as strict
/// overcommit or a limit on the data size does.
#[cfg(target_os = "linux")]
fn limited(
    config: &Config,
    headroom: usize,
    stepped: bool,
) -> core::result::Result<Mapping, Error> {
    // The first number of the file is the size of the address space in use, in pages.
    let statm = std::fs::read_to_string("/proc/self/statm").expect("the process's statm");
    let pages: usize = statm
        .split_whitespace()
        .next()
        .and_then(|pages| pages.parse().ok())
        .expect("a page count");
    // SAFETY: sysconf has no preconditions.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("a page size");
    let wanted = pages.saturating_mul(page).saturating_add(headroom) as libc::rlim_t;
    // The region is backed lazily, so nothing locks memory. The limit on locked memory only makes
    // a refused reservation read it, and changes nothing that the scenario can check.
    let address_space = lower(libc::RLIMIT_AS as libc::c_int, wanted);
    let locked = lower(
        libc::RLIMIT_MEMLOCK as libc::c_int,
        headroom as libc::rlim_t,
    );
    let room = usize::try_from(address_space.0.rlim_cur)
        .unwrap_or(usize::MAX)
        .saturating_sub(pages * page);
    let mapped = Mapping::new(config);
    restore(locked);
    restore(address_space);
    match &mapped {
        // The allocator picks at most half of what the limit leaves, so that the stacks and
        // mappings of the program still fit, and never less than its least capacity.
        Ok(mapping) => {
            let capacity = mapping.region().stats().capacity;
            assert!(
                capacity <= (room / 2).max(AUTO_CAPACITY_MIN),
                "{capacity} bytes in {room} bytes of room"
            );
        }
        Err(Error::OutOfAddressSpace) => assert!(
            !stepped || room < ROOMY,
            "an automatic capacity refused in {room} bytes of room"
        ),
        // The system may refuse to commit the header of a reservation that it granted.
        Err(Error::OutOfMemory) => {}
        Err(error) => panic!("a reservation refused with {error:?}"),
    }
    mapped
}

/// The soft limit on a resource and the limit that it replaced.
#[cfg(target_os = "linux")]
struct Lowered(libc::rlimit, libc::c_int, libc::rlimit);

/// Lowers the soft limit on `resource` to `wanted`, or less if a lower one is in force already.
/// glibc gives resources a type of their own and musl gives them `c_int`, so they come in as
/// `c_int` and go out as either.
#[cfg(target_os = "linux")]
fn lower(resource: libc::c_int, wanted: libc::rlim_t) -> Lowered {
    let mut old = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointer is valid for the call.
    assert_eq!(unsafe { libc::getrlimit(resource as _, &raw mut old) }, 0);
    // A soft limit stays at or below the hard one.
    let limit = libc::rlimit {
        rlim_cur: wanted.min(old.rlim_cur).min(old.rlim_max),
        rlim_max: old.rlim_max,
    };
    // SAFETY: the limit is valid and lowers only the soft limit.
    assert_eq!(
        unsafe { libc::setrlimit(resource as _, &raw const limit) },
        0
    );
    Lowered(limit, resource, old)
}

/// Puts back the limit that [`lower`] replaced.
#[cfg(target_os = "linux")]
fn restore(Lowered(_, resource, old): Lowered) {
    // SAFETY: the old limit was in force before, and the hard limit did not change.
    assert_eq!(unsafe { libc::setrlimit(resource as _, &raw const old) }, 0);
}

/// Maps `config` as [`Room::Auto`] does where the system has no limit that the scenario sets.
#[cfg(not(target_os = "linux"))]
fn limited(
    config: &Config,
    _headroom: usize,
    _stepped: bool,
) -> core::result::Result<Mapping, Error> {
    Mapping::new(config)
}

fn fuzz(input: FuzzInput) {
    let setup = input.setup;
    // The system refused the region: there is nothing to run the rounds on.
    let Some((mapping, commit, capacity)) = map(&setup) else {
        return;
    };
    let mapping = Arc::new(mapping);
    let region = mapping.region();
    // Each thread claims a heap in turn, until the region has none left for one.
    let (reports, inbox) = mpsc::channel();
    let mut threads = 0_u8;
    for orders in crew().iter().take(setup.threads) {
        let order = Order::Claim(Arc::clone(&mapping), reports.clone());
        orders.send(order).expect("a thread that takes orders");
        match inbox.recv_timeout(JOIN_TIMEOUT) {
            Ok((_, Report::Claimed(true))) => threads += 1,
            Ok((_, Report::Claimed(false))) => break,
            Ok((thread, report)) => panic!("thread {thread} reported {report:?} for a claim"),
            Err(_) => {
                eprintln!("a thread did not report within {JOIN_TIMEOUT:?}");
                std::process::abort();
            }
        }
    }
    if threads == 0 {
        return;
    }
    let blocks = (0..threads)
        .map(|index| Blocks {
            seed: index,
            threads,
            keeps_pages: commit != Commit::Lazy,
            ..Blocks::default()
        })
        .collect();
    let mut scenario = Scenario {
        region,
        setup,
        commit,
        blocks,
        reports: inbox,
        barrier: Arc::new(Barrier::new(threads.into())),
        capacity,
        committed: 0,
    };
    scenario.check();
    for Round {
        lead,
        steps,
        shift,
        share,
    } in input.rounds
    {
        scenario.round(lead, &steps);
        scenario.check();
        scenario.hand_over(shift, share);
    }
    scenario.finish();
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
