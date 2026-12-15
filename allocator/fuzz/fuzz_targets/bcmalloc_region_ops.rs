//! Drives mapped bcmalloc regions and their heaps through the public API against a block model.
//!
//! One input maps up to [`MAX_REGIONS`] regions, each from its own [`Config`], and runs one
//! sequence of operations over them: allocations of every size and alignment, alone and in
//! bursts, frees through a heap or through the region, reallocations, flushes, claims and
//! releases of heaps, and the maintenance calls of a region.
//!
//! The model knows every live block and how large the allocator makes it: the size class of a
//! request, or whole chunks. It checks that a block is aligned, lies in its region and in no
//! other, overlaps no other block, reads as zeros when it was asked for zeroed, and keeps its
//! contents until it is freed. It checks the occupancy that a region reports against the blocks
//! that are live, and that a region is whole again once its blocks are freed.
//!
//! A request may get no block wherever it needs something that the heap does not hold yet: a new
//! slab, a run of chunks, memory that the system has still to commit, or a block that the heap
//! takes first for a message to another heap. So a refusal fails the input only where the heap
//! has a free block for the request. A heap that takes chunks for a new slab still has the other
//! blocks of that slab, and must serve them to the requests for the same layout that follow at
//! once, while no block of the region has gone back since it last had nothing in use. Until a
//! block goes back, no heap holds a block of another heap, so it has nothing to send. A resize
//! that fits the block is never refused and leaves the block where it is. Any other resize is an
//! allocation.
//!
//! A region must refuse an unusable configuration, an alignment past [`MAX_ALIGN`], a heap past
//! its limit and a free of another region's block. Each refusal is paired with the accepted case:
//! the region that the same configuration maps without the fault, the same request at the
//! alignment of a slab whose free blocks the heap holds, a claim of a slot that a released heap
//! left, and the free by the block's own region.
//!
//! The operating system may refuse a reservation and the memory of a heap slot that was never
//! used. Neither is a fault of the allocator: an input that gets no region or no first heap stops
//! there, and a claim of a fresh slot may fail below the limit.
//!
//! The same input runs the same way every time. A region gives pages back only when it is asked
//! (`Purge::Manual`), and the scenario asks with a trim, which does not wait for memory to age.
//! `Region::maintain` gives back what has aged on the wall clock, so the scenario calls it only
//! on a region that is backed up front, which keeps its pages and returns before it reads the
//! clock. A region takes its chunks from one part whatever CPU the thread runs on (`numa(false)`).

#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_allocator::bcmalloc::{
    Capacity, Commit, Config, Error, Heap, MAX_ALIGN, MAX_SMALL, Mapping, Purge, Region, testing,
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{alloc::Layout, collections::BTreeMap, ptr::NonNull};

/// Input bytes that seed the [`FuzzRng`] stream.
const SEED_BYTES: usize = 8;

/// Length of the stream that the regions and operations are sampled from.
const STREAM_BYTES: usize = 1 << 12;

/// Most regions that one input maps.
const MAX_REGIONS: usize = 3;

/// Most heaps that a region is configured for.
const MAX_HEAPS: usize = 4;

/// Operations in one input.
const MAX_OPERATIONS: usize = 256;

/// Most blocks of one region that the model keeps live.
const MAX_LIVE: usize = 1 << 13;

/// Most blocks that one burst allocates or frees.
const MAX_BURST: usize = 1 << 10;

/// The unit of a region's capacity.
const CHUNK: usize = 1 << 16;

/// Chunks that a region commits together. The allocator places a run of up to this many chunks
/// within one such unit.
const RUN_CHUNKS: usize = 64;

/// Largest block of a slab of one chunk. The allocator rounds a request up to a block, and to a
/// power of two that is at least its alignment where it asks for more than [`SMALL_ALIGN`].
const SLAB_BYTES: usize = 1 << 13;

/// The alignment that C's malloc promises, which the allocator serves for a block of any size.
const SMALL_ALIGN: usize = 16;

/// Chunks of the slab of a block above [`SLAB_BYTES`].
const BIG_SLAB_CHUNKS: usize = 8;

/// Capacities of a region, in chunks.
const CAPACITIES: [usize; 6] = [4, 16, 64, 96, 160, 256];

/// Sizes at which the allocator changes how it serves a request.
const EDGES: [usize; 12] = [
    0,
    1,
    16,
    1024,
    8192,
    8193,
    MAX_SMALL,
    MAX_SMALL + 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    MAX_ALIGN,
];

/// Bytes that the model writes and checks at each end of a block above [`MAX_SMALL`].
const EDGE_BYTES: usize = 1 << 12;

/// How a region is configured.
#[derive(Clone, Copy, Debug)]
struct Setup {
    chunks: usize,
    slack: usize,
    pin: usize,
    prefault: bool,
    heaps: usize,
    claimed: usize,
    huge_pages: bool,
    commit: Commit,
    stepped: Option<bool>,
}

impl Setup {
    /// The configuration of the region, backed as `commit` says.
    fn config(&self, commit: Commit) -> Config {
        let config = Config::new()
            .capacity(Capacity::Fixed(self.chunks * CHUNK + self.slack))
            .pin(self.pin)
            .prefault_pin(self.prefault)
            .max_heaps(self.heaps)
            .huge_pages(self.huge_pages)
            .numa(false)
            .commit(commit)
            .purge(Purge::Manual);
        match self.stepped {
            Some(stepped) => testing::stepped(config, stepped),
            None => config,
        }
    }
}

impl<'a> Arbitrary<'a> for Setup {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let chunks = *u.choose(&CAPACITIES)?;
        let heaps = u.int_in_range(1..=MAX_HEAPS)?;
        Ok(Self {
            chunks,
            slack: u.int_in_range(0..=CHUNK - 1)?,
            pin: if u.arbitrary()? {
                u.int_in_range(0..=(chunks + 1) * CHUNK)?
            } else {
                0
            },
            prefault: u.arbitrary()?,
            heaps,
            claimed: u.int_in_range(1..=heaps)?,
            huge_pages: u.arbitrary()?,
            commit: match u.int_in_range(0..=7_u8)? {
                0 => Commit::Populate,
                1 => Commit::Lock,
                _ => Commit::Lazy,
            },
            stepped: match u.int_in_range(0..=3_u8)? {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            },
        })
    }
}

/// What makes a configuration unusable.
#[derive(Clone, Copy, Debug)]
enum Fault {
    NoChunk,
    NoHeap,
    TooManyChunks,
    TooManyHeaps,
    AutoBacked,
}

/// One operation on a region.
#[derive(Clone, Copy, Debug)]
enum Operation {
    Alloc {
        heap: usize,
        size: usize,
        align: usize,
        zeroed: bool,
    },
    AllocMany {
        heap: usize,
        size: usize,
        count: usize,
    },
    Free {
        heap: usize,
        slot: usize,
        sized: bool,
    },
    FreeMany {
        heap: usize,
        count: usize,
        oldest: bool,
    },
    FreeByRegion {
        slot: usize,
    },
    FreeByStranger {
        stranger: usize,
        heap: usize,
        slot: usize,
    },
    Realloc {
        heap: usize,
        slot: usize,
        size: usize,
    },
    Flush {
        heap: usize,
    },
    Claim,
    Release {
        heap: usize,
    },
    Trim,
    /// The call that gives pages back by the wall clock where the region keeps its pages, and a
    /// trim where it does not.
    Maintain,
    Check,
    Reject {
        fault: Fault,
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

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let heap = usize::from(u.arbitrary::<u8>()?);
        let slot = usize::from(u.arbitrary::<u16>()?);
        Ok(match u.arbitrary::<u8>()? {
            0..=79 => Self::Alloc {
                heap,
                size: size(u)?,
                align: align(u)?,
                zeroed: slot % 4 == 0,
            },
            80..=99 => Self::AllocMany {
                heap,
                size: u.int_in_range(1..=1024)?,
                count: if slot % 4 == 0 {
                    u.int_in_range(1..=MAX_BURST)?
                } else {
                    u.int_in_range(1..=128)?
                },
            },
            100..=144 => Self::Free {
                heap,
                slot,
                sized: slot % 3 != 0,
            },
            145..=164 => Self::FreeMany {
                heap,
                count: if slot % 4 == 0 {
                    u.int_in_range(1..=MAX_BURST)?
                } else {
                    u.int_in_range(1..=128)?
                },
                oldest: slot % 2 == 0,
            },
            165..=176 => Self::FreeByRegion { slot },
            177..=180 => Self::FreeByStranger {
                stranger: usize::from(u.arbitrary::<u8>()?),
                heap,
                slot,
            },
            181..=209 => Self::Realloc {
                heap,
                slot,
                size: size(u)?,
            },
            210..=219 => Self::Flush { heap },
            220..=225 => Self::Claim,
            226..=231 => Self::Release { heap },
            232..=237 => Self::Trim,
            238..=243 => Self::Maintain,
            244..=251 => Self::Check,
            _ => Self::Reject {
                fault: *u.choose(&[
                    Fault::NoChunk,
                    Fault::NoHeap,
                    Fault::TooManyChunks,
                    Fault::TooManyHeaps,
                    Fault::AutoBacked,
                ])?,
            },
        })
    }
}

/// The regions of one scenario and the operations on them, each with the region it runs on.
#[derive(Debug)]
struct FuzzInput {
    setups: Vec<Setup>,
    operations: Vec<(usize, Operation)>,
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

        let regions = u.int_in_range(1..=MAX_REGIONS)?;
        let setups = (0..regions)
            .map(|_| u.arbitrary())
            .collect::<Result<Vec<Setup>>>()?;
        let operations = (0..MAX_OPERATIONS)
            .map(|_| Ok((u.choose_index(regions)?, u.arbitrary()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { setups, operations })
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

/// A block that the model holds.
#[derive(Clone, Copy)]
struct Live {
    ptr: NonNull<u8>,
    layout: Layout,
    /// The bytes of the whole block, which are at least those of the layout.
    block: usize,
    seed: u8,
}

/// A slab that a heap made for a layout, with blocks that it has not handed out.
#[derive(Clone, Copy)]
struct Fresh {
    heap: usize,
    layout: Layout,
    unused: usize,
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
    /// Fills the block with its seed.
    fn write(&self) {
        for (offset, len) in stamped(self.layout.size()) {
            if len == 0 {
                continue;
            }
            // SAFETY: the block is live and the part lies in it.
            unsafe { self.ptr.add(offset).write_bytes(self.seed, len) };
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

/// A mapped region, the heaps claimed from it and the model of its blocks.
struct World<'r> {
    region: &'r Region<'r>,
    setup: Setup,
    commit: Commit,
    heaps: Vec<Heap<'r>>,
    /// The most heaps that the scenario held at once. A region hands out its first free slot, so
    /// these are the slots that were claimed before, and a claim takes one of them while fewer
    /// heaps are held.
    backed: usize,
    live: Vec<Live>,
    spans: BTreeMap<usize, usize>,
    /// The slab that the last allocation made or drew on, if it has blocks left.
    fresh: Option<Fresh>,
    /// Whether no block has gone back since the region last had nothing in use. Every block of
    /// a slab is then either live or still with the heap that made the slab.
    pristine: bool,
    capacity: usize,
    committed: usize,
    seed: u8,
}

/// Maps the region of `setup`. A system may refuse to back or lock a region up front, and the
/// scenario then runs on the same region backed lazily. A system that refuses that reservation
/// too leaves no region, which is `None`. A usable configuration is never refused as unusable.
fn map(setup: &Setup) -> Option<(Mapping, Commit)> {
    for commit in [setup.commit, Commit::Lazy] {
        match Mapping::new(&setup.config(commit)) {
            Ok(mapping) => return Some((mapping, commit)),
            Err(error) => assert_ne!(error, Error::InvalidConfig, "a usable configuration"),
        }
    }
    None
}

impl<'r> World<'r> {
    /// The world of a region with the heaps that its setup claims, or `None` if the system
    /// refused the memory of the first one.
    fn new(region: &'r Region<'r>, setup: Setup, commit: Commit) -> Option<Self> {
        let mut world = Self {
            region,
            setup,
            commit,
            heaps: Vec::new(),
            backed: 0,
            live: Vec::new(),
            spans: BTreeMap::new(),
            fresh: None,
            pristine: true,
            capacity: setup.chunks * CHUNK,
            committed: 0,
            seed: 0,
        };
        world.check();
        for _ in 0..setup.claimed {
            world.claim();
        }
        (!world.heaps.is_empty()).then_some(world)
    }

    /// Checks what the region reports against the model.
    fn check(&mut self) {
        let stats = self.region.stats();
        assert_eq!(stats.capacity, self.capacity);
        assert_eq!(stats.heaps_in_use, self.heaps.len());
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

        // Every chunk that a live block touches is in use, and blocks are listed by address.
        let (mut chunks, mut last) = (0, None);
        for (&start, &end) in &self.spans {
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

        let outside = 0_u8;
        assert!(!self.region.contains(&raw const outside));
    }

    /// Notes that blocks may go back to a heap or to the region now, after which no heap is
    /// known to hold all the blocks of a slab.
    const fn returns(&mut self) {
        self.fresh = None;
        self.pristine = false;
    }

    /// Claims a heap. A region grants none past its limit, and always one while a slot that was
    /// claimed before is free. The system may refuse the memory of a slot that was never used,
    /// so a claim that needs one may fail. At the limit, a held heap is released first, and the
    /// slot that it leaves must be claimed again before a claim past the limit is refused.
    fn claim(&mut self) {
        let held = self.heaps.len();
        if held == self.setup.heaps {
            // A released heap hands over what it holds.
            self.returns();
            drop(self.heaps.pop());
            let heap = self
                .region
                .heap()
                .expect("a region refused a heap slot that was used before");
            self.heaps.push(heap);
            assert!(self.region.heap().is_none(), "a heap past the limit");
            return;
        }
        let heap = self.region.heap();
        if held < self.backed {
            assert!(
                heap.is_some(),
                "a region refused a heap slot that was used before"
            );
        }
        self.heaps.extend(heap);
        self.backed = self.backed.max(self.heaps.len());
    }

    /// Records a block of `block` bytes that the region handed out for `layout`, after checking
    /// where it lies.
    fn track(&mut self, ptr: NonNull<u8>, layout: Layout, block: usize) {
        let (start, len) = (ptr.addr().get(), block);
        assert!(layout.size() <= block, "a block shorter than its request");
        assert!(start.is_multiple_of(layout.align()), "a misaligned block");
        assert!(self.region.contains(ptr.as_ptr()));
        assert!(self.region.contains(ptr.as_ptr().wrapping_add(len - 1)));
        if let Some((_, &end)) = self.spans.range(..=start).next_back() {
            assert!(end <= start, "a block overlaps the one before it");
        }
        if let Some((&next, _)) = self.spans.range(start..).next() {
            assert!(next >= start + len, "a block overlaps the one after it");
        }
        self.spans.insert(start, start + len);
        // A seed is never zero, so that a block that should read as zeros cannot pass by keeping
        // what an earlier block held.
        self.seed = self.seed % 255 + 1;
        let block = Live {
            ptr,
            layout,
            block,
            seed: self.seed,
        };
        block.write();
        self.live.push(block);
    }

    /// Allocates a block and returns whether the region had one.
    fn alloc(&mut self, heap: usize, size: usize, align: usize, zeroed: bool) -> bool {
        if self.live.len() == MAX_LIVE {
            return false;
        }
        let layout = Layout::from_size_align(size, align).expect("a valid layout");
        let index = heap % self.heaps.len();
        let before = self.region.stats();
        self.pristine |= before.free == before.capacity;
        // Blocks that this heap has left of a slab that it made for this layout.
        let unused = self
            .fresh
            .take()
            .filter(|fresh| (fresh.heap, fresh.layout) == (index, layout))
            .map_or(0, |fresh| fresh.unused);
        let heap = &self.heaps[index];
        let block = if zeroed {
            heap.alloc_zeroed(layout)
        } else {
            heap.alloc(layout)
        };
        let Some(ptr) = block else {
            assert_eq!(unused, 0, "a heap refused a block of a slab that it made");
            return false;
        };
        assert!(align <= MAX_ALIGN, "an alignment that is not supported");
        if zeroed {
            // SAFETY: the block is live and `size` bytes long.
            let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), size) };
            assert!(bytes.iter().all(|&byte| byte == 0), "a zeroed block");
        }
        let block = block_bytes(size, align);
        self.track(ptr, layout, block);
        let claimed = before.free.saturating_sub(self.region.stats().free);
        let unused = match unused {
            0 if self.pristine => unused_blocks(block, claimed),
            0 => 0,
            unused => unused - 1,
        };
        self.fresh = (unused > 0).then_some(Fresh {
            heap: index,
            layout,
            unused,
        });
        true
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
        block.verify(block.ptr, block.layout.size());
        self.spans.remove(&block.ptr.addr().get());
    }

    /// Frees a block through a heap, with its layout or without.
    fn free(&mut self, heap: usize, block: Live, sized: bool) {
        let heap = &self.heaps[heap % self.heaps.len()];
        // SAFETY: the model held the block, which the region handed out for this layout, and
        // has forgotten it.
        unsafe {
            if sized {
                heap.dealloc(block.ptr, block.layout);
            } else {
                heap.free_unsized(block.ptr);
            }
        }
    }

    fn realloc(&mut self, heap: usize, slot: usize, size: usize) {
        if self.live.is_empty() {
            return;
        }
        let slot = slot % self.live.len();
        let old = self.live[slot];
        old.verify(old.ptr, old.layout.size());
        let size = size.max(1);
        let layout = Layout::from_size_align(size, old.layout.align()).expect("a valid layout");
        let heap = &self.heaps[heap % self.heaps.len()];
        let stays = stays(old.block, layout);
        // SAFETY: the block is live with this layout, and the new size is not zero and makes a
        // valid layout.
        let Some(ptr) = (unsafe { heap.realloc(old.ptr, old.layout, size) }) else {
            // A resize that needs no new block is never refused. A refused resize leaves the
            // block as it was.
            assert!(!stays, "a resize that needs no new block was refused");
            old.verify(old.ptr, old.layout.size());
            return;
        };
        assert!(
            !stays || ptr == old.ptr,
            "a resize that needs no new block moved the block"
        );
        // A block of a slab that stays where it is keeps its bytes.
        let block = if ptr == old.ptr && old.block <= MAX_SMALL {
            old.block
        } else {
            block_bytes(size, layout.align())
        };
        // The new block holds what the old one held, up to the shorter of the two.
        old.verify(ptr, old.layout.size().min(size));
        self.live.swap_remove(slot);
        self.spans.remove(&old.ptr.addr().get());
        self.track(ptr, layout, block);
    }

    /// Maps the configuration of this region with `fault` in it, which must be refused. The
    /// region itself is the same configuration without the fault. A capacity that the allocator
    /// picks is refused only where it is backed up front, so the same configuration is first
    /// mapped backed lazily, and the refusal is not asked for where the system has no room for
    /// that reservation.
    fn reject(&self, fault: Fault) {
        let config = self.setup.config(self.commit);
        let config = match fault {
            Fault::NoChunk => config.capacity(Capacity::Fixed(self.setup.slack)),
            Fault::NoHeap => config.max_heaps(0),
            Fault::TooManyChunks => config.capacity(Capacity::Fixed(usize::MAX - self.setup.slack)),
            Fault::TooManyHeaps => config.max_heaps(usize::MAX - self.setup.heaps),
            Fault::AutoBacked => {
                let lazy = self.setup.config(Commit::Lazy).capacity(Capacity::Auto);
                match Mapping::new(&lazy) {
                    Ok(mapping) => {
                        let stats = mapping.region().stats();
                        assert!(stats.capacity >= self.capacity && stats.free == stats.capacity);
                    }
                    Err(error) => {
                        assert_ne!(error, Error::InvalidConfig, "an automatic capacity");
                        return;
                    }
                }
                lazy.commit(Commit::Populate)
            }
        };
        assert_eq!(Mapping::new(&config).err(), Some(Error::InvalidConfig));
    }

    fn apply(&mut self, operation: Operation) {
        if !matches!(
            operation,
            Operation::Alloc { .. }
                | Operation::AllocMany { .. }
                | Operation::Claim
                | Operation::Check
                | Operation::Reject { .. }
        ) {
            self.returns();
        }
        match operation {
            Operation::Alloc {
                heap,
                size,
                align,
                zeroed,
            } => {
                if self.live.len() == MAX_LIVE {
                    return;
                }
                if align <= MAX_ALIGN {
                    self.alloc(heap, size, align, zeroed);
                    return;
                }
                // An alignment past `MAX_ALIGN` gets no block. Where the heap holds free blocks
                // of a slab that it made, the request takes that slab's size, and the same
                // request at that slab's alignment must then get one of its blocks, which
                // `alloc` checks. Elsewhere only the request at an alignment that the allocator
                // supports is made, and it may get no block.
                let index = heap % self.heaps.len();
                let slab = self.fresh.filter(|fresh| fresh.heap == index);
                let Some(Fresh { layout, .. }) = slab else {
                    let served = if size <= SLAB_BYTES {
                        SMALL_ALIGN
                    } else {
                        MAX_ALIGN
                    };
                    self.alloc(heap, size, served, zeroed);
                    return;
                };
                let refused = Layout::from_size_align(layout.size(), align).expect("a layout");
                let block = if zeroed {
                    self.heaps[index].alloc_zeroed(refused)
                } else {
                    self.heaps[index].alloc(refused)
                };
                assert!(block.is_none(), "an alignment that is not supported");
                self.alloc(heap, layout.size(), layout.align(), zeroed);
            }
            Operation::AllocMany { heap, size, count } => {
                for _ in 0..count {
                    if !self.alloc(heap, size, 8, false) {
                        break;
                    }
                }
            }
            Operation::Free { heap, slot, sized } => {
                if let Some(block) = self.take(slot) {
                    self.free(heap, block, sized);
                }
            }
            Operation::FreeMany {
                heap,
                count,
                oldest,
            } => {
                let count = count.min(self.live.len());
                let blocks: Vec<Live> = if oldest {
                    self.live.drain(..count).collect()
                } else {
                    let rest = self.live.len() - count;
                    self.live.drain(rest..).rev().collect()
                };
                for block in blocks {
                    self.forget(&block);
                    self.free(heap, block, true);
                }
            }
            Operation::FreeByRegion { slot } => {
                if let Some(block) = self.take(slot) {
                    // SAFETY: the model held the block, which the region handed out for this
                    // layout, and has forgotten it.
                    unsafe { self.region.dealloc(block.ptr, block.layout) };
                }
            }
            Operation::Realloc { heap, slot, size } => self.realloc(heap, slot, size),
            Operation::Flush { heap } => self.heaps[heap % self.heaps.len()].flush(),
            Operation::Claim => self.claim(),
            Operation::Release { heap } => {
                if self.heaps.len() > 1 {
                    let heap = heap % self.heaps.len();
                    drop(self.heaps.swap_remove(heap));
                }
            }
            Operation::Trim => {
                self.region.trim();
                self.check();
            }
            Operation::Maintain => {
                if self.commit == Commit::Lazy {
                    self.region.trim();
                } else {
                    // A region that is backed up front keeps its pages, so none waits.
                    assert!(!self.region.maintain());
                }
                self.check();
            }
            Operation::Check => self.check(),
            Operation::Reject { fault } => self.reject(fault),
            Operation::FreeByStranger { .. } => unreachable!("runs on two regions"),
        }
    }

    /// Frees every block and checks that the region is whole again.
    fn finish(mut self) {
        self.check();
        while let Some(block) = self.take(0) {
            self.free(0, block, true);
        }
        // The first round sends what each heap holds for the others, and the next ones let every
        // owner take it in and send back the messages that carried it.
        for _ in 0..3 {
            for heap in &self.heaps {
                heap.flush();
            }
        }
        self.heaps.clear();
        self.region.trim();
        self.check();
        let stats = self.region.stats();
        assert_eq!(stats.free, stats.capacity, "a region with no block in use");
    }
}

fn fuzz(input: FuzzInput) {
    // The system refused a region or a first heap: there is nothing to run the scenario on.
    let Some(mappings) = input
        .setups
        .iter()
        .map(map)
        .collect::<Option<Vec<(Mapping, Commit)>>>()
    else {
        return;
    };
    let Some(mut worlds) = mappings
        .iter()
        .zip(&input.setups)
        .map(|((mapping, commit), setup)| World::new(mapping.region(), *setup, *commit))
        .collect::<Option<Vec<World<'_>>>>()
    else {
        return;
    };

    for (region, operation) in input.operations {
        let Operation::FreeByStranger {
            stranger,
            heap,
            slot,
        } = operation
        else {
            worlds[region].apply(operation);
            continue;
        };
        let stranger = stranger % worlds.len();
        if worlds[region].live.is_empty() {
            continue;
        }
        let slot = slot % worlds[region].live.len();
        let block = worlds[region].live[slot];
        worlds[region].returns();
        if stranger == region {
            let block = worlds[region].take(slot).expect("a live block");
            worlds[region].free(heap, block, false);
            continue;
        }
        // A region has no block of another one, and ignores a free of one without a layout: the
        // block and what both regions report stay as they were. The block's own region then
        // frees it.
        let other = &worlds[stranger];
        assert!(!other.region.contains(block.ptr.as_ptr()));
        let before = (worlds[region].region.stats(), other.region.stats());
        // SAFETY: the pointer is outside the heap's region.
        unsafe { other.heaps[heap % other.heaps.len()].free_unsized(block.ptr) };
        let after = (worlds[region].region.stats(), other.region.stats());
        assert_eq!(after, before, "a refused free changed a region");
        let block = worlds[region].take(slot).expect("a live block");
        worlds[region].free(heap, block, false);
    }

    for world in worlds {
        world.finish();
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
