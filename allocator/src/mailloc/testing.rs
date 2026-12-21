//! Helpers shared by the unit tests, the model-checking tests and the fuzz targets.
//!
//! This module only exists in test builds and behind the `fuzz` feature, so none of it is part
//! of the allocator.

use crate::mailloc::{
    chunks::{CHUNK_SHIFT, Chunks, Shape, WORD},
    config::{Config, Purge},
    frontier::Backing,
    heap::{Heap, HeapData},
    region::{Parts, Region},
    size_class::BIN_SLOTS,
    slab::{Block, Slab},
    sync::AtomicU64,
};
use core::{
    alloc::Layout,
    cell::Cell,
    ops::Range,
    ptr,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{
    alloc::{alloc_zeroed, dealloc},
    boxed::Box,
    collections::BTreeMap,
    vec::Vec,
};

/// A small, fast, deterministic random number generator (xorshift64*).
///
/// Tests want reproducible pseudo-randomness without a dependency, and a failing seed is easy to
/// replay.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct Rng(u64);

#[cfg(test)]
impl Rng {
    /// Creates a generator. Any seed works, including zero.
    pub(crate) const fn new(seed: u64) -> Self {
        // Zero is a fixed point of xorshift, so mix it away.
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// Returns the next 64 random bits.
    pub(crate) const fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Returns a value in `0..bound`. `bound` must be non-zero.
    pub(crate) const fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    /// Returns a value in `low..=high`.
    pub(crate) const fn between(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }
}

/// How many iterations a randomized test should run. Miri is orders of magnitude slower, so it gets
/// a token amount.
#[cfg(test)]
pub(crate) const fn iterations(native: usize) -> usize {
    if cfg!(miri) { native / 100 + 1 } else { native }
}

/// Makes `config` commit its region's memory in steps or not, whatever the system. Linux
/// reserves a region as memory that cannot be used and commits it as it is needed, and this
/// runs the same protocol elsewhere.
#[must_use]
pub const fn stepped(config: Config, stepped: bool) -> Config {
    config.stepped(stepped)
}

/// What a test's memory would look like to the operating system, were it committed in steps: a
/// record of the bitmap words whose memory has been committed, which every use of a bitmap word,
/// a descriptor or a map entry through the region and the bitmap is checked against. A free
/// that loads its map entry directly is not.
///
/// The memory itself is ordinary memory, so a use of a word that was never committed does not
/// fault as it would on Linux. It fails an assertion instead, on any system and under Miri. The
/// record can also refuse commits, as the kernel does when a limit is reached.
///
/// Its atomics are the standard library's under loom too, where the record plays the kernel and
/// not the allocator: what the kernel has done is the same for every thread at once. loom only
/// lets another thread run ahead of an access to something of its own, and only where it finds
/// that the order matters, so under loom every word has an atomic of loom's beside its flag.
/// A commit and every look at the word touch it, and loom then runs each look on both sides of
/// the commit, which covers what other threads do between the moment a thread decides to
/// commit and the moment the memory is there. The commit touches the atomic with a
/// compare-and-swap that fails and a look loads it, so that loom takes the looks to depend on
/// the commit and not on each other, and nothing is stored that would give it values to
/// choose from.
#[derive(Debug)]
pub(crate) struct Recorder {
    committed: Box<[AtomicBool]>,
    #[cfg(feature = "loom")]
    order: Box<[loom::sync::atomic::AtomicBool]>,
    /// How many more words may be committed before a commit is refused.
    budget: AtomicUsize,
    /// How many more heap slots may be committed, with their bin slots, before one is refused.
    slots: AtomicUsize,
    refusals: AtomicUsize,
    calls: crate::mailloc::sync::AtomicUsize,
    eager: AtomicBool,
    /// Whether memory counts against the program once it is committed, touched or not.
    counted: AtomicBool,
    /// The bitmap word whose memory a step last looked at to see whether commits back memory,
    /// or `usize::MAX` if none has looked.
    probed: AtomicUsize,
    /// Optional bitmap word whose commits are refused regardless of `budget`.
    #[cfg(test)]
    refuse_word: AtomicUsize,
}

impl Recorder {
    /// A record of `words` bitmap words, none of them committed, with no limit.
    pub(crate) fn new(words: usize) -> Self {
        Self {
            committed: (0..words).map(|_| AtomicBool::new(false)).collect(),
            #[cfg(feature = "loom")]
            order: (0..words)
                .map(|_| loom::sync::atomic::AtomicBool::new(false))
                .collect(),
            budget: AtomicUsize::new(usize::MAX),
            slots: AtomicUsize::new(usize::MAX),
            refusals: AtomicUsize::new(0),
            calls: crate::mailloc::sync::AtomicUsize::new(0),
            eager: AtomicBool::new(false),
            counted: AtomicBool::new(true),
            probed: AtomicUsize::new(usize::MAX),
            #[cfg(test)]
            refuse_word: AtomicUsize::new(usize::MAX),
        }
    }

    /// Takes `amount` from `budget` if it has that much, and returns whether it did.
    fn spend(budget: &AtomicUsize, amount: usize) -> bool {
        let mut has = budget.load(Ordering::SeqCst);
        loop {
            let Some(left) = has.checked_sub(amount) else {
                return false;
            };
            match budget.compare_exchange(has, left, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => has = now,
            }
        }
    }

    /// Commits the bitmap words in `words`, or refuses all of them if those that are not
    /// committed yet are more than the limit allows.
    pub(crate) fn commit(&self, words: &Range<usize>) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        if words.contains(&self.refuse_word.load(Ordering::SeqCst)) {
            self.refusals.fetch_add(1, Ordering::SeqCst);
            return false;
        }
        let fresh = words.clone().filter(|&w| !self.is_committed(w)).count();
        let granted = Self::spend(&self.budget, fresh);
        if granted {
            for w in words.clone() {
                #[cfg(feature = "loom")]
                let _ = self.order[w].compare_exchange(
                    true,
                    true,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                self.committed[w].store(true, Ordering::SeqCst);
            }
        } else {
            self.refusals.fetch_add(1, Ordering::SeqCst);
        }
        granted
    }

    /// Commits `slots` heap slots with their bin slots, or the bin slots of that many spare
    /// heaps, or refuses all of them if they are more than the limit allows.
    pub(crate) fn commit_slots(&self, slots: usize) -> bool {
        Self::spend(&self.slots, slots)
    }

    /// Lets `slots` more heap slots be committed with their bin slots, about 290 KiB each, and
    /// has every commit of slots beyond that refused.
    #[cfg(test)]
    pub(crate) fn limit_slots(&self, slots: usize) {
        self.slots.store(slots, Ordering::SeqCst);
    }

    /// Notes that a step looked at the memory of bitmap word `w` to see whether commits back
    /// memory.
    pub(crate) fn probe(&self, w: usize) {
        self.probed.store(w, Ordering::SeqCst);
    }

    /// The bitmap word whose memory a step last looked at to see whether commits back memory.
    #[cfg(test)]
    pub(crate) fn probed(&self) -> Option<usize> {
        Some(self.probed.load(Ordering::SeqCst)).filter(|&w| w != usize::MAX)
    }

    /// Whether bitmap word `w` has been committed.
    pub(crate) fn is_committed(&self, w: usize) -> bool {
        #[cfg(feature = "loom")]
        self.order[w].load(Ordering::Relaxed);
        self.committed[w].load(Ordering::SeqCst)
    }

    /// Whether commits back memory at once, as the kernel does for a program that locked its
    /// memory.
    pub(crate) fn is_eager(&self) -> bool {
        self.eager.load(Ordering::SeqCst)
    }

    /// Makes commits back memory at once from now on.
    #[cfg(test)]
    pub(crate) fn back_eagerly(&self) {
        self.eager.store(true, Ordering::SeqCst);
    }

    /// Whether memory counts against the program once it is committed, as it does under strict
    /// overcommit or a limit on data. A record starts out counting.
    pub(crate) fn is_counted(&self) -> bool {
        self.counted.load(Ordering::SeqCst)
    }

    /// Makes committed memory free until it is touched from now on, as it is where the system
    /// overcommits and no limit counts it.
    #[cfg(test)]
    pub(crate) fn count_nothing(&self) {
        self.counted.store(false, Ordering::SeqCst);
    }

    /// Lets `words` more bitmap words be committed, each standing for 4 MiB of chunks, and has
    /// every commit beyond that refused.
    pub(crate) fn limit(&self, words: usize) {
        self.budget.store(words, Ordering::SeqCst);
    }

    /// Refuses any commit covering bitmap word `word`, regardless of `budget`.
    #[cfg(test)]
    pub(crate) fn refuse(&self, word: usize) {
        self.refuse_word.store(word, Ordering::SeqCst);
    }

    /// How many bitmap words have been committed.
    #[cfg(test)]
    pub(crate) fn committed(&self) -> usize {
        (0..self.committed.len())
            .filter(|&w| self.is_committed(w))
            .count()
    }

    /// How many commits have been asked for.
    #[cfg(test)]
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// How many commits have been refused.
    pub(crate) fn refusals(&self) -> usize {
        self.refusals.load(Ordering::SeqCst)
    }
}

/// Zeroed bitmap storage for a [`Chunks`] allocator, none of it committed.
#[derive(Debug)]
pub(crate) struct Bitmap {
    words: Vec<AtomicU64>,
    control: Vec<AtomicU64>,
    recorder: Box<Recorder>,
    shape: Shape,
}

impl Bitmap {
    /// Storage that tracks `len` chunks, all free.
    #[cfg(test)]
    pub(crate) fn new(len: usize) -> Self {
        Self::with_granule(len, 1)
    }

    /// Storage that tracks `len` chunks, all free, purged `granule` chunks at a time.
    pub(crate) fn with_granule(len: usize, granule: usize) -> Self {
        Self::with_shape(Shape {
            granule,
            ..Shape::plain(len)
        })
    }

    /// Storage that tracks free chunks of the given shape.
    pub(crate) fn with_shape(shape: Shape) -> Self {
        let zeroed = |words| (0..words).map(|_| AtomicU64::new(0)).collect();
        Self {
            words: zeroed(Chunks::storage_words(shape.len)),
            control: zeroed(Chunks::control_words(shape.len, shape.parts)),
            recorder: Box::new(Recorder::new(Chunks::words_for(shape.len))),
            shape,
        }
    }

    /// The allocator over this storage.
    pub(crate) fn chunks(&self) -> Chunks<'_> {
        let backing = Backing::Recorded(&raw const *self.recorder);
        // SAFETY: the storage is zeroed, long enough for the shape and used through these chunks
        // alone, and the record outlives them.
        unsafe { Chunks::new(self.words.as_ptr(), &self.control, self.shape, backing) }
    }

    /// The record of what these chunks have committed.
    pub(crate) fn recorder(&self) -> &Recorder {
        &self.recorder
    }
}

/// Memory aligned like a slab, for tests that need real memory under a descriptor or a region.
#[derive(Debug)]
pub(crate) struct Buffer {
    ptr: NonNull<u8>,
    layout: Layout,
}

/// The alignment of the managed memory, one bitmap word of 64 chunks of 64 KiB.
pub(crate) const SLAB_ALIGN: usize = 4 << 20;

impl Buffer {
    /// `size` bytes aligned to [`SLAB_ALIGN`].
    pub(crate) fn new(size: usize) -> Self {
        let layout = Layout::from_size_align(size, SLAB_ALIGN).expect("valid test layout");
        // SAFETY: the layout has a non-zero size.
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("test allocation failed");
        Self { ptr, layout }
    }

    /// The start of the buffer.
    pub(crate) const fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with this layout.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

// SAFETY: a buffer is plain owned memory.
unsafe impl Send for Buffer {}
// SAFETY: sharing the buffer shares only its address.
unsafe impl Sync for Buffer {}

/// A [`Region`] built over ordinary memory instead of a mapping, so that tests can create small
/// regions cheaply and loom can model the atomics inside them.
pub(crate) struct TestRegion {
    words: Box<[AtomicU64]>,
    control: Box<[AtomicU64]>,
    recorder: Box<Recorder>,
    slabs: Box<[Slab]>,
    map: Box<[AtomicU64]>,
    heaps: Box<[HeapData]>,
    spare_heaps: usize,
    bins: Box<[Cell<*mut Block>]>,
    memory: Buffer,
    chunks: usize,
    nodes: usize,
    huge_zone: bool,
    purge: Purge,
    pinned: usize,
}

impl core::fmt::Debug for TestRegion {
    /// Formats everything but the bins, which belong to the heaps and may be changing.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TestRegion")
            .field("words", &self.words)
            .field("control", &self.control)
            .field("recorder", &self.recorder)
            .field("slabs", &self.slabs)
            .field("map", &self.map)
            .field("heaps", &self.heaps)
            .field("spare_heaps", &self.spare_heaps)
            .field("memory", &self.memory)
            .field("chunks", &self.chunks)
            .field("nodes", &self.nodes)
            .field("huge_zone", &self.huge_zone)
            .field("purge", &self.purge)
            .field("pinned", &self.pinned)
            .finish_non_exhaustive()
    }
}

impl TestRegion {
    /// A region of `chunks` chunks (64 KiB each) with `heaps` heap slots.
    ///
    /// # Panics
    ///
    /// Panics if `chunks` is zero.
    pub(crate) fn new(chunks: usize, heaps: usize) -> Self {
        assert!(chunks > 0, "a region needs at least one chunk");
        // SAFETY: an all-zero value is a valid free word, unused descriptor, empty map entry and
        // unclaimed heap, which is what the region relies on for its mapping as well.
        unsafe {
            Self {
                words: zeroed(Chunks::storage_words(chunks), || AtomicU64::new(0)),
                // Room for the marks of as many parts as the chunks can be split into.
                control: zeroed(
                    Chunks::control_words(chunks, Chunks::words_for(chunks)),
                    || AtomicU64::new(0),
                ),
                recorder: Box::new(Recorder::new(Chunks::words_for(chunks))),
                slabs: zeroed(chunks, Slab::new),
                map: zeroed(chunks, || AtomicU64::new(0)),
                heaps: zeroed(heaps, HeapData::new),
                spare_heaps: 0,
                bins: zeroed(heaps * BIN_SLOTS, || Cell::new(ptr::null_mut())),
                memory: Buffer::new(chunks << CHUNK_SHIFT),
                chunks,
                nodes: 1,
                huge_zone: false,
                purge: Purge::Inline,
                pinned: 0,
            }
        }
    }

    /// As [`TestRegion::new`], with the chunks split between `nodes` NUMA nodes as a machine with
    /// that many would split them.
    #[cfg(test)]
    pub(crate) fn with_nodes(chunks: usize, heaps: usize, nodes: usize) -> Self {
        Self {
            nodes,
            ..Self::new(chunks, heaps)
        }
    }

    /// This region with the part of every node split into a zone for small pages and one for
    /// transparent huge pages, as on Linux.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn with_huge_zone(self) -> Self {
        Self {
            huge_zone: true,
            ..self
        }
    }

    /// This region with the purge clock left to [`Region::maintain`], as [`Purge::Manual`] asks.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn with_manual_purge(self) -> Self {
        Self {
            purge: Purge::Manual,
            ..self
        }
    }

    /// This region with `chunks` chunks pinned, as [`Config::pin`] pins bytes. The region it
    /// hands out has committed what a mapping commits for the pin, if the record allows.
    ///
    /// [`Config::pin`]: crate::mailloc::Config::pin
    #[must_use]
    #[cfg(test)]
    pub(crate) fn with_pinned(self, chunks: usize) -> Self {
        Self {
            pinned: chunks,
            ..self
        }
    }

    /// This region with `spares` spare heaps after its heap slots, which threads without a heap
    /// of their own borrow, as the global allocator's region has.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn with_spare_heaps(self, spares: usize) -> Self {
        let slots = self.heaps.len() + spares;
        // SAFETY: as in `new`.
        unsafe {
            Self {
                heaps: zeroed(slots, HeapData::new),
                spare_heaps: spares,
                bins: zeroed(slots * BIN_SLOTS, || Cell::new(ptr::null_mut())),
                ..self
            }
        }
    }

    /// The record of what the region has committed, which can also refuse commits.
    pub(crate) fn recorder(&self) -> &Recorder {
        &self.recorder
    }

    /// The region over this storage. Its chunks and their metadata are ordinary memory, and the
    /// region commits them in steps against a [`Recorder`], as it would on Linux.
    pub(crate) fn region(&self) -> Region<'_> {
        // SAFETY: the buffer is 4 MiB aligned and `chunks` chunks long, everything else was just
        // created empty, and the record outlives the region.
        let region = unsafe {
            Region::from_parts(Parts {
                base: self.memory.as_ptr(),
                bitmap: self.words.as_ptr(),
                control: &self.control,
                chunk_count: self.chunks,
                slabs: self.slabs.as_ptr(),
                map: self.map.as_ptr(),
                heaps: self.heaps.as_ptr(),
                heap_count: self.heaps.len(),
                spare_heaps: self.spare_heaps,
                bin_slots: self.bins.as_ptr().cast::<*mut Block>().cast_mut(),
                bin_stride: BIN_SLOTS,
                nodes: self.nodes,
                huge_zone: self.huge_zone,
                purge: self.purge,
                pinned: self.pinned,
                backing: Backing::Recorded(&raw const *self.recorder),
                prefault: false,
            })
        };
        region.commit_pinned(|_| {});
        region
    }
}

/// Lets a loom thread, which must be `'static`, borrow a region.
///
/// # Safety
///
/// Every thread that uses the result must be joined before the region is dropped.
#[cfg(all(test, feature = "loom"))]
pub(crate) unsafe fn forever<'a>(region: &'a Region<'a>) -> &'static Region<'static> {
    // SAFETY: forwarded.
    unsafe { core::mem::transmute(region) }
}

/// Checks `model` with loom in every interleaving in which a thread that could have gone on is
/// taken off the processor at most `preemptions` times. The models that use this take minutes
/// without a bound.
///
/// What a bound leaves out are the interleavings that need more preemptions than it allows. A
/// model of three threads in which each is taken off the processor before it is done, and the
/// first then goes on, needs three, so the models of three threads that run with a bound of
/// two do not see those. Each of them still fails when the step it stands for is taken out of
/// the allocator. `MAILLOC_LOOM_PREEMPTIONS=3` in the environment runs every model that has
/// a lower bound with three, which takes them from seconds to about half a minute each.
#[cfg(all(test, feature = "loom"))]
pub(crate) fn model_within(preemptions: usize, model: impl Fn() + Sync + Send + 'static) {
    let asked = std::env::var("MAILLOC_LOOM_PREEMPTIONS")
        .ok()
        .and_then(|bound| bound.parse::<usize>().ok());
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(asked.map_or(preemptions, |asked| asked.max(preemptions)));
    builder.check(model);
}

/// `len` values that are all zero. Zeroing the memory in one go keeps Miri from interpreting the
/// construction of every field, which made building a region the slowest part of most tests. Loom
/// atomics are not plain memory, so under loom every value is built with `make`.
///
/// # Safety
///
/// An all-zero bit pattern must be a valid `T` that equals what `make` returns.
unsafe fn zeroed<T>(len: usize, make: impl Fn() -> T) -> Box<[T]> {
    let layout = Layout::array::<T>(len).expect("a slice that fits in memory");
    if cfg!(feature = "loom") || layout.size() == 0 {
        return (0..len).map(|_| make()).collect();
    }
    // SAFETY: the layout is not zero sized, a non-null block from `alloc_zeroed` with it holds
    // `len` zeroed values, which the caller vouches are valid, and `Box` frees it with the same
    // layout through the global allocator.
    unsafe {
        let values = alloc_zeroed(layout).cast::<T>();
        if values.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Box::from_raw(ptr::slice_from_raw_parts_mut(values, len))
    }
}

/// A block the harness is tracking, and the byte it was filled with.
#[derive(Debug)]
struct Live {
    ptr: NonNull<u8>,
    layout: Layout,
    stamp: u8,
}

/// Drives several heaps of one region from a single thread and checks every promise the allocator
/// makes.
///
/// Using several heaps from one thread makes cross-heap frees deterministic, so a failing
/// sequence replays exactly. Every allocation is checked for alignment, for lying inside the
/// region and for overlapping no other live block. Every block is filled with a stamp that is
/// verified on free and realloc, which catches memory handed out twice.
#[derive(Debug)]
pub(crate) struct Harness<'r> {
    region: &'r Region<'r>,
    heaps: Vec<Heap<'r>>,
    live: Vec<Live>,
    spans: BTreeMap<usize, usize>,
    stamp: u8,
}

impl<'r> Harness<'r> {
    /// Claims `heaps` heaps of `region`.
    pub(crate) fn new(region: &'r Region<'r>, heaps: usize) -> Self {
        let heaps = (0..heaps)
            .map(|_| region.heap().expect("enough heap slots"))
            .collect();
        Self {
            region,
            heaps,
            live: Vec::new(),
            spans: BTreeMap::new(),
            stamp: 0,
        }
    }

    /// Allocates through heap number `heap` (wrapping) and returns whether it succeeded.
    pub(crate) fn alloc(&mut self, heap: usize, size: usize, align: usize) -> bool {
        self.alloc_with(heap, size, align, false)
    }

    /// As [`alloc`](Self::alloc), but asks for zeroed memory and checks that it is.
    pub(crate) fn alloc_zeroed(&mut self, heap: usize, size: usize, align: usize) -> bool {
        self.alloc_with(heap, size, align, true)
    }

    fn alloc_with(&mut self, heap: usize, size: usize, align: usize, zeroed: bool) -> bool {
        let layout = Layout::from_size_align(size, align).expect("valid layout");
        let heap = heap % self.heaps.len();
        let heap = &self.heaps[heap];
        let Some(ptr) = (if zeroed {
            heap.alloc_zeroed(layout)
        } else {
            heap.alloc(layout)
        }) else {
            return false;
        };
        assert_eq!(
            ptr.as_ptr().addr() % align,
            0,
            "misaligned block for {layout:?}"
        );
        assert!(
            self.region.contains(ptr.as_ptr()),
            "block outside the region"
        );
        if zeroed {
            // SAFETY: the block is ours and holds `size` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), size) };
            assert!(
                bytes.iter().all(|&byte| byte == 0),
                "a zeroed block of {size} bytes has data"
            );
        }
        self.stamp = self.stamp.wrapping_add(1);
        self.track(ptr, size);
        // SAFETY: the block is ours and holds `size` bytes.
        unsafe { ptr.as_ptr().write_bytes(self.stamp, size) };
        self.live.push(Live {
            ptr,
            layout,
            stamp: self.stamp,
        });
        true
    }

    /// Frees a live block, chosen by `victim` (wrapping), through heap `heap`. Returns false if
    /// nothing is live.
    pub(crate) fn free(&mut self, heap: usize, victim: usize) -> bool {
        if self.live.is_empty() {
            return false;
        }
        let block = self.live.swap_remove(victim % self.live.len());
        Self::verify(&block, block.layout.size());
        self.spans.remove(&block.ptr.as_ptr().addr());
        // SAFETY: the block is live, from this region, with this layout, and is dropped from the
        // live set so it cannot be freed twice.
        unsafe { self.heaps[heap % self.heaps.len()].dealloc(block.ptr, block.layout) };
        true
    }

    /// As [`free`](Self::free), but without the layout, as C's `free` does.
    pub(crate) fn free_unsized(&mut self, heap: usize, victim: usize) -> bool {
        if self.live.is_empty() {
            return false;
        }
        let block = self.live.swap_remove(victim % self.live.len());
        Self::verify(&block, block.layout.size());
        self.spans.remove(&block.ptr.as_ptr().addr());
        // SAFETY: as in `free`.
        unsafe { self.heaps[heap % self.heaps.len()].free_unsized(block.ptr) };
        true
    }

    /// Reallocates a live block to `new_size` through heap `heap`. Returns false if nothing is
    /// live.
    pub(crate) fn realloc(&mut self, heap: usize, victim: usize, new_size: usize) -> bool {
        if self.live.is_empty() {
            return false;
        }
        let index = victim % self.live.len();
        let (ptr, old, stamp) = {
            let block = &self.live[index];
            (block.ptr, block.layout, block.stamp)
        };
        Self::verify(&self.live[index], old.size());
        let heap = heap % self.heaps.len();
        // SAFETY: the block is live with layout `old`, and the new size is non-zero.
        let Some(new) = (unsafe { self.heaps[heap].realloc(ptr, old, new_size) }) else {
            // A refused realloc must leave the block intact.
            Self::verify(&self.live[index], old.size());
            return false;
        };
        let kept = old.size().min(new_size);
        // SAFETY: the new block holds at least `kept` bytes.
        let prefix = unsafe { core::slice::from_raw_parts(new.as_ptr(), kept) };
        assert!(all_equal(prefix, stamp), "realloc lost the old contents");
        assert_eq!(
            new.as_ptr().addr() % old.align(),
            0,
            "realloc broke alignment"
        );
        self.spans.remove(&ptr.as_ptr().addr());
        self.track(new, new_size);
        // SAFETY: the new block holds `new_size` bytes and is ours.
        unsafe { new.as_ptr().write_bytes(stamp, new_size) };
        let layout = Layout::from_size_align(new_size, old.align()).expect("valid layout");
        self.live[index] = Live {
            ptr: new,
            layout,
            stamp,
        };
        true
    }

    /// Checks the structural invariants of every heap, that no block is held in two places at
    /// once or is held anywhere while it is live, and that the region's count of the chunks that
    /// may hold pages agrees with its bitmap.
    pub(crate) fn validate(&self) {
        self.region.check_resident();
        let mut seen: std::collections::BTreeSet<usize> = self
            .live
            .iter()
            .map(|block| block.ptr.as_ptr().addr())
            .collect();
        for heap in &self.heaps {
            heap.validate_into(&mut seen);
        }
        // Huge blocks are runs of chunks and not blocks of a slab.
        for block in &self.live {
            if !crate::mailloc::size_class::is_small(block.layout) {
                seen.remove(&block.ptr.as_ptr().addr());
            }
        }
        for &addr in &seen {
            let block = NonNull::new(self.region.chunk_ptr(0).with_addr(addr)).expect("a block");
            // SAFETY: the harness drives every heap from this thread, and none is in use now.
            let free = unsafe { self.region.is_free_block(block) };
            assert!(
                !free,
                "a block that is live or held is also free in its slab"
            );
        }
    }

    /// Releases heap number `heap` (wrapping) and claims a slot again, which is the same one. The
    /// new handle inherits the slabs and hot lists that the old one left behind.
    pub(crate) fn recycle(&mut self, heap: usize) {
        let slot = heap % self.heaps.len();
        drop(self.heaps.remove(slot));
        self.heaps
            .insert(slot, self.region.heap().expect("the released slot is free"));
    }

    /// Flushes heap number `heap` (wrapping).
    pub(crate) fn flush(&self, heap: usize) {
        self.heaps[heap % self.heaps.len()].flush();
    }

    /// Frees everything, flushes every heap and checks that the region is whole again, which proves
    /// that nothing leaked and that all free memory coalesced.
    pub(crate) fn finish(mut self) {
        self.validate();
        let mut round = 0;
        while self.free(round, 0) {
            round += 1;
        }
        self.validate();
        // The first round sends what each heap holds for the others, and the next ones let every
        // owner take it in and send back the messages it was carried in.
        for _ in 0..3 {
            for heap in &self.heaps {
                heap.flush();
            }
        }
        self.validate();
        let stats = self.region.stats();
        assert_eq!(
            stats.free, stats.capacity,
            "memory leaked or failed to coalesce"
        );
    }

    /// Records a new block, checking it overlaps no neighbour.
    fn track(&mut self, ptr: NonNull<u8>, size: usize) {
        let (start, end) = (ptr.as_ptr().addr(), ptr.as_ptr().addr() + size.max(1));
        if let Some((_, &previous_end)) = self.spans.range(..=start).next_back() {
            assert!(
                previous_end <= start,
                "block at {start:#x} overlaps the one before it"
            );
        }
        if let Some((&next_start, _)) = self.spans.range(start..).next() {
            assert!(
                next_start >= end,
                "block at {start:#x} overlaps the one after it"
            );
        }
        self.spans.insert(start, end);
    }

    fn verify(block: &Live, len: usize) {
        // SAFETY: the block is live and holds at least `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(block.ptr.as_ptr(), len) };
        assert!(
            all_equal(bytes, block.stamp),
            "block contents were overwritten"
        );
    }
}

/// Whether every byte of `bytes` equals `value`.
///
/// Miri interprets every step, so a byte-by-byte scan of a multi-megabyte block would take minutes.
/// Under Miri this checks both ends and a stride through the middle instead. Two overlapping blocks
/// carry different stamps at their edges, so overlap is still caught.
fn all_equal(bytes: &[u8], value: u8) -> bool {
    if !cfg!(miri) {
        return bytes.iter().all(|&byte| byte == value);
    }
    let edge = bytes.len().min(64);
    bytes[..edge]
        .iter()
        .chain(&bytes[bytes.len() - edge..])
        .chain(bytes.iter().step_by(4099))
        .all(|&byte| byte == value)
}

/// Picks a request size, weighted towards small blocks but reaching every size class, slab size
/// and huge allocations.
#[cfg(test)]
const fn random_size(rng: &mut Rng) -> usize {
    match rng.below(10) {
        0..=5 => rng.between(1, 256),
        6..=7 => rng.between(1, 8 << 10),
        8 => rng.between(1, 600 << 10),
        _ => rng.between(1, 6 << 20),
    }
}

/// Runs `steps` random operations from `seed` over three heaps of `region`, then checks the
/// region is whole again.
#[cfg(test)]
pub(crate) fn random_traffic(region: &Region<'_>, seed: u64, steps: usize) {
    let mut rng = Rng::new(seed);
    let mut harness = Harness::new(region, 3);
    for step in 0..steps {
        let heap = rng.below(3);
        match rng.below(23) {
            0..=9 => {
                let widest = if rng.below(8) == 0 {
                    crate::mailloc::MAX_ALIGN.ilog2() as usize + 2
                } else {
                    5
                };
                let align = 1 << rng.below(widest);
                if rng.below(4) == 0 {
                    harness.alloc_zeroed(heap, random_size(&mut rng), align);
                } else {
                    harness.alloc(heap, random_size(&mut rng), align);
                }
            }
            10..=16 => {
                harness.free(heap, rng.below(1 << 20));
            }
            17..=18 => {
                harness.realloc(heap, rng.below(1 << 20), random_size(&mut rng));
            }
            19..=20 => {
                harness.free_unsized(heap, rng.below(1 << 20));
            }
            21 => harness.flush(heap),
            _ => harness.recycle(heap),
        }
        // The check walks every list, which Miri does slowly, so it samples there.
        if step % if cfg!(miri) { 32 } else { 8 } == 0 {
            harness.validate();
        }
    }
    harness.finish();
}

/// Interprets `data` as a sequence of allocator operations and checks them with a `Harness`.
///
/// This is the body of the fuzz target. Every byte string is a valid program, so a fuzzer can
/// mutate it freely. An operation cut short by the end of the input is dropped.
///
/// The region commits its memory in steps against a `Recorder`. An operation whose byte has
/// its four high bits set first tells the record how many more bitmap words may be committed,
/// from none to three, before it refuses, so that requests also fail for want of memory that
/// the system will not give.
pub fn run_ops(data: &[u8]) {
    let test = TestRegion::new(160, 4);
    let region = test.region();
    let mut harness = Harness::new(&region, 3);
    let _ = interpret(
        &mut harness,
        test.recorder(),
        &mut data.iter().map(|&byte| usize::from(byte)),
    );
    // Everything can be freed without new memory, and the check that follows needs none.
    harness.finish();
}

/// Runs operations read from `bytes` until they run out.
fn interpret(
    harness: &mut Harness<'_>,
    recorder: &Recorder,
    bytes: &mut impl Iterator<Item = usize>,
) -> Option<()> {
    for step in 0_usize.. {
        let (op, heap) = (bytes.next()?, bytes.next()?);
        if op >> 4 == 0xf {
            recorder.limit(heap >> 6);
        }
        if step % 4 == 0 {
            harness.validate();
        }
        match op % 16 {
            0..=7 => {
                let limit = [256, 4 << 10, 600 << 10, 6 << 20][bytes.next()? % 4];
                let size = (bytes.next()? | bytes.next()? << 8 | bytes.next()? << 16) % limit + 1;
                let align = 1 << (bytes.next()? % 24);
                if op % 16 < 6 {
                    harness.alloc(heap, size, align);
                } else {
                    harness.alloc_zeroed(heap, size, align);
                }
            }
            8..=10 => {
                harness.free(heap, bytes.next()? | bytes.next()? << 8);
            }
            11 => {
                harness.free_unsized(heap, bytes.next()? | bytes.next()? << 8);
            }
            12..=13 => {
                let size =
                    (bytes.next()? | bytes.next()? << 8 | bytes.next()? << 16) % (1 << 20) + 1;
                harness.realloc(heap, bytes.next()? | bytes.next()? << 8, size);
            }
            14 => harness.flush(heap),
            _ => harness.recycle(heap),
        }
    }
    None
}

/// A plain reference implementation of the chunk allocator's contract, checked against the real
/// one after every operation.
///
/// It records which chunks are taken and asserts that every run the allocator hands out is free,
/// aligned and in bounds, that every refusal is justified, and that the free count agrees.
#[derive(Debug)]
pub(crate) struct ChunkModel {
    bitmap: Bitmap,
    /// How many chunks are tracked.
    len: usize,
    taken: Vec<bool>,
    live: Vec<(usize, usize)>,
    /// Whether the chunk has ever been handed out, which is what makes it worth purging.
    touched: Vec<bool>,
    /// Whether a purge pass has given the chunk's pages back and nobody has claimed it since.
    purged: Vec<bool>,
    /// The clock of the model, in milliseconds, advanced by the purge passes.
    now: u64,
    /// The latest time that a chunk of each 64-chunk word was freed.
    stamps: Vec<u64>,
    /// How many chunks the purge takes together.
    granule: usize,
}

impl ChunkModel {
    /// A model of `len` free chunks that are purged `granule` at a time.
    pub(crate) fn with_granule(len: usize, granule: usize) -> Self {
        Self {
            bitmap: Bitmap::with_granule(len, granule),
            len,
            taken: std::vec![false; len],
            live: Vec::new(),
            touched: std::vec![false; len],
            purged: std::vec![false; len],
            now: 0,
            stamps: std::vec![0; len.div_ceil(64)],
            granule,
        }
    }

    /// How many runs are live.
    #[cfg(all(test, not(feature = "loom")))]
    pub(crate) const fn live(&self) -> usize {
        self.live.len()
    }

    /// Lets `words` more bitmap words be committed before commits are refused.
    pub(crate) fn limit(&self, words: usize) {
        self.bitmap.recorder().limit(words);
    }

    /// Allocates a run and checks the result. Returns whether it succeeded.
    pub(crate) fn alloc(&mut self, n: usize, align: usize, hint: usize) -> bool {
        let refusals = self.bitmap.recorder().refusals();
        let found = self.bitmap.chunks().alloc(n, align, hint);
        let refused = self.bitmap.recorder().refusals() > refusals;
        let succeeded = found.is_some();
        match found {
            Some(first) => {
                assert_eq!(first % align, 0, "run is not aligned");
                assert!(first + n <= self.taken.len(), "run is out of bounds");
                assert!(
                    (first / WORD..=(first + n - 1) / WORD)
                        .all(|w| self.bitmap.recorder().is_committed(w)),
                    "a run was handed out before its memory was committed"
                );
                assert!(
                    self.taken[first..first + n].iter().all(|taken| !taken),
                    "runs overlap"
                );
                self.taken[first..first + n].fill(true);
                self.touched[first..first + n].fill(true);
                self.live.push((first, n));
                // Every purged chunk of the run must be reported, once.
                let mut reported = Vec::new();
                self.bitmap
                    .chunks()
                    .take_purged(first, n, |run| reported.extend(run));
                let expected: Vec<usize> = (first..first + n)
                    .filter(|&chunk| self.purged[chunk])
                    .collect();
                assert_eq!(
                    reported, expected,
                    "the purged chunks of the run were misreported"
                );
                self.purged[first..first + n].fill(false);
            }
            // A request only fails if nothing fits, or if the commit of new memory was refused
            // and nothing fits in the memory that is committed.
            None => assert!(
                !self.has_room(n, align, refused),
                "refused {n} chunks although they fit"
            ),
        }
        self.check();
        succeeded
    }

    /// Frees a live run chosen by `victim` (wrapping). Returns false if nothing is live.
    pub(crate) fn free(&mut self, victim: usize) -> bool {
        if self.live.is_empty() {
            return false;
        }
        let (first, n) = self.live.swap_remove(victim % self.live.len());
        self.now += 1;
        self.bitmap.chunks().free_at(first, n, self.now);
        self.taken[first..first + n].fill(false);
        for word in first / 64..=(first + n - 1) / 64 {
            self.stamps[word] = self.now;
        }
        self.check();
        true
    }

    /// Runs one purge pass after advancing the clock by `elapsed` milliseconds, and checks that it
    /// takes exactly the wholly free granules that hold a dirty chunk in words that have been quiet
    /// for the delay, and never a chunk that is in use. Returns how many chunks it took.
    pub(crate) fn purge(&mut self, elapsed: u64) -> usize {
        const DELAY: u64 = 5;
        self.now += elapsed;
        let mut visited = Vec::new();
        let pending = self.bitmap.chunks().purge_pass(self.now, DELAY, |run| {
            visited.extend(run);
            true
        });
        let len = self.taken.len();
        let groups: Vec<_> = (0..len)
            .step_by(self.granule)
            .map(|start| start..(start + self.granule).min(len))
            .filter(|group| {
                group.clone().all(|chunk| !self.taken[chunk])
                    && group
                        .clone()
                        .any(|chunk| self.touched[chunk] && !self.purged[chunk])
            })
            .collect();
        let mut expected = 0;
        let mut waiting = false;
        let mut taken = std::vec![false; len];
        for group in groups {
            if self.now.saturating_sub(self.stamps[group.start / 64]) >= DELAY {
                for chunk in group {
                    taken[chunk] = true;
                    self.purged[chunk] = true;
                    expected += 1;
                }
            } else {
                waiting = true;
            }
        }
        for (chunk, &purge) in taken.iter().enumerate() {
            assert_eq!(
                visited.contains(&chunk),
                purge,
                "chunk {chunk} was purged at the wrong time"
            );
        }
        assert_eq!(
            pending, waiting,
            "the pass misreports whether chunks are still waiting"
        );
        self.check();
        expected
    }

    /// Whether a run of `n` chunks could be placed, in committed memory alone if `committed`.
    /// Runs of up to 64 chunks stay inside one bitmap word and longer runs start on a word
    /// boundary.
    fn has_room(&self, n: usize, align: usize, committed: bool) -> bool {
        let step = if n > 64 { 64 } else { align };
        let record = self.bitmap.recorder();
        (0..(self.len + 1).saturating_sub(n))
            .step_by(step)
            .filter(|start| n > 64 || start / 64 == (start + n - 1) / 64)
            .filter(|&start| {
                !committed || (start / 64..=(start + n - 1) / 64).all(|w| record.is_committed(w))
            })
            .any(|start| self.taken[start..start + n].iter().all(|taken| !taken))
    }

    fn check(&self) {
        let free = self.taken.iter().filter(|taken| !**taken).count();
        assert_eq!(
            self.bitmap.chunks().free_chunks(),
            free,
            "free count disagrees with the model"
        );
    }
}

/// Interprets `data` as a sequence of chunk allocator operations and checks them with a
/// a `ChunkModel`. This is the body of the chunk fuzz target.
pub fn run_chunk_ops(data: &[u8]) {
    let mut bytes = data.iter().map(|&byte| usize::from(byte));
    let Some(len) = bytes.next() else { return };
    // The top bit of the first byte selects huge page granules of 32 chunks.
    let granule = if len & 0x80 != 0 { 32 } else { 1 };
    let mut model = ChunkModel::with_granule(1 + len % 400, granule);
    let _ = interpret_chunks(&mut model, &mut bytes);
}

/// Runs chunk operations read from `bytes` until they run out. The eight highest values of an
/// operation's byte say instead how many more bitmap words may be committed before the commit of
/// new memory is refused.
fn interpret_chunks(model: &mut ChunkModel, bytes: &mut impl Iterator<Item = usize>) -> Option<()> {
    loop {
        let op = bytes.next()?;
        if op >= 0xf8 {
            model.limit(op & 7);
            continue;
        }
        let op = op % 7;
        if op == 6 {
            let elapsed = bytes.next()? % 12;
            model.purge(elapsed as u64);
        } else if op < 4 {
            let n = match bytes.next()? % 4 {
                0 => 1,
                1 => 1 + bytes.next()? % 20,
                2 => 64,
                _ => 1 + bytes.next()? % 200,
            };
            model.alloc(n, 1 << (bytes.next()? % 7), bytes.next()? % 8);
        } else {
            model.free(bytes.next()?);
        }
    }
}
