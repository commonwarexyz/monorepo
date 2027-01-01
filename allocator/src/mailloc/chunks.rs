//! A lock-free allocator for runs of contiguous 64 KiB chunks.
//!
//! The region the allocator manages is divided into chunks, and every chunk is one bit in a bitmap.
//! A one means the chunk is allocated and a zero means it is free. Allocating a run finds zero bits
//! and turns them into ones with a single compare-and-swap. Freeing is a single atomic clear. There
//! are no free lists, no headers and no per-chunk metadata, so nothing here can be corrupted by a
//! stale pointer, and neighbouring free chunks are coalesced simply by being neighbours.
//!
//! ```text
//!             chunks 0 to 63       chunks 64 to 127     chunks 128 to 191
//!           +--------------------+--------------------+--------------------+
//!   bitmap  | 1110010000 ... 00  | 0000000011 ... 00  | 0000000000 ... 00  | ...
//!           +--------------------+--------------------+--------------------+
//!             word 0               word 1               word 2
//! ```
//!
//! Bits past the last chunk are never handed out.
//!
//! # How requests are served
//!
//! A run of up to 64 chunks fits in one word, so claiming it takes one compare-and-swap. A swap
//! only fails because another thread's swap succeeded, which makes this path lock-free. A run may
//! be required to start at a multiple of an alignment. That is how slabs of 8 chunks stay aligned
//! to their own size.
//!
//! A run of more than 64 chunks spans several words, and no single atomic covers that. The
//! allocator claims the words in order and rolls back if it loses a race. This path is
//! obstruction-free instead of lock-free, which is acceptable because it only serves huge
//! allocations.
//!
//! Freeing is one `fetch_and` for each word the run touches.
//!
//! # Where runs are placed
//!
//! Single chunks come from the low end of the region, starting at a hint so that threads spread
//! over different words. Longer runs come from the high end. Keeping the two apart stops long-lived
//! small slabs from scattering through the address space and breaking up the room that large runs
//! need.
//!
//! ```text
//!   low addresses                                                      high addresses
//!   +-----------------------------------------------------------------------------+
//!   | ## # #### ................... free ................... ######## ############## |
//!   +-----------------------------------------------------------------------------+
//!     single chunks grow up -->                        <-- runs of 8, 64, ... grow down
//! ```
//!
//! # Giving memory back
//!
//! Next to the bitmap of used chunks are a bitmap of chunks that were freed since their pages were
//! last given back, a bitmap of chunks whose pages are gone, and a timestamp for every word. A
//! purge pass claims the dirty, free chunks of every word that has been quiet for the delay,
//! through the same compare-and-swap that allocation uses, so it can never take a chunk in use. The
//! caller returns the pages to the OS, and the next claim of a purged chunk learns that it must
//! prepare them for use again.
//!
//! A pass does not walk the bitmap to find those words. A summary has one bit for every bitmap
//! word, set when a chunk of the word is freed, and above it a second level has one bit for every
//! word of the first. A pass visits only the words whose bits are set, so it costs what there is
//! to give back and not what the region could hold. mimalloc summarizes the bitmaps of its arenas
//! the same way.
//!
//! ```text
//!   level 2   | 0 1 0 0 ... |             one bit per word of level 1
//!                 |
//!   level 1   | 0 0 1 0 ... 1 0 |         one bit per bitmap word
//!                   |       |
//!   bitmap    ... word 130  word 190 ...  the words with chunks to give back
//! ```
//!
//! The summary must never lose a word that has a dirty, free chunk. A free sets the bits of its
//! word after it has cleared the used bits, always, without looking at them first. A pass takes a
//! bit before it reads the word that the bit stands for, and sets it again if it leaves anything
//! behind: chunks that are still too young, chunks whose pages the kernel kept, and words it had
//! no time for. Both sides change the same atomic, so one of them sees the other. If the free
//! comes second, its bits stay set for the next pass. If the pass's take comes second, it is an
//! acquire of the free's release, so the pass reads the word as the free left it.
//!
//! Pages are given back in granules of a fixed number of chunks. In memory backed by transparent
//! huge pages a granule is one 2 MiB page, 32 chunks, and a pass only takes a granule whose every
//! chunk is free. Returning part of a huge page would split it into small pages, which costs the
//! TLB reach that huge pages exist for. This is the rule Temeraire follows in TCMalloc. The
//! bitmap can be split into parts of which only every second one is purged in granules, for the
//! zones of a region.
//!
//! # Placement within a word
//!
//! A word of 64 chunks covers two huge pages. When a run fits in either half, it goes to the half
//! that is already fuller, so that allocations pack into partly used huge pages and leave empty
//! ones empty, where a purge can take them whole.
//!
//! # Memory ordering
//!
//! Claims use `Acquire` and frees use `Release`. A block is usually written by one thread, freed,
//! and then reused by another. The release on the free and the acquire on the next claim make the
//! first thread's writes visible to the second.

use crate::mailloc::{
    frontier::{Backing, End, Extent, Frontier},
    sync::{AtomicU64, Ordering},
};
use core::{marker::PhantomData, mem, ops::Range};

/// log2 of the chunk size.
pub(crate) const CHUNK_SHIFT: usize = 16;

/// The granule of address space the allocator hands out, which is 64 KiB.
pub(crate) const CHUNK_SIZE: usize = 1 << CHUNK_SHIFT;

/// Chunks per bitmap word.
pub(crate) const WORD: usize = 64;

/// How many words of the control storage come before the frontier's marks. The first is the hold
/// count and the second the cursor, and the rest keep what follows off the line that a pass
/// writes for every word it holds.
const CONTROL_HEADER: usize = 128 / mem::size_of::<AtomicU64>();

/// How a bitmap is split and purged.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shape {
    /// The number of chunks tracked.
    pub(crate) len: usize,
    /// Into how many parts the bitmap words are split, as [`Region::home`] splits them. Each
    /// part commits its memory from both of its ends.
    ///
    /// [`Region::home`]: crate::mailloc::region::Region::home
    pub(crate) parts: usize,
    /// How many chunks are purged together, a power of two of at most 64.
    pub(crate) granule: usize,
    /// If set, only the odd parts are purged in granules, and only after this many times the
    /// purge delay. The others go a chunk at a time.
    pub(crate) zoned: Option<u64>,
}

impl Shape {
    /// `len` chunks in one part, purged a chunk at a time.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) const fn plain(len: usize) -> Self {
        Self {
            len,
            parts: 1,
            granule: 1,
            zoned: None,
        }
    }
}

/// The bitmaps of chunks. See the [module documentation](self).
#[derive(Debug)]
pub(crate) struct Chunks<'a> {
    /// Four arrays of one word for every 64 chunks, one after the other. They are reached
    /// through a pointer and not as slices, because on Linux the words of chunks that were never
    /// needed are not accessible. See [`Chunks::word`].
    ///
    /// 1. One bit per chunk, set while the chunk is allocated.
    /// 2. Set for chunks that have been freed since they were last purged, so their pages may
    ///    still be resident, and for chunks that a prefaulted pin backed. Other chunks that were
    ///    never used are not set, because they hold no pages.
    /// 3. Set for chunks whose pages have been given back to the operating system.
    /// 4. For each word, the latest time that one of its chunks was freed, in milliseconds.
    bitmap: *const AtomicU64,
    /// Which bitmap words are committed. A word that is not has no chunk in use and is never
    /// read.
    pub(crate) frontier: Frontier<'a>,
    /// One bit per bitmap word, set while the word may hold a dirty chunk that is free. See the
    /// [module documentation](self).
    summary: &'a [AtomicU64],
    /// One bit per word of `summary`, set while the word may have a bit set.
    top: &'a [AtomicU64],
    /// How many times a purge pass has started or stopped holding the chunks of a word, which
    /// look allocated to everyone else meanwhile. It is odd while a pass holds some.
    holds: &'a AtomicU64,
    /// The bitmap word at which the next purge pass starts, so that a pass that ran out of time
    /// is followed by one that goes on after the word it stopped at.
    cursor: &'a AtomicU64,
    shape: Shape,
    _bitmap: PhantomData<&'a [AtomicU64]>,
}

// SAFETY: the pointers are the addresses of atomics, in storage that outlives the chunks.
unsafe impl Send for Chunks<'_> {}
// SAFETY: as above.
unsafe impl Sync for Chunks<'_> {}

const USED: usize = 0;
const DIRTY: usize = 1;
const PURGED: usize = 2;
const STAMPS: usize = 3;

/// Whether a commit has been refused in the current allocation search.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Refused {
    /// No commit has been refused yet.
    None,
    /// A commit was refused without having refused the final bitmap word itself.
    Other,
    /// A commit of the final bitmap word itself was refused.
    Last,
}

impl Refused {
    const fn any(self) -> bool {
        !matches!(self, Self::None)
    }
}

impl<'a> Chunks<'a> {
    /// The number of bitmap words needed to track `chunks` chunks.
    pub(crate) const fn words_for(chunks: usize) -> usize {
        chunks.div_ceil(WORD)
    }

    /// The number of words of storage needed to track `chunks` chunks, for all four arrays.
    pub(crate) const fn storage_words(chunks: usize) -> usize {
        4 * Self::words_for(chunks)
    }

    /// The number of words of control storage needed to track `chunks` chunks in `parts` parts:
    /// the state of the purge pass, the marks of the frontier and both levels of the summary.
    pub(crate) const fn control_words(chunks: usize, parts: usize) -> usize {
        let summary = Self::words_for(chunks).div_ceil(WORD);
        CONTROL_HEADER
            + Frontier::mark_words(parts).next_multiple_of(CONTROL_HEADER)
            + summary
            + summary.div_ceil(WORD)
    }

    /// Wraps zeroed bitmap storage and control storage that track chunks of the given shape.
    ///
    /// # Safety
    ///
    /// `bitmap` must point to [`Chunks::storage_words`] words for `shape.len` chunks that live as
    /// long as `'a` and are used through these chunks alone. Unless the backing is
    /// [`Backing::Ready`], only the words that the backing has committed need to be accessible,
    /// and those must read as zeros when they first are.
    ///
    /// # Panics
    ///
    /// Panics if `control` is shorter than [`Chunks::control_words`] for the shape, the granule is
    /// not a power of two of at most 64, or there are more parts than bitmap words.
    pub(crate) unsafe fn new(
        bitmap: *const AtomicU64,
        control: &'a [AtomicU64],
        shape: Shape,
        backing: Backing,
    ) -> Self {
        assert!(
            shape.granule.is_power_of_two() && shape.granule <= WORD,
            "bad purge granule {}",
            shape.granule
        );
        assert!(
            control.len() >= Self::control_words(shape.len, shape.parts),
            "control storage too short for {} chunks",
            shape.len
        );
        let words = Self::words_for(shape.len);
        let (header, rest) = control.split_at(CONTROL_HEADER);
        let (marks, rest) =
            rest.split_at(Frontier::mark_words(shape.parts).next_multiple_of(CONTROL_HEADER));
        let (summary, rest) = rest.split_at(words.div_ceil(WORD));
        Self {
            bitmap,
            frontier: Frontier::new(marks, words, shape.parts, backing),
            summary,
            top: &rest[..summary.len().div_ceil(WORD)],
            holds: &header[0],
            cursor: &header[1],
            shape,
            _bitmap: PhantomData,
        }
    }

    /// Word `w` of one of the four arrays of the bitmap.
    ///
    /// The caller must know that the word is committed, which is so when the frontier covers it,
    /// when the caller holds a chunk of the word, or when the summary names it, since only words
    /// with a chunk that was once in use are ever named. Tests check every call against a record
    /// of what was committed.
    #[inline(always)]
    fn word(&self, array: usize, w: usize) -> &AtomicU64 {
        debug_assert!(array < 4 && w < Self::words_for(self.shape.len));
        #[cfg(any(test, feature = "fuzz"))]
        self.frontier.check(w);
        // SAFETY: the index is inside the array, and the word is committed, as the caller knows.
        unsafe { &*self.bitmap.add(array * Self::words_for(self.shape.len) + w) }
    }

    /// The word of the bitmap of chunks in use that holds chunk `64 * w`.
    #[inline(always)]
    fn used(&self, w: usize) -> &AtomicU64 {
        self.word(USED, w)
    }

    /// Whether word `w` lies in a part that is purged in granules.
    const fn is_coarse(&self, w: usize) -> bool {
        self.shape.zoned.is_none() || self.frontier.part_of(w) % 2 == 1
    }

    /// How many chunks of word `w` are purged together.
    const fn granule_of(&self, w: usize) -> usize {
        if self.is_coarse(w) {
            self.shape.granule
        } else {
            1
        }
    }

    /// How long the chunks of word `w` wait before a purge, for a purge delay of `delay`.
    const fn delay_of(&self, w: usize, delay: u64) -> u64 {
        match self.shape.zoned {
            Some(wait) if self.is_coarse(w) => delay * wait,
            _ => delay,
        }
    }

    /// Panics if chunk `index`, which is about to be used, was never committed according to the
    /// record of a test.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn check(&self, index: usize) {
        self.frontier.check(index / WORD);
    }

    /// The bitmap storage: its four arrays of [`Chunks::words_for`] words, one after the other.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const fn storage(&self) -> *const AtomicU64 {
        self.bitmap
    }

    /// The number of chunks tracked.
    pub(crate) const fn len(&self) -> usize {
        self.shape.len
    }

    /// Whether the record of a test lets `slots` heap slots be committed with their bin slots,
    /// or None if the operating system is to be asked.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn recorded_slots(&self, slots: usize) -> Option<bool> {
        self.frontier.recorded_slots(slots)
    }

    /// Runs `commit`, which commits memory of the region other than chunks, in a turn of the
    /// kind that a commit of chunks takes, unless `committed` says there is nothing left to do.
    /// See [`Frontier::alone`].
    pub(crate) fn alone(
        &self,
        committed: impl Fn() -> bool,
        commit: impl FnOnce() -> bool,
    ) -> bool {
        self.frontier.alone(committed, commit)
    }

    /// Whether the memory of chunk `index` and of everything that describes it is committed.
    /// Every chunk that is in use is.
    #[cfg(not(feature = "loom"))]
    pub(crate) fn is_committed(&self, index: usize) -> bool {
        let w = index / WORD;
        self.frontier.extent_at(w).covers(w)
    }

    /// How many chunks have their memory committed.
    pub(crate) fn committed(&self) -> usize {
        let (committed, last) = self.frontier.committed();
        // The last word may stand for fewer chunks than its bits.
        let short = Self::words_for(self.shape.len) * WORD - self.shape.len;
        committed * WORD - if last { short } else { 0 }
    }

    /// Commits up to `words` bitmap words at the low end and at the high end of every part for
    /// which `include` returns true, clamped to half of each part so the two ends never overlap.
    /// Words that the operating system refuses stay as they are, for the claim that needs them to
    /// commit. Each end whose words are committed is handed to `committed`.
    pub(crate) fn commit_ends(
        &self,
        words: usize,
        mut include: impl FnMut(usize) -> bool,
        mut committed: impl FnMut(Range<usize>),
    ) {
        if words == 0 {
            return;
        }
        for part in 0..self.shape.parts {
            if !include(part) {
                continue;
            }
            let Range { start, end } = self.frontier.bounds(part);
            let take = words.min((end - start) / 2);
            if take == 0 {
                continue;
            }
            for (share, prefer) in [
                (start..start + take, End::Low),
                (end - take..end, End::High),
            ] {
                if self.frontier.ensure(share.clone(), prefer) {
                    committed(share);
                }
            }
        }
    }

    /// Marks every valid chunk in `words` as dirty and announces the words in the summary, before
    /// the region is published, returning how many chunks were marked.
    pub(crate) fn mark_dirty(&self, words: Range<usize>) -> usize {
        if words.is_empty() {
            return 0;
        }
        let mut marked = 0;
        for w in words.clone() {
            let valid = self.valid_mask(w);
            self.word(DIRTY, w).fetch_or(valid, Ordering::Relaxed);
            marked += valid.count_ones() as usize;
        }
        self.announce(words);
        marked
    }

    /// The number of chunks currently free. This walks the whole bitmap, which only tests afford.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn free_chunks(&self) -> usize {
        let allocated: usize = (0..Self::words_for(self.shape.len))
            .filter(|&w| self.frontier.extent_at(w).covers(w))
            .map(|w| self.used(w).load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        self.shape.len - allocated
    }

    /// The chunks in use, lowest first. This walks the whole bitmap, which only tests afford.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn in_use(&self) -> impl Iterator<Item = usize> + '_ {
        (0..Self::words_for(self.shape.len))
            .filter(|&w| self.frontier.extent_at(w).covers(w))
            .flat_map(move |w| {
                let mut used = self.used(w).load(Ordering::Relaxed);
                core::iter::from_fn(move || {
                    (used != 0).then(|| {
                        let bit = used.trailing_zeros() as usize;
                        used &= used - 1;
                        w * WORD + bit
                    })
                })
            })
    }

    /// The number of chunks that are in use or were freed since their pages were last given
    /// back. This walks the whole bitmap, which only tests afford.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn resident(&self) -> usize {
        (0..Self::words_for(self.shape.len))
            .filter(|&w| self.frontier.extent_at(w).covers(w))
            .map(|w| {
                let used = self.used(w).load(Ordering::Relaxed);
                (used | self.word(DIRTY, w).load(Ordering::Relaxed)).count_ones() as usize
            })
            .sum()
    }

    /// As [`alloc_near`](Self::alloc_near), with the whole bitmap as the home.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn alloc(&self, n: usize, align: usize, hint: usize) -> Option<usize> {
        self.alloc_near(n, align, hint, 0..Self::words_for(self.shape.len))
    }

    /// Claims `n` contiguous chunks and returns the index of the first.
    ///
    /// The run starts at a multiple of `align`, which must be a power of two and at most 64.
    /// `hint` is the bitmap word at which single-chunk searches begin. It looks in the bitmap
    /// words of `home` first and only then in the whole bitmap, which is how a heap keeps to the
    /// memory of its own NUMA node.
    ///
    /// Returns `None` if no run is free anywhere, or if a run is free only in memory that is not
    /// committed and the operating system refused the smallest step that would commit it. A run
    /// of up to 64 chunks counts only within one bitmap word, and a longer one only from the start
    /// of a word. After a refused step, a longer one is looked for in committed memory alone.
    pub(crate) fn alloc_near(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        home: Range<usize>,
    ) -> Option<usize> {
        self.alloc_with(n, align, hint, home, true)
    }

    /// Claims `n` contiguous chunks whose bitmap words all lie in `home`, without falling back
    /// to the rest of the bitmap. `home` must be the full bounds of one frontier part (or empty).
    pub(crate) fn alloc_in_part(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        home: Range<usize>,
    ) -> Option<usize> {
        debug_assert!(
            home.is_empty() || self.frontier.bounds(self.frontier.part_of(home.start)) == home
        );
        self.alloc_with(n, align, hint, home, false)
    }

    fn alloc_with(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        home: Range<usize>,
        fallback: bool,
    ) -> Option<usize> {
        debug_assert!(n > 0 && align.is_power_of_two() && align <= WORD);
        if n > self.shape.len {
            return None;
        }
        let words = Self::words_for(self.shape.len);
        let home = home.start.min(words)..home.end.min(words);
        // Once the system has refused to commit memory, the search goes on in what is committed;
        // only a smaller partial final word may still be tried below.
        let mut refused = Refused::None;
        if !fallback {
            if home.is_empty() {
                return None;
            }
            return self.alloc_in(n, align, hint, home, &mut refused);
        }
        if !home.is_empty()
            && home.len() < words
            && let Some(first) = self.alloc_in(n, align, hint, home, &mut refused)
        {
            return Some(first);
        }
        if let Some(first) = self.alloc_in(n, align, hint, 0..words, &mut refused) {
            return Some(first);
        }
        // A partial final word can cost less to commit than a full 64-chunk word. If a full-word
        // commit was refused elsewhere (and the partial tail itself was not already refused), try
        // the partial tail once without speculative multi-word growth when the run fits in it. If
        // another thread committed `last` in the meantime, claim from it without committing again.
        if refused.any() && words > 1 && n <= WORD && !self.shape.len.is_multiple_of(WORD) {
            let last = words - 1;
            if run_starts(self.valid_mask(last), n, align) != 0
                && (self.frontier.extent_at(last).covers(last)
                    || (refused == Refused::Other
                        && self.frontier.ensure_least(last..last + 1, End::High)))
            {
                return self.claim(last, n, align, n >= 2);
            }
        }
        None
    }

    /// Claims a run whose words all lie in `words`, as [`alloc_near`](Self::alloc_near) places
    /// them.
    fn alloc_in(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        words: Range<usize>,
        refused: &mut Refused,
    ) -> Option<usize> {
        match n {
            1 => {
                let start = hint.wrapping_sub(words.start) % words.len();
                let start = if words.contains(&hint) || words.start == 0 {
                    words.start + start
                } else {
                    words.start
                };
                if let Some(first) = self.scan(start..words.end, false, 1, align, refused) {
                    return Some(first);
                }
                self.scan(words.start..start, false, 1, align, refused)
            }
            2..=WORD => self.scan(words, true, n, align, refused),
            _ => self.claim_span(n, words, refused),
        }
    }

    /// Claims a run of `n <= 64` chunks in the first of the bitmap words in `words` that has
    /// one, looking from the highest word down if `down` and from the lowest up otherwise.
    ///
    /// A word that is not committed has no chunk in use, so it is not read. Its memory is
    /// committed first, and then it is claimed like any other word, with the compare-and-swap
    /// that decides who owns a chunk. Once `refused` is set, such words are passed over.
    ///
    /// A search from the top reads every full word above the first one with room, so the cost
    /// of placing a run grows with the runs that are live above it. Searching the committed
    /// words from the mark instead finds room at once in a heap that only grows, but it hands
    /// out the memory that the last step committed before the holes that frees left higher up,
    /// which trades the reads for page faults and resident memory: a heap of 2 GiB that
    /// replaces its blocks at random ran 5% slower that way.
    fn scan(
        &self,
        words: Range<usize>,
        down: bool,
        n: usize,
        align: usize,
        refused: &mut Refused,
    ) -> Option<usize> {
        let mut rest = words;
        while !rest.is_empty() {
            let w = if down { rest.end - 1 } else { rest.start };
            let extent = self.frontier.extent_at(w);
            if extent.covers(w) {
                // The committed words from `w` on, up to the mark or the end of the part.
                let (found, left) = if down {
                    let from = if w >= extent.high {
                        extent.high
                    } else {
                        extent.start
                    };
                    let from = from.max(rest.start);
                    let found = (from..rest.end)
                        .rev()
                        .find_map(|w| self.claim(w, n, align, true));
                    (found, rest.start..from)
                } else {
                    let to = if w < extent.low {
                        extent.low
                    } else {
                        extent.end
                    };
                    let to = to.min(rest.end);
                    let found = (rest.start..to).find_map(|w| self.claim(w, n, align, false));
                    (found, to..rest.end)
                };
                if found.is_some() {
                    return found;
                }
                rest = left;
                continue;
            }
            // Every word between the marks is free, so the first one the run fits in will do. Only
            // the last word of the bitmap can be too short for it.
            if !refused.any() && run_starts(self.valid_mask(w), n, align) != 0 {
                let end = if down { End::High } else { End::Low };
                if self.frontier.ensure(w..w + 1, end) {
                    if let Some(first) = self.claim(w, n, align, down) {
                        return Some(first);
                    }
                } else if let Some(first) =
                    self.claim_by_a_mark(&extent, w, n, align, down, refused)
                {
                    return Some(first);
                } else if !refused.any() {
                    let last = Self::words_for(self.shape.len) - 1;
                    *refused = if w == last {
                        Refused::Last
                    } else {
                        Refused::Other
                    };
                }
            }
            rest = match (refused.any(), down) {
                // Nothing else between the marks can be used either.
                (true, true) => rest.start..extent.low.min(w),
                (true, false) => extent.high.max(w + 1)..rest.end,
                // Another thread took the word first, or the run does not fit in it.
                (false, true) => rest.start..w,
                (false, false) => w + 1..rest.end,
            };
        }
        None
    }

    /// Claims a run of `n <= 64` chunks in one of the two words next to the marks of `extent`,
    /// for a search whose step to word `w` was refused. A word between the marks is committed
    /// together with all the words from it to a mark, and a limit that has no room for them may
    /// have room for the one word next to a mark, which is the smallest step there is. If `w` is
    /// such a word, or the step to one is refused too, there is nothing smaller to ask for.
    #[cold]
    fn claim_by_a_mark(
        &self,
        extent: &Extent,
        w: usize,
        n: usize,
        align: usize,
        down: bool,
        refused: &mut Refused,
    ) -> Option<usize> {
        let (low, high) = ((extent.low, End::Low), (extent.high - 1, End::High));
        if w == low.0 || w == high.0 {
            return None;
        }
        let last = Self::words_for(self.shape.len) - 1;
        for (word, end) in if down { [high, low] } else { [low, high] } {
            if run_starts(self.valid_mask(word), n, align) == 0 {
                continue;
            }
            if !self.frontier.ensure(word..word + 1, end) {
                *refused = if word == last {
                    Refused::Last
                } else {
                    Refused::Other
                };
                return None;
            }
            // Another thread may take the word first.
            if let Some(first) = self.claim(word, n, align, down) {
                return Some(first);
            }
        }
        None
    }

    /// Claims exactly the `n` chunks from `first` if every one of them is free and their memory
    /// can be committed, and returns whether it did. A run that spans words is claimed one word
    /// at a time and given back if a later word is taken, so this is obstruction-free like the
    /// claim of a long run.
    pub(crate) fn claim_at(&self, first: usize, n: usize) -> bool {
        debug_assert!(n > 0 && first + n <= self.shape.len);
        let end = first + n;
        // A run with a chunk in use fails before memory is committed for the rest of it, which
        // would stay committed for nothing.
        let mut extent = self.frontier.extent_at(first / WORD);
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            if !self.is_free_in(word, run_mask(take, offset), false, &mut extent) {
                return false;
            }
            chunk += take;
        }
        if !self
            .frontier
            .ensure(first / WORD..(end - 1) / WORD + 1, End::High)
        {
            return false;
        }
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            let used = self.used(word);
            let mut seen = used.load(Ordering::Relaxed);
            loop {
                if seen & mask != 0 {
                    // Give back what this call already claimed.
                    if chunk > first {
                        self.release(first, chunk - first);
                    }
                    return false;
                }
                match used.compare_exchange_weak(
                    seen,
                    seen | mask,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => seen = actual,
                }
            }
            chunk += take;
        }
        true
    }

    /// Clears the bits of chunks that a failed claim took, without marking them dirty or touching
    /// their clock, since nothing was ever stored in them. Some of them may have been dirty
    /// before the claim, and a purge pass that saw them in use has dropped their words from the
    /// summary, so the words are announced again. Whoever makes such a claim for a region then
    /// starts its purge clock, as a free does.
    fn release(&self, first: usize, n: usize) {
        let end = first + n;
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            self.used(word)
                .fetch_and(!run_mask(take, offset), Ordering::Release);
            chunk += take;
        }
        self.announce(first / WORD..(end - 1) / WORD + 1);
    }

    /// Returns `n` chunks starting at `first`, which were freed at time `now` in milliseconds.
    ///
    /// The run must be exactly one previously returned by [`alloc_near`](Self::alloc_near), or a
    /// part of one. The time starts the clock that decides when the chunks are purged.
    pub(crate) fn free_at(&self, first: usize, n: usize, now: u64) {
        debug_assert!(n > 0 && first + n <= self.shape.len);
        let mut chunk = first;
        let end = first + n;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            // These change before the chunks become free, so that a pass that sees the chunks free
            // also sees them dirty. A pass that read the time before it moved may still take the
            // chunks at once, which costs them a page fault and nothing else.
            self.word(DIRTY, word).fetch_or(mask, Ordering::Relaxed);
            self.word(STAMPS, word).fetch_max(now, Ordering::Relaxed);
            let before = self.used(word).fetch_and(!mask, Ordering::Release);
            debug_assert_eq!(before & mask, mask, "freeing chunks that are not allocated");
            chunk += take;
        }
        self.announce(first / WORD..(end - 1) / WORD + 1);
    }

    /// Sets the summary bits of the bitmap words in `words`, whose chunks the caller has freed,
    /// so that the next purge pass visits them.
    ///
    /// Each bit is set whether or not it already is. A pass may be about to clear a bit that is
    /// set, and only a write to the same atomic is ordered against its take. Both levels are
    /// release operations that come after the frees, so that a pass that takes a bit set here
    /// sees the chunks free and dirty.
    fn announce(&self, words: Range<usize>) {
        set_bits(self.summary, words.clone());
        set_bits(self.top, words.start / WORD..(words.end - 1) / WORD + 1);
    }

    /// How many times a purge pass has started or stopped holding chunks. A claim that fails
    /// reads it before and after: the claim was not beaten by a pass if the count is even and
    /// did not change. The caller reads it the second time after an acquire fence, because a
    /// claim that saw chunks held by a pass has only read them with relaxed loads.
    pub(crate) fn holds(&self) -> u64 {
        self.holds.load(Ordering::Acquire)
    }

    /// Returns `n` chunks starting at `first` as [`Chunks::free_at`] does, with the clock at zero.
    #[cfg(test)]
    pub(crate) fn free(&self, first: usize, n: usize) {
        self.free_at(first, n, 0);
    }

    /// Hands each maximal run of the chunks of word `w` set in `claimed` to `visit`, and returns
    /// the chunks of the runs for which it returned true.
    fn visit_runs(w: usize, claimed: u64, visit: &mut impl FnMut(Range<usize>) -> bool) -> u64 {
        let (mut rest, mut done) = (claimed, 0);
        while rest != 0 {
            let start = rest.trailing_zeros() as usize;
            let run = (rest >> start).trailing_ones() as usize;
            let mask = run_mask(run, start);
            if visit(w * WORD + start..w * WORD + start + run) {
                done |= mask;
            }
            rest &= !mask;
        }
        done
    }

    /// One pass of the purge clock at time `now` in milliseconds. Free granules with a dirty chunk,
    /// in a word whose latest free is at least `delay` old, are claimed and handed to `visit` in
    /// maximal runs. Dirty chunks in a granule that is partly in use wait until it is wholly free.
    ///
    /// The pass visits the words that the summary names, starting where the last pass stopped.
    /// After every word it asks `more` whether to go on, and stops when the answer is no, so a
    /// pass does at least one word of work and the caller bounds the rest. Returns whether chunks
    /// are still waiting for a later pass: those of words that were freed into too recently, runs
    /// for which `visit` returned false, and everything a pass that stopped early did not reach.
    ///
    /// Only chunks that this pass has claimed are visited, so `visit` may return their pages to the
    /// OS without risk to a live allocation. It returns whether that worked. A run whose pages
    /// went back counts as purged, and one whose pages stayed keeps its state, so a dirty chunk is
    /// not taken for zeros. While a word's chunks are held, other threads see them as allocated,
    /// and [`holds`](Self::holds) tells them so.
    ///
    /// Only one pass may run at a time, which the caller ensures.
    pub(crate) fn purge_pass_while(
        &self,
        now: u64,
        delay: u64,
        mut more: impl FnMut() -> bool,
        mut visit: impl FnMut(Range<usize>) -> bool,
    ) -> bool {
        let start = self.cursor.load(Ordering::Relaxed) as usize % (self.summary.len() * WORD);
        // The group of the summary that the pass starts in, and the word of it that comes first.
        let (from, skip) = (start / WORD, start % WORD);
        let (first, low) = (from / WORD, from % WORD);
        let last = self.top.len();
        let mut pending = false;
        // Every word of the top level once, in order from the one the cursor is in. That one is
        // split: its groups from the cursor on come first and the ones below it last. The group
        // the cursor is in is split the same way, so that the word a pass stopped at is the last
        // one that the passes after it come back to.
        for step in 0..=last {
            let index = (first + step) % last;
            let mask = match step {
                0 => u64::MAX << low,
                _ if step == last => !(u64::MAX << low) | 1 << low,
                _ => u64::MAX,
            };
            let top = &self.top[index];
            let mut set = top.load(Ordering::Relaxed) & mask;
            while set != 0 {
                let bit = 1 << set.trailing_zeros();
                set &= !bit;
                let group = index * WORD + bit.trailing_zeros() as usize;
                // The words of the group that this visit takes.
                let within = match step {
                    _ if group != from => u64::MAX,
                    0 => u64::MAX << skip,
                    _ => !(u64::MAX << skip),
                };
                if within == 0 {
                    continue;
                }
                // Take the bit, then the group's bits, and only then read the words they stand
                // for, so that a free that sets them again after this is not lost.
                top.fetch_and(!bit, Ordering::Acquire);
                let taken = self.summary[group].fetch_and(!within, Ordering::Acquire);
                let mut words = taken & within;
                let mut keep = 0;
                let mut next = start;
                let mut stop = false;
                while words != 0 && !stop {
                    let word = 1 << words.trailing_zeros();
                    words &= !word;
                    let w = group * WORD + word.trailing_zeros() as usize;
                    if self.purge_word(w, now, delay, &mut visit) {
                        keep |= word;
                    }
                    next = w + 1;
                    stop = !more();
                }
                keep |= words;
                if keep != 0 {
                    self.summary[group].fetch_or(keep, Ordering::Release);
                    pending = true;
                }
                // The bit also stands for the words of the group that this visit left alone.
                if keep != 0 || taken & !within != 0 {
                    top.fetch_or(bit, Ordering::Release);
                }
                if stop {
                    self.cursor.store(next as u64, Ordering::Relaxed);
                    return true;
                }
            }
        }
        pending
    }

    /// A purge pass, as [`purge_pass_while`](Self::purge_pass_while) makes it, that does not stop
    /// before it has visited every word the summary names.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn purge_pass(
        &self,
        now: u64,
        delay: u64,
        visit: impl FnMut(Range<usize>) -> bool,
    ) -> bool {
        self.purge_pass_while(now, delay, || true, visit)
    }

    /// Makes the hold count odd if `held` and even otherwise, as a purge pass does around the
    /// chunks it holds.
    #[cfg(all(test, not(feature = "loom")))]
    pub(crate) fn set_held(&self, held: bool) {
        let holds = self.holds.load(Ordering::Relaxed);
        if (holds % 2 == 1) != held {
            self.holds.store(holds + 1, Ordering::Release);
        }
    }

    /// How many bitmap words have chunks that a purge pass would take, were they old enough, and
    /// how many of those the summary does not name at both levels. The second number must be
    /// zero whenever no free or pass is in progress.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> (usize, usize) {
        let (mut waiting, mut lost) = (0, 0);
        for w in 0..Self::words_for(self.shape.len) {
            if !self.frontier.extent_at(w).covers(w) {
                continue;
            }
            let valid = self.valid_mask(w);
            let free = !self.used(w).load(Ordering::Acquire) & valid;
            let dirty = self.word(DIRTY, w).load(Ordering::Acquire);
            if self.purgeable(w, free, dirty, valid) != 0 {
                waiting += 1;
                let group = w / WORD;
                let named = self.summary[group].load(Ordering::Acquire) >> (w % WORD) & 1 == 1
                    && self.top[group / WORD].load(Ordering::Acquire) >> (group % WORD) & 1 == 1;
                lost += usize::from(!named);
            }
        }
        (waiting, lost)
    }

    /// Gives back what a purge pass may take of bitmap word `w`, and returns whether the word
    /// still has chunks for a later pass: free granules with a dirty chunk that are too young, or
    /// that `visit` refused.
    fn purge_word(
        &self,
        w: usize,
        now: u64,
        delay: u64,
        visit: &mut impl FnMut(Range<usize>) -> bool,
    ) -> bool {
        let valid = self.valid_mask(w);
        let dirty = self.word(DIRTY, w).load(Ordering::Relaxed);
        let free = !self.used(w).load(Ordering::Relaxed) & valid;
        // A dirty chunk in use was reclaimed after it was freed, and one in a granule that is
        // partly in use waits for the rest. The free that makes either one purgeable announces
        // the word again.
        if self.purgeable(w, free, dirty, valid) == 0 {
            return false;
        }
        let stamp = self.word(STAMPS, w).load(Ordering::Relaxed);
        if now.saturating_sub(stamp) < self.delay_of(w, delay) {
            return true;
        }
        // The count is odd before the first chunk is claimed, so a thread that finds a chunk
        // missing because of the claim, which is a release operation, also finds the count odd
        // or moved on.
        let holds = self.holds.load(Ordering::Relaxed);
        self.holds.store(holds + 1, Ordering::Release);
        let mut seen = self.used(w).load(Ordering::Relaxed);
        let claimed = loop {
            let want = self.purgeable(
                w,
                !seen & valid,
                self.word(DIRTY, w).load(Ordering::Relaxed),
                valid,
            );
            if want == 0 {
                break 0;
            }
            match self.used(w).compare_exchange_weak(
                seen,
                seen | want,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break want,
                Err(actual) => seen = actual,
            }
        };
        let purged = Self::visit_runs(w, claimed, visit);
        if claimed != 0 {
            self.word(PURGED, w).fetch_or(purged, Ordering::Relaxed);
            self.word(DIRTY, w).fetch_and(!purged, Ordering::Relaxed);
            self.used(w).fetch_and(!claimed, Ordering::Release);
        }
        self.holds.store(holds + 2, Ordering::Release);
        purged != claimed
    }

    /// The chunks of word `w` that a purge would take: every granule that is entirely `free` and
    /// has a `dirty` chunk. A granule that runs past the end of the region counts its valid part.
    const fn purgeable(&self, w: usize, free: u64, dirty: u64, valid: u64) -> u64 {
        let granule = self.granule_of(w);
        if granule == 1 {
            return dirty & free & valid;
        }
        let mut want = 0;
        let mut offset = 0;
        while offset < WORD {
            let mask = run_mask(granule, offset) & valid;
            if mask != 0 && free & mask == mask && dirty & mask != 0 {
                want |= mask;
            }
            offset += granule;
        }
        want
    }

    /// Whether the `n` chunks from `first`, which the caller has just claimed, read as zeros: none
    /// was used since its pages were last given back, and, unless `purged_reads_zero`, none was
    /// given back either. Chunks that were never used hold fresh pages, which are zero. Call this
    /// before [`take_purged`](Self::take_purged), which forgets which chunks were purged.
    pub(crate) fn is_clean(&self, first: usize, n: usize, purged_reads_zero: bool) -> bool {
        let end = first + n;
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            let mut used = self.word(DIRTY, word).load(Ordering::Relaxed);
            if !purged_reads_zero {
                used |= self.word(PURGED, word).load(Ordering::Relaxed);
            }
            if used & mask != 0 {
                return false;
            }
            chunk += take;
        }
        true
    }

    /// How many of the `n` chunks from `first`, which the caller holds, were freed since their
    /// pages were last given back. The others were never used or have been given back, and hold
    /// no pages until the caller uses them.
    pub(crate) fn dirty(&self, first: usize, n: usize) -> usize {
        let end = first + n;
        let mut chunk = first;
        let mut dirty = 0;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let marked = self.word(DIRTY, word).load(Ordering::Relaxed);
            dirty += (marked & run_mask(take, offset)).count_ones() as usize;
            chunk += take;
        }
        dirty
    }

    /// Hands the purged runs among the `n` chunks from `first`, which the caller has just claimed,
    /// to `visit`, and records that they are in use again. The caller makes the pages ready for
    /// reuse where the system needs that.
    pub(crate) fn take_purged(&self, first: usize, n: usize, mut visit: impl FnMut(Range<usize>)) {
        let end = first + n;
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            let purged = self.word(PURGED, word);
            if purged.load(Ordering::Relaxed) & mask != 0 {
                let taken = purged.fetch_and(!mask, Ordering::Relaxed) & mask;
                Self::visit_runs(word, taken, &mut |run| {
                    visit(run);
                    true
                });
            }
            chunk += take;
        }
    }

    /// Bits of word `w` that correspond to real chunks.
    const fn valid_mask(&self, w: usize) -> u64 {
        let remaining = self.shape.len - w * WORD;
        if remaining >= WORD {
            u64::MAX
        } else {
            (1 << remaining) - 1
        }
    }

    /// Claims a run of `n <= 64` chunks inside word `w`, which must be committed, preferring the
    /// highest start if `highest` and the lowest otherwise.
    fn claim(&self, w: usize, n: usize, align: usize, highest: bool) -> Option<usize> {
        let word = self.used(w);
        let unusable = !self.valid_mask(w);
        let mut seen = word.load(Ordering::Relaxed);
        loop {
            let starts = run_starts(!(seen | unusable), n, align);
            if starts == 0 {
                return None;
            }
            let offset = pick_start(starts, seen, n, highest);
            match word.compare_exchange_weak(
                seen,
                seen | run_mask(n, offset),
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(w * WORD + offset),
                Err(actual) => seen = actual,
            }
        }
    }

    /// Claims `n > 64` chunks that start on a word boundary, preferring the highest address.
    ///
    /// The search looks at one place for the run at a time, from the top. When a word of that
    /// place is taken, no place that needs the word can do, so the next place it looks at lies
    /// wholly below the word, or has the word as its last, partial one if the chunks it needs of
    /// it are free. Words that are not committed are free and are not read. Their memory is
    /// committed before the run is claimed, and once `refused` is set they count as taken and
    /// the search passes over all of them at once.
    fn claim_span(&self, n: usize, words: Range<usize>, refused: &mut Refused) -> Option<usize> {
        let (full, rest) = (n / WORD, n % WORD);
        let need = full + usize::from(rest > 0);
        let end = (words.end * WORD).min(self.shape.len);
        if end < words.start * WORD + n {
            return None;
        }
        let mut first = (end - n) / WORD;
        // The marks of the part the search is in, read again when it leaves the part and after
        // every commit. Marks that have moved on since only make a word look uncommitted that
        // no longer is, and the claim settles that.
        let mut extent = self.frontier.extent_at(first + need - 1);
        loop {
            #[cfg(all(test, not(feature = "loom")))]
            tests::PLACES.with(|places| places.set(places.get() + 1));
            let Some(mut taken) = self.taken_in(first, full, rest, refused.any(), &mut extent)
            else {
                if !self.frontier.ensure(first..first + need, End::High) {
                    *refused = Refused::Other;
                } else if self.try_claim_span(first, full, rest) {
                    return Some(first * WORD);
                }
                extent = self.frontier.extent_at(first + need - 1);
                // The place has a word that is taken now, by another claim or because its
                // memory was refused, which the next look finds.
                continue;
            };
            if !extent.covers(taken) {
                // The word is one that cannot be committed, and neither can any other between
                // the marks of its part, so the next place lies below all of them.
                taken = extent.low;
            }
            let as_tail = rest > 0
                && taken < first + full
                && self.is_free_in(taken, run_mask(rest, 0), refused.any(), &mut extent);
            let below = if as_tail { full } else { need };
            match taken.checked_sub(below) {
                Some(next) if next >= words.start => first = next,
                _ => return None,
            }
        }
    }

    /// The highest of the `full` whole words from `first`, and the word after them of which the
    /// low `rest` chunks count, that has a chunk in use, or None if a run could be claimed there.
    fn taken_in(
        &self,
        first: usize,
        full: usize,
        rest: usize,
        refused: bool,
        extent: &mut Extent,
    ) -> Option<usize> {
        let need = full + usize::from(rest > 0);
        (first..first + need).rev().find(|&w| {
            let mask = if w == first + full {
                run_mask(rest, 0)
            } else {
                u64::MAX
            };
            !self.is_free_in(w, mask, refused, extent)
        })
    }

    /// Whether the chunks of word `w` in `mask` are free. A word that is not committed is free
    /// without a look, unless `uncommitted_is_taken`. `extent` holds the marks of a part, and
    /// those of the part of `w` afterwards.
    fn is_free_in(
        &self,
        w: usize,
        mask: u64,
        uncommitted_is_taken: bool,
        extent: &mut Extent,
    ) -> bool {
        if w < extent.start || w >= extent.end {
            *extent = self.frontier.extent_at(w);
        }
        if extent.covers(w) {
            self.used(w).load(Ordering::Relaxed) & mask == 0
        } else {
            !uncommitted_is_taken
        }
    }

    /// Claims `full` whole words and the low `rest` bits of the next, all of them committed,
    /// undoing everything if any of them is taken.
    fn try_claim_span(&self, first: usize, full: usize, rest: usize) -> bool {
        for claimed in 0..full {
            if self
                .used(first + claimed)
                .compare_exchange(0, u64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                self.undo(first, claimed);
                return false;
            }
        }
        if rest > 0 {
            let (word, mask) = (self.used(first + full), run_mask(rest, 0));
            let mut seen = word.load(Ordering::Relaxed);
            loop {
                if seen & mask != 0 {
                    self.undo(first, full);
                    return false;
                }
                match word.compare_exchange_weak(
                    seen,
                    seen | mask,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => seen = actual,
                }
            }
        }
        true
    }

    /// Releases the first `claimed` whole words of a span claim that is being abandoned. The words
    /// are entirely ours, so a plain store is enough. They are announced for the reason that
    /// [`release`](Self::release) gives.
    fn undo(&self, first: usize, claimed: usize) {
        for w in first..first + claimed {
            self.used(w).store(0, Ordering::Release);
        }
        if claimed > 0 {
            self.announce(first..first + claimed);
        }
    }
}

/// Sets the bits `bits` of a bitmap, with one release operation for each word they are in.
fn set_bits(bitmap: &[AtomicU64], bits: Range<usize>) {
    let last = bits.end - 1;
    let words = bitmap.iter().enumerate();
    for (index, word) in words.take(last / WORD + 1).skip(bits.start / WORD) {
        let from = bits.start.max(index * WORD) - index * WORD;
        let to = last.min(index * WORD + WORD - 1) - index * WORD;
        word.fetch_or(run_mask(to - from + 1, from), Ordering::Release);
    }
}

/// A mask of `n` one bits starting at bit `offset`.
const fn run_mask(n: usize, offset: usize) -> u64 {
    if n == WORD {
        u64::MAX
    } else {
        ((1 << n) - 1) << offset
    }
}

/// Chooses where a run of `n` chunks starts among `starts`, given the word's `used` bits. A start
/// whose run lies inside one half of the word wins over one whose run crosses the middle. Then a
/// start in the fuller half wins, and within a half, or when the halves are equally full, the
/// highest start if `highest` and the lowest otherwise.
const fn pick_start(starts: u64, used: u64, n: usize, highest: bool) -> usize {
    const LOW: u64 = u32::MAX as u64;
    // A run of one chunk never crosses, and one of more than 32 always does, so for them this
    // keeps every start.
    let within = starts & ((LOW >> (n - 1)) | !LOW);
    let starts = if within != 0 { within } else { starts };
    let (low, high) = (starts & LOW, starts & !LOW);
    let starts = if low != 0 && high != 0 {
        let (low_used, high_used) = ((used & LOW).count_ones(), (used & !LOW).count_ones());
        if low_used > high_used {
            low
        } else if high_used > low_used {
            high
        } else {
            starts
        }
    } else {
        starts
    };
    (if highest {
        63 - starts.leading_zeros()
    } else {
        starts.trailing_zeros()
    }) as usize
}

/// The set of positions where a run of `n` free bits begins at a multiple of `align`.
///
/// `free` has a one wherever a chunk is free. Folding the word onto itself leaves a one only where
/// `n` ones begin. Doubling the folded span each round takes just `log2(n)` steps.
const fn run_starts(free: u64, n: usize, align: usize) -> u64 {
    let mut starts = free;
    let mut span = 1;
    while span < n {
        let step = if span < n - span { span } else { n - span };
        starts &= starts >> step;
        span += step;
    }
    // One bit at every multiple of `align`, which is u64::MAX / (2^align - 1).
    starts & (u64::MAX / (u64::MAX >> (WORD - align)))
}

#[cfg(all(test, not(feature = "loom")))]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use crate::mailloc::testing::{Bitmap, ChunkModel, Rng, iterations};
    use std::{vec, vec::Vec};

    std::thread_local! {
        /// How many places the calling thread's searches for long runs have looked at.
        pub(super) static PLACES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    #[test]
    fn a_run_with_a_chunk_in_use_is_refused_before_memory_is_committed_for_it() {
        let bitmap = Bitmap::new(4 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        assert!(chunks.claim_at(63, 1));
        assert_eq!(record.committed(), 1);
        // The run starts in the committed word, at a chunk that is free, runs into the one
        // that is in use, and goes on into two words that are not committed.
        assert!(!chunks.claim_at(62, 130));
        assert_eq!(record.committed(), 1, "memory was committed for nothing");
        assert_eq!(chunks.free_chunks(), 4 * WORD - 1);
        // A run that is free is committed and claimed as before.
        assert!(chunks.claim_at(64, 130));
        assert_eq!(record.committed(), 4);
    }

    #[test]
    fn a_run_goes_next_to_a_mark_when_the_system_refuses_the_step_to_a_word_further_in() {
        // The last word is too short for the run, so the search from the top comes to the word
        // below it, which only a step of two words commits. The limit has room for one.
        let bitmap = Bitmap::new(2 * WORD + 1);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        record.limit(1);
        let run = chunks
            .alloc(2, 1, 0)
            .expect("the first word takes a step of one");
        assert!(run + 2 <= WORD);
        assert_eq!(record.committed(), 1);
        // A search for one chunk that starts in the middle of what is not committed.
        let bitmap = Bitmap::new(100 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        record.limit(1);
        assert_eq!(chunks.alloc(1, 1, 50), Some(0));
        assert_eq!(record.committed(), 1);
        // With no room for a step of one word either, the search ends: the step to the word it
        // started at is refused, and so is the step of one word that it then asks for.
        let bitmap = Bitmap::new(100 * WORD);
        bitmap.recorder().limit(0);
        assert_eq!(bitmap.chunks().alloc(1, 1, 50), None);
        assert_eq!(bitmap.recorder().refusals(), 2);
    }

    #[test]
    fn a_long_run_is_not_looked_for_in_memory_that_the_system_refused() {
        let bitmap = Bitmap::new(10_000 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        // A little memory at the top of the bitmap, and then no more.
        assert_eq!(chunks.alloc(65, 1, 0), Some(9998 * WORD));
        record.limit(0);
        let before = PLACES.get();
        assert_eq!(chunks.alloc(65, 1, 0), None);
        let places = PLACES.get() - before;
        assert!(
            places < 8,
            "the search looked at {places} places in memory it cannot have"
        );
        assert_eq!(record.committed(), 2);
    }

    #[test]
    fn single_chunks_fill_the_bitmap_from_the_bottom() {
        // Two full words and a two-bit tail that must stay off limits.
        let bitmap = Bitmap::new(130);
        let chunks = bitmap.chunks();
        let handed_out: Vec<_> = (0..130).map(|_| chunks.alloc(1, 1, 0).unwrap()).collect();
        assert_eq!(handed_out, (0..130).collect::<Vec<_>>());
        assert_eq!(chunks.alloc(1, 1, 0), None);
        assert_eq!(chunks.free_chunks(), 0);
    }

    #[test]
    fn single_chunk_searches_start_at_the_hint_and_wrap() {
        let bitmap = Bitmap::new(256);
        let chunks = bitmap.chunks();
        assert_eq!(chunks.alloc(1, 1, 2), Some(128));
        assert_eq!(chunks.alloc(1, 1, 3), Some(192));
        // A hint past the end of the bitmap wraps around instead of failing.
        assert_eq!(chunks.alloc(1, 1, 7), Some(192 + 1));
    }

    #[test]
    fn runs_come_from_the_top_and_are_aligned() {
        let bitmap = Bitmap::new(256);
        let chunks = bitmap.chunks();
        assert_eq!(chunks.alloc(1, 1, 0), Some(0));
        assert_eq!(chunks.alloc(8, 8, 0), Some(248));
        assert_eq!(chunks.alloc(64, 64, 0), Some(128));
        assert_eq!(chunks.alloc(5, 1, 0), Some(243));
        for align in [1, 2, 4, 8, 16, 32, 64] {
            if let Some(first) = chunks.alloc(2, align, 0) {
                assert_eq!(first % align, 0);
            }
        }
    }

    #[test]
    fn single_chunks_honour_alignment_too() {
        // Found by the chunk fuzz target. A one-chunk request used to ignore its alignment.
        let bitmap = Bitmap::new(2);
        let chunks = bitmap.chunks();
        assert_eq!(chunks.alloc(1, 1, 0), Some(0));
        assert_eq!(
            chunks.alloc(1, 8, 0),
            None,
            "chunk 1 is not a multiple of 8"
        );
        assert_eq!(chunks.free_chunks(), 1);
    }

    #[test]
    fn freed_runs_coalesce() {
        let bitmap = Bitmap::new(256);
        let chunks = bitmap.chunks();
        let mut singles: Vec<_> = (0..256).map(|_| chunks.alloc(1, 1, 0).unwrap()).collect();
        assert_eq!(chunks.alloc(2, 1, 0), None);
        // Free in a scattered order, since adjacency and not order is what makes room.
        singles.sort_by_key(|chunk| chunk.wrapping_mul(0x9E37));
        for chunk in singles {
            chunks.free(chunk, 1);
        }
        assert_eq!(chunks.free_chunks(), 256);
        assert_eq!(chunks.alloc(256, 1, 0), Some(0));
    }

    #[test]
    fn spans_cover_several_words_and_prefer_the_top() {
        let bitmap = Bitmap::new(512);
        let chunks = bitmap.chunks();
        // 130 chunks = two whole words and a two-bit remainder.
        assert_eq!(chunks.alloc(130, 1, 0), Some(5 * 64));
        assert_eq!(chunks.alloc(130, 1, 0), Some(2 * 64));
        assert_eq!(chunks.free_chunks(), 512 - 260);
        chunks.free(5 * 64, 130);
        chunks.free(2 * 64, 130);
        assert_eq!(chunks.free_chunks(), 512);
    }

    #[test]
    fn failed_spans_leave_no_trace() {
        let bitmap = Bitmap::new(256);
        let chunks = bitmap.chunks();
        // One chunk taken in every word leaves plenty of free space but no run longer than 63.
        let pinned: Vec<_> = (0..4).map(|w| chunks.alloc(1, 1, w).unwrap()).collect();
        assert_eq!(pinned, [0, 64, 128, 192]);
        let free_before = chunks.free_chunks();
        assert_eq!(chunks.alloc(65, 1, 0), None);
        assert_eq!(chunks.alloc(200, 1, 0), None);
        assert_eq!(chunks.free_chunks(), free_before);
    }

    #[test]
    fn chunks_are_purged_once_their_word_has_been_quiet_for_the_delay() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(4, 1, 0).unwrap();
        chunks.free_at(first, 4, 100);
        assert!(
            chunks.purge_pass(105, 10, |_| panic!("too early")),
            "the chunks are waiting"
        );
        let mut purged = Vec::new();
        assert!(!chunks.purge_pass(110, 10, |run| {
            purged.push(run);
            true
        }));
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0], first..first + 4);
        assert_eq!(chunks.free_chunks(), 8, "purging gives the chunks back");
        chunks.purge_pass(1000, 10, |_| panic!("purged chunks are not purged again"));
    }

    #[test]
    fn a_later_free_into_the_word_delays_the_purge_of_all_of_it() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let a = chunks.alloc(1, 1, 0).unwrap();
        let b = chunks.alloc(1, 1, 0).unwrap();
        chunks.free_at(a, 1, 100);
        chunks.free_at(b, 1, 108);
        chunks.purge_pass(112, 10, |_| panic!("the word was freed into at 108"));
        let mut purged = Vec::new();
        chunks.purge_pass(118, 10, |run| {
            purged.push(run);
            true
        });
        assert_eq!(purged.len(), 1);
        assert_eq!(purged[0], a..b + 1);
    }

    #[test]
    fn a_chunk_that_is_in_use_is_never_purged() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(1, 1, 0).unwrap();
        chunks.free_at(first, 1, 100);
        assert_eq!(chunks.alloc(1, 1, 0), Some(first));
        chunks.purge_pass(1000, 10, |_| panic!("the chunk is in use"));
        chunks.free_at(first, 1, 1000);
        let mut purged = Vec::new();
        chunks.purge_pass(1010, 10, |run| {
            purged.push(run);
            true
        });
        assert_eq!(purged.len(), 1);
    }

    #[test]
    fn a_run_whose_pages_stayed_is_not_taken_for_zeros() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(4, 1, 0).unwrap();
        chunks.free_at(first, 4, 100);
        // The kernel refused to take the pages back, as it does for pages locked in memory.
        chunks.purge_pass(1000, 10, |_| false);
        chunks.purge_pass(u64::MAX, 0, |_| false);
        assert_eq!(
            chunks.alloc(4, 1, 0),
            Some(first),
            "the chunks are free again"
        );
        assert!(
            !chunks.is_clean(first, 4, true),
            "the chunks still hold what was written"
        );
        chunks.take_purged(first, 4, |_| panic!("nothing was given back"));
    }

    #[test]
    fn claiming_purged_chunks_reports_each_run_once() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(8, 1, 0).unwrap();
        chunks.free_at(first, 8, 0);
        chunks.purge_pass(10, 10, |_| true);
        assert_eq!(
            chunks.alloc(3, 1, 0),
            Some(5),
            "runs of several chunks come from the top"
        );
        let mut reported = Vec::new();
        chunks.take_purged(5, 3, |run| reported.push(run));
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0], 5..8);
        chunks.take_purged(5, 3, |_| panic!("already reported"));
    }

    #[test]
    fn a_claim_at_a_place_takes_exactly_free_runs_and_rolls_back() {
        let bitmap = Bitmap::new(200);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(60, 70), "a free run across three words");
        assert_eq!(chunks.free_chunks(), 130);
        assert!(!chunks.claim_at(10, 51), "chunk 60 is taken");
        assert!(!chunks.claim_at(129, 40), "chunk 129 is taken");
        assert_eq!(
            chunks.free_chunks(),
            130,
            "a failed claim leaves nothing behind"
        );
        assert!(chunks.claim_at(130, 70));
        assert_eq!(chunks.free_chunks(), 60);
    }

    #[test]
    fn requests_larger_than_the_region_fail() {
        let bitmap = Bitmap::new(100);
        assert_eq!(bitmap.chunks().alloc(101, 1, 0), None);
        assert_eq!(bitmap.chunks().alloc(100, 1, 0), Some(0));
    }

    #[test]
    fn memory_is_committed_where_chunks_are_claimed_and_nowhere_else() {
        let bitmap = Bitmap::new(100 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        assert_eq!((chunks.committed(), record.committed()), (0, 0));
        assert_eq!(chunks.free_chunks(), 100 * WORD);
        // Single chunks commit from the bottom, and runs from the top.
        assert_eq!(chunks.alloc(1, 1, 0), Some(0));
        assert_eq!(chunks.alloc(8, 8, 0), Some(100 * WORD - 8));
        assert_eq!(chunks.committed(), 2 * WORD);
        assert!(record.is_committed(0) && record.is_committed(99));
        // A run of several words commits the words it takes, next to what is committed.
        assert_eq!(chunks.alloc(2 * WORD + 5, 1, 0), Some(97 * WORD));
        assert!((97..100).all(|w| record.is_committed(w)) && !record.is_committed(96));
        // Chunks in committed memory are found before more is committed.
        let committed = record.committed();
        for _ in 0..WORD - 1 {
            chunks.alloc(1, 1, 0).unwrap();
        }
        assert_eq!(record.committed(), committed);
        assert_eq!(
            chunks.alloc(1, 1, 0),
            Some(WORD),
            "the next word from the bottom"
        );
        assert!(record.committed() > committed);
        assert_eq!(chunks.committed(), record.committed() * WORD);
    }

    #[test]
    fn runs_take_the_highest_committed_place_before_memory_that_is_fresh() {
        let bitmap = Bitmap::new(1000 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        // A hundred words at the top are committed and free, as after a large step.
        assert!(chunks.claim_at(900 * WORD, 100 * WORD));
        chunks.free_at(900 * WORD, 100 * WORD, 0);
        // Runs go to the top and work their way down, so that the holes that frees leave up
        // there are used before the words nearer the mark.
        assert_eq!(chunks.alloc(8, 8, 0), Some(999 * WORD + 56));
        for _ in 0..7 {
            chunks.alloc(8, 8, 0).unwrap();
        }
        assert_eq!(chunks.alloc(8, 8, 0), Some(998 * WORD + 56));
        chunks.free_at(999 * WORD + 16, 8, 0);
        assert_eq!(chunks.alloc(8, 8, 0), Some(999 * WORD + 16));
        assert_eq!(
            record.committed(),
            100,
            "nothing more was committed meanwhile"
        );
        // Single chunks come from the bottom of the part.
        assert_eq!(chunks.alloc(1, 1, 0), Some(0));
    }

    #[test]
    fn a_short_last_word_is_committed_and_counted_as_what_it_holds() {
        let bitmap = Bitmap::new(WORD + 3);
        let chunks = bitmap.chunks();
        // The run does not fit in the three chunks of the last word, which stays as it is.
        assert_eq!(chunks.alloc(4, 1, 0), Some(WORD - 4));
        assert_eq!(chunks.committed(), WORD);
        assert_eq!(chunks.alloc(2, 1, 0), Some(WORD + 1));
        assert_eq!(chunks.committed(), WORD + 3);
        assert_eq!(chunks.free_chunks(), WORD + 3 - 6);
    }

    #[test]
    fn the_ends_of_every_part_are_handed_on_once_committed_and_not_when_refused() {
        // Two parts of four words, and room for three ends of one word each.
        let bitmap = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(8 * WORD)
        });
        bitmap.recorder().limit(3);
        let mut committed = Vec::new();
        bitmap
            .chunks()
            .commit_ends(1, |_| true, |words| committed.push(words));
        assert_eq!(committed, [0..1, 3..4, 4..5]);
        assert_eq!(bitmap.recorder().committed(), 3);
        bitmap.chunks().commit_ends(
            0,
            |_| true,
            |words| panic!("{words:?} handed on for an empty share"),
        );
        // Excluding part 0 leaves only part 1, and shares clamp to half the part.
        let filtered = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(8 * WORD)
        });
        let mut only_second = Vec::new();
        filtered
            .chunks()
            .commit_ends(5, |part| part == 1, |words| only_second.push(words));
        assert_eq!(only_second, [4..6, 6..8]);
    }

    #[test]
    fn a_request_fails_for_want_of_memory_only_when_committed_memory_has_no_room() {
        let bitmap = Bitmap::new(10 * WORD);
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        assert_eq!(chunks.alloc(1, 1, 0), Some(0));
        record.limit(0);
        // The first word has room for everything that fits in a word.
        for _ in 0..WORD - 9 {
            chunks.alloc(1, 1, 0).unwrap();
        }
        assert_eq!(chunks.alloc(8, 8, 0), Some(WORD - 8));
        assert_eq!(
            record.refusals(),
            1,
            "the system was asked once and refused"
        );
        assert_eq!(chunks.alloc(1, 1, 0), None);
        assert_eq!(chunks.alloc(2 * WORD, 1, 0), None);
        assert!(!chunks.claim_at(5 * WORD, 3));
        assert_eq!(record.committed(), 1);
        assert_eq!(
            chunks.free_chunks(),
            9 * WORD,
            "the failures left nothing behind"
        );
        // Room in committed memory is used whatever the system says.
        chunks.free_at(7, 1, 0);
        assert_eq!(chunks.alloc(1, 1, 0), Some(7));
        // The system has memory again, and so has the allocator.
        record.limit(usize::MAX);
        assert_eq!(chunks.alloc(2 * WORD, 1, 0), Some(8 * WORD));
        assert!(chunks.claim_at(5 * WORD, 3));
    }

    #[test]
    fn partial_last_word_is_tried_after_full_word_commit_refusal() {
        // 130 chunks (words 0, 1, and a 2-chunk partial tail in word 2) split into 2 parts:
        // part 0 = 0..1 (word 0), part 1 = 1..3 (words 1..3).
        let bitmap = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(130)
        });
        let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
        // Commit and fill word 1 (64..128), leaving words 0 and 2 uncommitted.
        assert_eq!(chunks.alloc_near(WORD, 1, 0, 1..3), Some(WORD));
        assert!(!record.is_committed(0));
        assert!(record.is_committed(1));
        assert!(!record.is_committed(2));

        // Refuse the full 4 MiB word 0 while still permitting the smaller 128 KiB tail word 2.
        record.refuse(0);
        assert_eq!(chunks.alloc_near(2, 1, 0, 0..1), Some(2 * WORD));
        assert_eq!(record.refusals(), 1);
        assert!(record.is_committed(2));

        // Contrast 1: a full 64-chunk final word (192 chunks) is not retried after word 0 fails.
        let full = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(192)
        });
        let (full_chunks, full_record) = (full.chunks(), full.recorder());
        assert_eq!(full_chunks.alloc_near(WORD, 1, 0, 1..2), Some(WORD));
        full_record.refuse(0);
        assert_eq!(full_chunks.alloc_near(2, 1, 0, 0..1), None);
        assert_eq!(full_record.refusals(), 1);
        assert!(!full_record.is_committed(2));

        // Contrast 2: a partial tail too short for `n` (129 chunks, 1-chunk tail) is not tried.
        let short = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(129)
        });
        let (short_chunks, short_record) = (short.chunks(), short.recorder());
        assert_eq!(short_chunks.alloc_near(WORD, 1, 0, 1..3), Some(WORD));
        short_record.refuse(0);
        assert_eq!(short_chunks.alloc_near(2, 1, 0, 0..1), None);
        assert_eq!(short_record.refusals(), 1);
        assert!(!short_record.is_committed(2));

        // Contrast 3: when the partial tail itself is refused (for both `n >= 2` and `n == 1`),
        // it is not retried a second time in the same allocation.
        let committed_home = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(66)
        });
        let (ch_chunks, ch_record) = (committed_home.chunks(), committed_home.recorder());
        assert_eq!(ch_chunks.alloc_near(WORD, 1, 0, 0..1), Some(0));
        ch_record.refuse(1);
        assert_eq!(ch_chunks.alloc_near(2, 1, 0, 0..1), None);
        assert_eq!(ch_record.refusals(), 1);
        assert_eq!(ch_chunks.alloc_near(1, 1, 0, 0..1), None);
        assert_eq!(ch_record.refusals(), 2);
        assert_eq!(ch_chunks.alloc_near(1, 1, 1, 0..2), None);
        assert_eq!(ch_record.refusals(), 3);
        assert!(!ch_record.is_committed(1));

        // Contrast 4: a single-chunk request whose home full-word commit is refused still retries
        // the smaller partial tail once.
        let single_retry = Bitmap::with_shape(Shape {
            parts: 2,
            ..Shape::plain(130)
        });
        let (sr_chunks, sr_record) = (single_retry.chunks(), single_retry.recorder());
        assert_eq!(sr_chunks.alloc_near(WORD, 1, 0, 1..3), Some(WORD));
        sr_record.refuse(0);
        assert_eq!(sr_chunks.alloc_near(1, 1, 0, 0..1), Some(2 * WORD));
        assert_eq!(sr_record.refusals(), 1);
        assert!(sr_record.is_committed(2));

        // Contrast 5: when the last part has >= 16 committed words (normal speculative step >= 2)
        // and an uncommitted word below the partial tail is refused, the tail retry requests only
        // the partial tail itself without repeating the larger refused speculative range.
        let wide = Bitmap::new(17 * WORD + 2);
        let (wide_chunks, wide_record) = (wide.chunks(), wide.recorder());
        assert!(wide_chunks.claim_at(0, 16 * WORD));
        wide_record.refuse(16);
        assert_eq!(wide_chunks.alloc(1, 1, 0), Some(17 * WORD));
        // Word 16's attempt refused `16..18` (speculative) and `16..17` (least); the tail retry
        // asked straight for `17..18` and succeeded with no third refusal.
        assert_eq!(wide_record.refusals(), 2);
        assert!(wide_record.is_committed(17));
        assert!(!wide_record.is_committed(16));
    }

    #[test]
    fn concurrent_partial_tail_commits_both_succeed() {
        // 132 chunks: word 0 (part 0) is refused, word 1 (part 1) is committed and full, and
        // word 2 (part 1) is an uncommitted 4-chunk tail. Two threads racing for 2 chunks each
        // must both succeed even when one commits word 2 after the other already scanned past it.
        let rounds = if cfg!(miri) { 4 } else { 32 };
        for _ in 0..rounds {
            let bitmap = Bitmap::with_shape(Shape {
                parts: 2,
                ..Shape::plain(2 * WORD + 4)
            });
            let (chunks, record) = (bitmap.chunks(), bitmap.recorder());
            assert_eq!(chunks.alloc_near(WORD, 1, 0, 1..3), Some(WORD));
            record.refuse(0);
            let gate = std::sync::Barrier::new(2);
            let (a, b) = std::thread::scope(|scope| {
                let first = scope.spawn(|| {
                    gate.wait();
                    chunks.alloc_near(2, 1, 0, 0..1)
                });
                let second = scope.spawn(|| {
                    gate.wait();
                    chunks.alloc_near(2, 1, 0, 0..1)
                });
                (first.join().unwrap(), second.join().unwrap())
            });
            assert!(a.is_some() && b.is_some(), "got ({a:?}, {b:?})");
            assert_ne!(a, b);
            assert!(a.unwrap() >= 2 * WORD && b.unwrap() >= 2 * WORD);
        }
    }

    #[test]
    fn a_run_of_several_words_goes_to_the_highest_place_that_is_free() {
        let bitmap = Bitmap::new(12 * WORD);
        let chunks = bitmap.chunks();
        // Chunks in use in words 9, 6 and 2, each past the chunks a run's last word needs.
        for word in [9, 6, 2] {
            assert!(chunks.claim_at(word * WORD + 40, 1));
        }
        // Two whole words and ten chunks: words 10 and 11 have no third word after them, and
        // word 9 is taken, so the run takes words 7 and 8 and the start of word 9.
        assert_eq!(chunks.alloc(2 * WORD + 10, 1, 0), Some(7 * WORD));
        // The next one fits below word 6 with its tail in it.
        assert_eq!(chunks.alloc(2 * WORD + 10, 1, 0), Some(4 * WORD));
        // Three whole words fit only in the top two words and nowhere else.
        assert_eq!(chunks.alloc(3 * WORD, 1, 0), None);
        assert_eq!(chunks.alloc(2 * WORD, 1, 0), Some(10 * WORD));
        // Words 0 and 1 are left, with the start of word 2 after them.
        assert_eq!(chunks.alloc(2 * WORD + 40, 1, 0), Some(0));
        assert_eq!(chunks.alloc(WORD + 1, 1, 0), None);
    }

    #[test]
    fn a_pass_visits_the_words_the_summary_names_and_no_others() {
        // Three words of the summary, the last of them short, under one word of the top level.
        let bitmap = Bitmap::new(2 * 64 * WORD + 100);
        let chunks = bitmap.chunks();
        assert_eq!(chunks.summary.len(), 3);
        let places = [3, 64 * WORD + 5 * WORD + 1, 2 * 64 * WORD + 99];
        for &chunk in &places {
            assert!(chunks.claim_at(chunk, 1));
        }
        assert_eq!(chunks.waiting(), (0, 0));
        chunks.purge_pass(1000, 10, |_| panic!("nothing was freed"));
        for &chunk in &places {
            chunks.free_at(chunk, 1, 0);
        }
        assert_eq!(chunks.waiting(), (3, 0));
        let mut purged = Vec::new();
        assert!(!chunks.purge_pass(1000, 10, |run| {
            purged.extend(run);
            true
        }));
        assert_eq!(purged, places);
        assert_eq!(chunks.waiting(), (0, 0));
        assert!(
            chunks
                .summary
                .iter()
                .chain(chunks.top)
                .all(|word| word.load(Ordering::Relaxed) == 0),
            "a pass that left nothing behind left a bit set"
        );
    }

    #[test]
    fn a_run_freed_across_words_is_announced_in_every_word() {
        let bitmap = Bitmap::new(70 * WORD);
        let chunks = bitmap.chunks();
        // The run covers the last word of one summary word and the first words of the next.
        let (first, n) = (63 * WORD + 10, 3 * WORD);
        assert!(chunks.claim_at(first, n));
        chunks.free_at(first, n, 0);
        assert_eq!(chunks.waiting(), (4, 0));
        let mut purged = 0;
        chunks.purge_pass(1000, 10, |run| {
            purged += run.len();
            true
        });
        assert_eq!(purged, n);
    }

    #[test]
    fn a_pass_that_is_stopped_goes_on_where_it_stopped() {
        let bitmap = Bitmap::new(3 * 64 * WORD);
        let chunks = bitmap.chunks();
        let places = [1, 64 * WORD + 2, 2 * 64 * WORD + 3];
        for &chunk in &places {
            assert!(chunks.claim_at(chunk, 1));
            chunks.free_at(chunk, 1, 0);
        }
        let mut purged = Vec::new();
        for round in 0..3 {
            let stopped = chunks.purge_pass_while(
                1000,
                10,
                || false,
                |run| {
                    purged.extend(run);
                    true
                },
            );
            assert!(stopped, "a pass that stopped has not seen everything");
            assert_eq!(purged.len(), round + 1, "a pass does one word of work");
            assert_eq!(chunks.waiting(), (2 - round, 0));
        }
        assert_eq!(purged, places);
        assert!(!chunks.purge_pass(1000, 10, |_| panic!("nothing is left")));
    }

    #[test]
    fn a_pass_that_is_stopped_keeps_the_words_it_did_not_reach() {
        let bitmap = Bitmap::new(4 * WORD);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 4 * WORD));
        chunks.free_at(0, 4 * WORD, 0);
        let mut purged = 0;
        let mut passes = 0;
        while chunks.purge_pass_while(
            1000,
            10,
            || false,
            |run| {
                purged += run.len();
                true
            },
        ) {
            passes += 1;
            assert_eq!(chunks.waiting(), (4 - passes, 0));
        }
        assert_eq!((purged, passes), (4 * WORD, 4));
    }

    #[test]
    fn chunks_the_kernel_kept_stay_announced() {
        let bitmap = Bitmap::new(8);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(4, 1, 0).unwrap();
        chunks.free_at(first, 4, 0);
        assert!(
            chunks.purge_pass(1000, 10, |_| false),
            "the chunks wait for a pass that the kernel agrees with"
        );
        assert_eq!(chunks.waiting(), (1, 0));
        assert!(!chunks.purge_pass(1000, 10, |_| true));
    }

    #[test]
    fn a_failed_claim_announces_the_dirty_chunks_it_gives_back() {
        let bitmap = Bitmap::new(3 * WORD);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 1));
        chunks.free_at(0, 1, 0);
        chunks.purge_pass(5, 10, |_| panic!("too early"));
        // A claim of a run that goes on into the next word takes the chunk, and a pass that runs
        // meanwhile drops its word from the summary.
        assert!(chunks.claim_at(0, 1));
        chunks.purge_pass(1000, 10, |_| panic!("the chunk is in use"));
        assert_eq!(chunks.waiting(), (0, 0));
        // The claim finds that another thread took a chunk of the next word, and gives this one
        // back.
        chunks.release(0, 1);
        assert_eq!(chunks.waiting(), (1, 0));
    }

    #[test]
    fn a_pass_that_stops_at_a_word_goes_on_with_the_next_one() {
        let bitmap = Bitmap::new(3 * WORD);
        let chunks = bitmap.chunks();
        for w in 0..3 {
            assert!(chunks.claim_at(w * WORD, 1));
            chunks.free_at(w * WORD, 1, 0);
        }
        // Every pass has time for one word, and the kernel keeps the pages of whatever it is
        // given, so each word stays for a later pass.
        let mut visited = Vec::new();
        for _ in 0..4 {
            let waiting = chunks.purge_pass_while(
                100,
                10,
                || false,
                |run| {
                    visited.push(run.start / WORD);
                    false
                },
            );
            assert!(waiting);
        }
        assert_eq!(visited, [0, 1, 2, 0], "a word kept the others waiting");
        assert_eq!(chunks.waiting(), (3, 0));
    }

    #[test]
    fn a_pass_without_a_delay_takes_only_free_chunks_that_were_used() {
        let bitmap = Bitmap::new(200);
        let chunks = bitmap.chunks();
        let a = chunks.alloc(10, 1, 0).unwrap();
        let b = chunks.alloc(70, 1, 0).unwrap();
        chunks.free_at(a, 4, 7);

        let mut visited = Vec::new();
        assert!(!chunks.purge_pass(u64::MAX, 0, |run| {
            visited.push(run);
            true
        }));
        assert_eq!(
            visited,
            vec![a..a + 4],
            "chunks that held nothing have no pages"
        );
        assert_eq!(chunks.free_chunks(), 200 - 6 - 70);
        chunks.free_at(a + 4, 6, 7);
        chunks.free_at(b, 70, 7);
    }

    #[test]
    fn run_starts_agrees_with_a_naive_search() {
        let mut rng = Rng::new(1);
        for _ in 0..iterations(2_000) {
            let free = rng.next_u64() | (rng.next_u64() & rng.next_u64());
            let n = rng.between(1, 64);
            let align = 1 << rng.below(7);
            let naive = (0..=WORD - n)
                .step_by(align)
                .filter(|&s| free & run_mask(n, s) == run_mask(n, s))
                .fold(0u64, |acc, s| acc | 1 << s);
            assert_eq!(
                run_starts(free, n, align),
                naive,
                "free={free:#x} n={n} align={align}"
            );
        }
    }

    #[test]
    fn matches_a_reference_model_under_random_traffic() {
        for granule in [1, 32] {
            let mut model = ChunkModel::with_granule(300, granule);
            let mut rng = Rng::new(42);
            for _ in 0..iterations(20_000) {
                random_step(&mut model, &mut rng);
            }
        }
    }

    fn random_step(model: &mut ChunkModel, rng: &mut Rng) {
        {
            // Now and then the system runs short of memory to commit, and recovers.
            match rng.below(100) {
                0 => model.limit(rng.below(3)),
                1..=2 => model.limit(usize::MAX),
                _ => {}
            }
            if rng.below(100) < 4 {
                model.purge(rng.below(12) as u64);
            } else if model.live() == 0 || rng.below(100) < 55 {
                let (n, align) = match rng.below(7) {
                    0..=2 => (1, 1),
                    3 => (8, 8),
                    4 => (64, 64),
                    5 => (rng.between(2, 20), 1),
                    _ => (rng.between(65, 140), 1),
                };
                model.alloc(n, align, rng.below(5));
            } else {
                model.free(rng.below(1 << 20));
            }
        }
    }

    #[test]
    fn a_huge_page_is_purged_only_when_all_of_it_is_free() {
        let bitmap = Bitmap::with_granule(64, 32);
        let chunks = bitmap.chunks();
        let singles: Vec<_> = (0..33).map(|_| chunks.alloc(1, 1, 0).unwrap()).collect();
        assert_eq!(singles, (0..33).collect::<Vec<_>>());
        // Free all but one chunk of the first huge page, and the one chunk of the second.
        for &chunk in &singles[1..] {
            chunks.free_at(chunk, 1, 0);
        }
        let mut purged = Vec::new();
        assert!(!chunks.purge_pass(100, 10, |run| {
            purged.push(run);
            true
        }));
        assert_eq!(purged.len(), 1, "only the wholly free huge page goes back");
        assert_eq!(purged[0], 32..64);
        chunks.free_at(0, 1, 100);
        purged.clear();
        chunks.purge_pass(200, 10, |run| {
            purged.push(run);
            true
        });
        assert_eq!(purged.first(), Some(&(0..32)));
    }
    #[test]
    fn only_chunks_unused_since_their_last_purge_are_clean() {
        let bitmap = Bitmap::new(128);
        let chunks = bitmap.chunks();
        let first = chunks.alloc(4, 4, 0).unwrap();
        assert!(chunks.is_clean(first, 4, false), "never used");
        chunks.free_at(first, 4, 0);
        let again = chunks.alloc(4, 4, 0).unwrap();
        assert_eq!(again, first);
        assert!(!chunks.is_clean(first, 4, true), "used since it was fresh");
        chunks.free_at(first, 4, 0);
        chunks.purge_pass(100, 10, |_| true);
        assert!(chunks.claim_at(first, 4));
        assert!(
            chunks.is_clean(first, 4, true),
            "purged pages that read as zeros"
        );
        assert!(
            !chunks.is_clean(first, 4, false),
            "purged pages that may keep their contents"
        );
        chunks.take_purged(first, 4, |_| ());
    }

    /// `len` chunks in `parts` parts, of which the odd ones are purged a huge page at a time
    /// after `wait` times the delay.
    const fn zoned(len: usize, parts: usize, wait: u64) -> Shape {
        Shape {
            len,
            parts,
            granule: 32,
            zoned: Some(wait),
        }
    }

    #[test]
    fn only_the_odd_parts_are_purged_in_huge_pages() {
        // Four words in two parts, so the huge page granule applies from chunk 128 on.
        let bitmap = Bitmap::with_shape(zoned(256, 2, 1));
        let chunks = bitmap.chunks();
        for first in [0, 128] {
            assert!(chunks.claim_at(first, 2));
            chunks.free_at(first + 1, 1, 0);
        }
        let mut purged = Vec::new();
        chunks.purge_pass(100, 10, |run| {
            purged.push(run);
            true
        });
        assert_eq!(
            purged,
            vec![(1..2)],
            "small pages go one chunk at a time, huge pages whole"
        );
    }
    #[test]
    fn huge_pages_wait_longer_before_they_are_purged() {
        let bitmap = Bitmap::with_shape(zoned(256, 2, 10));
        let chunks = bitmap.chunks();
        for first in [0, 128] {
            assert!(chunks.claim_at(first, 32));
            chunks.free_at(first, 32, 0);
        }
        let mut purged = Vec::new();
        assert!(
            chunks.purge_pass(20, 10, |run| {
                purged.push(run);
                true
            }),
            "the huge page still waits"
        );
        assert_eq!(purged, vec![(0..32)]);
        purged.clear();
        assert!(!chunks.purge_pass(100, 10, |run| {
            purged.push(run);
            true
        }));
        assert_eq!(purged, vec![(128..160)]);
    }

    #[test]
    fn the_granule_of_a_word_follows_the_parts_of_the_region() {
        for words in 1..40 {
            for parts in (2..=8).step_by(2).filter(|&parts| parts <= words) {
                let bitmap = Bitmap::with_shape(zoned(words * WORD, parts, 1));
                let chunks = bitmap.chunks();
                for part in 0..parts {
                    for w in part * words / parts..(part + 1) * words / parts {
                        let want = if part % 2 == 1 { 32 } else { 1 };
                        assert_eq!(chunks.granule_of(w), want, "word {w} of {words} in {parts}");
                    }
                }
            }
        }
    }

    #[test]
    fn single_chunks_fill_the_fuller_huge_page_of_a_word_first() {
        let bitmap = Bitmap::new(64);
        let chunks = bitmap.chunks();
        assert_eq!(
            chunks.alloc(8, 8, 0),
            Some(56),
            "the run takes the top of the word"
        );
        // The high half holds the run, so singles fill it before they start on the empty low half.
        for chunk in 32..56 {
            assert_eq!(chunks.alloc(1, 1, 0), Some(chunk));
        }
        assert_eq!(chunks.alloc(1, 1, 0), Some(0), "the high half is full");
        chunks.free_at(40, 1, 0);
        assert_eq!(
            chunks.alloc(1, 1, 0),
            Some(40),
            "the high half is fuller than the low one"
        );
    }

    #[test]
    fn a_run_that_fits_in_one_half_of_a_word_does_not_cross_into_the_other() {
        let bitmap = Bitmap::new(64);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 2));
        assert_eq!(
            chunks.alloc(2, 1, 0),
            Some(30),
            "the run fits at the top of the fuller low half"
        );
        // Where every run would cross the middle, one still does.
        let bitmap = Bitmap::new(64);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 31) && chunks.claim_at(33, 31));
        assert_eq!(chunks.alloc(2, 1, 0), Some(31));
        // A run of 32 fits in a half only where it fills one.
        let bitmap = Bitmap::new(64);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 1));
        assert_eq!(chunks.alloc(32, 1, 0), Some(32));
        // A longer run crosses the middle wherever it lies, and takes the highest start.
        let bitmap = Bitmap::new(64);
        let chunks = bitmap.chunks();
        assert!(chunks.claim_at(0, 1));
        assert_eq!(chunks.alloc(40, 1, 0), Some(24));
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::{Shape, WORD};
    use crate::mailloc::{
        sync::Ordering,
        testing::{Bitmap, model_within},
    };
    use loom::{sync::Arc, thread};

    /// Runs `claim` on two threads against one bitmap and returns what each got.
    fn race<T: Send + 'static>(
        len: usize,
        a: impl FnOnce(&Bitmap) -> T + Send + 'static,
        b: impl FnOnce(&Bitmap) -> T + Send + 'static,
    ) -> (Arc<Bitmap>, T, T) {
        let bitmap = Arc::new(Bitmap::new(len));
        let (x, y) = (bitmap.clone(), bitmap.clone());
        let first = thread::spawn(move || a(&x));
        let second = thread::spawn(move || b(&y));
        (bitmap, first.join().unwrap(), second.join().unwrap())
    }

    #[test]
    fn concurrent_claims_never_hand_out_the_same_chunk() {
        model_within(3, || {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0).unwrap();
            let (bitmap, a, b) = race(2, claim, claim);
            assert_ne!(a, b);
            assert_eq!(bitmap.chunks().free_chunks(), 0);
        });
    }

    #[test]
    fn exactly_one_thread_wins_the_last_chunk() {
        model_within(3, || {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0);
            let (bitmap, a, b) = race(1, claim, claim);
            assert!(a.is_some() ^ b.is_some());
            assert_eq!(bitmap.chunks().free_chunks(), 0);
        });
    }

    #[test]
    fn a_free_racing_a_claim_never_loses_the_chunk() {
        loom::model(|| {
            // Two chunks in one word, so that the free and the claim change the same word
            // whichever chunk the claim takes.
            let bitmap = Arc::new(Bitmap::new(2));
            assert_eq!(bitmap.chunks().alloc(1, 1, 0), Some(0));
            let freer = {
                let bitmap = bitmap.clone();
                thread::spawn(move || bitmap.chunks().free(0, 1))
            };
            let claimer = {
                let bitmap = bitmap.clone();
                thread::spawn(move || bitmap.chunks().alloc(1, 1, 0))
            };
            freer.join().unwrap();
            // The claim takes the chunk that was free all along, or the one the free gave back.
            assert!(claimer.join().unwrap().is_some());
            assert_eq!(bitmap.chunks().free_chunks(), 1);
        });
    }

    #[test]
    fn a_purge_pass_never_takes_a_chunk_that_a_claim_won() {
        use loom::sync::atomic::{AtomicBool, Ordering};

        loom::model(|| {
            let bitmap = Arc::new(Bitmap::new(2));
            let held = Arc::new([AtomicBool::new(false), AtomicBool::new(false)]);
            // Both chunks have been free for longer than the delay when the race starts.
            assert_eq!(bitmap.chunks().alloc(2, 1, 0), Some(0));
            bitmap.chunks().free_at(0, 2, 0);

            let purger = {
                let (bitmap, held) = (bitmap.clone(), held.clone());
                thread::spawn(move || {
                    bitmap.chunks().purge_pass(100, 10, |run| {
                        for chunk in run {
                            assert!(!held[chunk].load(Ordering::SeqCst), "purged a chunk in use");
                        }
                        true
                    });
                })
            };
            let claimer = {
                let (bitmap, held) = (bitmap.clone(), held);
                thread::spawn(move || {
                    // The pass may hold both chunks at this moment, so the claim can fail.
                    let chunk = bitmap.chunks().alloc(1, 1, 0);
                    if let Some(chunk) = chunk {
                        held[chunk].store(true, Ordering::SeqCst);
                    }
                    chunk
                })
            };
            purger.join().unwrap();
            let claimed = claimer.join().unwrap();
            assert_eq!(
                bitmap.chunks().free_chunks(),
                2 - usize::from(claimed.is_some())
            );
        });
    }

    // Every read and write of a bitmap word checks that the word was committed, so in the models
    // below a claim that could run ahead of its own commit, or of another thread's, fails.

    #[test]
    fn what_is_committed_is_counted_from_one_look_at_the_marks() {
        loom::model(|| {
            // The second word stands for one chunk, and is committed while the count is taken.
            let bitmap = Arc::new(Bitmap::new(65));
            let other = bitmap.clone();
            let counter = thread::spawn(move || other.chunks().committed());
            assert!(bitmap.chunks().claim_at(64, 1));
            let committed = counter.join().unwrap();
            assert!(committed <= 1, "{committed} chunks of one are committed");
            assert_eq!(bitmap.chunks().committed(), 1);
        });
    }

    #[test]
    fn concurrent_partial_tail_commits_both_succeed() {
        model_within(2, || {
            let bitmap = Arc::new(Bitmap::with_shape(Shape {
                parts: 2,
                ..Shape::plain(2 * WORD + 4)
            }));
            assert_eq!(bitmap.chunks().alloc_near(WORD, 1, 0, 1..3), Some(WORD));
            bitmap.recorder().refuse(0);
            let a = bitmap.clone();
            let b = bitmap.clone();
            let first = thread::spawn(move || a.chunks().alloc_near(2, 1, 0, 0..1));
            let second = thread::spawn(move || b.chunks().alloc_near(2, 1, 0, 0..1));
            let (x, y) = (first.join().unwrap(), second.join().unwrap());
            assert!(x.is_some() && y.is_some(), "got ({x:?}, {y:?})");
            assert_ne!(x, y);
            assert_eq!(bitmap.chunks().free_chunks(), WORD);
        });
    }

    #[test]
    fn claims_that_race_for_one_step_commit_it_before_they_claim() {
        model_within(3, || {
            let low = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0).unwrap();
            let (bitmap, a, b) = race(64, low, low);
            assert_ne!(a, b);
            assert_eq!(bitmap.chunks().free_chunks(), 64 - 2);
            assert_eq!(bitmap.recorder().calls(), 1, "the step was committed twice");
        });
    }

    #[test]
    fn claims_from_both_ends_of_a_part_commit_before_they_claim() {
        loom::model(|| {
            let low = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0).unwrap();
            let high = |bitmap: &Bitmap| bitmap.chunks().alloc(2, 1, 0).unwrap();
            let (bitmap, a, b) = race(2 * 64, low, high);
            assert_eq!((a, b), (0, 2 * 64 - 2));
            assert_eq!(bitmap.recorder().committed(), 2);
        });
    }

    #[test]
    fn a_span_and_a_single_chunk_commit_steps_from_both_ends() {
        loom::model(|| {
            let span = |bitmap: &Bitmap| bitmap.chunks().alloc(65, 1, 0).unwrap();
            let single = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0).unwrap();
            let (bitmap, a, b) = race(3 * 64, span, single);
            // The span takes the second word and the start of the third, and the chunk the first.
            assert_eq!((a, b), (64, 0));
            assert_eq!(bitmap.chunks().free_chunks(), 3 * 64 - 66);
            assert_eq!(bitmap.recorder().committed(), 3);
        });
    }

    /// A bitmap of two words with chunk 0 dirty, free and old, and chunk 64 in use.
    fn one_dirty_chunk() -> Arc<Bitmap> {
        let bitmap = Arc::new(Bitmap::new(128));
        assert!(bitmap.chunks().claim_at(0, 1));
        assert!(bitmap.chunks().claim_at(64, 1));
        bitmap.chunks().free_at(0, 1, 0);
        bitmap
    }

    /// Runs a purge pass on another thread and returns how many chunks it gave back.
    fn pass(bitmap: &Arc<Bitmap>) -> thread::JoinHandle<usize> {
        let bitmap = bitmap.clone();
        thread::spawn(move || {
            let mut purged = 0;
            bitmap.chunks().purge_pass(100, 10, |run| {
                purged += run.len();
                true
            });
            purged
        })
    }

    #[test]
    fn a_free_racing_a_pass_is_purged_or_stays_in_the_summary() {
        model_within(3, || {
            let bitmap = one_dirty_chunk();
            let purger = pass(&bitmap);
            // A second free into the word that the pass is looking at.
            assert!(bitmap.chunks().claim_at(1, 1));
            bitmap.chunks().free_at(1, 1, 0);
            let purged = purger.join().unwrap();
            let (waiting, lost) = bitmap.chunks().waiting();
            assert_eq!(lost, 0, "a dirty free chunk fell out of the summary");
            assert!(
                purged == 2 || waiting == 1,
                "{purged} purged and nothing waits"
            );
        });
    }

    #[test]
    fn a_claim_that_rolls_back_while_a_pass_looks_keeps_the_summary() {
        model_within(2, || {
            // Chunk 0 is dirty, free and old, and chunk 64 is free.
            let bitmap = Arc::new(Bitmap::new(128));
            assert!(bitmap.chunks().claim_at(0, 1));
            bitmap.chunks().free_at(0, 1, 0);
            let purger = pass(&bitmap);
            let other = {
                let bitmap = bitmap.clone();
                thread::spawn(move || bitmap.chunks().claim_at(64, 1))
            };
            // A claim that finds chunk 64 taken at the start gives up before it takes anything.
            // One that loses chunk 64 after it took the dirty chunk gives that chunk back, and a
            // pass that looked meanwhile saw it in use and dropped its word.
            let run = bitmap.chunks().claim_at(0, 65);
            let purged = purger.join().unwrap();
            assert!(run ^ other.join().unwrap());
            let (waiting, lost) = bitmap.chunks().waiting();
            assert_eq!(lost, 0, "a dirty free chunk fell out of the summary");
            if !run {
                assert_eq!(purged + waiting, 1);
            }
        });
    }

    #[test]
    fn a_claim_that_a_pass_beat_sees_the_hold_count_move() {
        loom::model(|| {
            let bitmap = one_dirty_chunk();
            let purger = pass(&bitmap);
            let chunks = bitmap.chunks();
            let before = chunks.holds();
            let claimed = chunks.claim_at(0, 1);
            loom::sync::atomic::fence(Ordering::Acquire);
            let unbeaten = before.is_multiple_of(2) && chunks.holds() == before;
            assert!(
                claimed || !unbeaten,
                "a free chunk looked taken and nothing said that a pass held it"
            );
            purger.join().unwrap();
        });
    }

    #[test]
    fn racing_spans_never_overlap_and_roll_back_cleanly() {
        model_within(3, || {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(65, 1, 0);
            let (bitmap, a, b) = race(192, claim, claim);
            // 65 chunks need two words each and there are three, so at most one fits.
            assert!(a.is_some() ^ b.is_some(), "a={a:?} b={b:?}");
            assert_eq!(bitmap.chunks().free_chunks(), 192 - 65);
        });
    }
}
