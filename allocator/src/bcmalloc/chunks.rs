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

use crate::bcmalloc::sync::{AtomicU64, Ordering};
use core::{mem, ops::Range};

/// log2 of the chunk size.
pub(crate) const CHUNK_SHIFT: usize = 16;

/// The granule of address space the allocator hands out, which is 64 KiB.
pub(crate) const CHUNK_SIZE: usize = 1 << CHUNK_SHIFT;

/// Chunks per bitmap word.
pub(crate) const WORD: usize = 64;

/// How many words of the control storage come before the summary. The first is the hold count
/// and the second the cursor, and the rest keep the summary off the line that a pass writes for
/// every word it holds.
const CONTROL_HEADER: usize = 128 / mem::size_of::<AtomicU64>();

/// The bitmaps of chunks. See the [module documentation](self).
#[derive(Debug)]
pub(crate) struct Chunks<'a> {
    /// One bit per chunk, set while the chunk is allocated.
    used: &'a [AtomicU64],
    /// Set for chunks that have been freed since they were last purged, so their pages may still
    /// be resident. Chunks that were never used are not set, because they hold no pages.
    dirty: &'a [AtomicU64],
    /// Set for chunks whose pages have been given back to the operating system.
    purged: &'a [AtomicU64],
    /// For each word, the latest time that one of its chunks was freed, in milliseconds.
    stamps: &'a [AtomicU64],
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
    len: usize,
    /// How many chunks are purged together, a power of two of at most 64.
    granule: usize,
    /// If not zero, the words are split into this many parts as [`Region::home`] splits them,
    /// and only the words of the odd parts are purged in granules. The others go a chunk at a
    /// time.
    ///
    /// [`Region::home`]: crate::bcmalloc::region::Region::home
    coarse_parts: usize,
    /// How many times the purge delay the words of the odd parts wait.
    coarse_wait: u64,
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

    /// The number of words of control storage needed to track `chunks` chunks: the state of the
    /// purge pass and both levels of the summary.
    pub(crate) const fn control_words(chunks: usize) -> usize {
        let summary = Self::words_for(chunks).div_ceil(WORD);
        CONTROL_HEADER + summary + summary.div_ceil(WORD)
    }

    /// Wraps zeroed bitmap storage and control storage that track `len` chunks, purging `granule`
    /// aligned chunks at a time. `granule` must be a power of two of at most 64.
    ///
    /// # Panics
    ///
    /// Panics if `words` is shorter than [`Chunks::storage_words`] or `control` shorter than
    /// [`Chunks::control_words`] for `len`, or `granule` is not a power of two of at most 64.
    pub(crate) fn with_granule(
        words: &'a [AtomicU64],
        control: &'a [AtomicU64],
        len: usize,
        granule: usize,
    ) -> Self {
        assert!(
            granule.is_power_of_two() && granule <= WORD,
            "bad purge granule {granule}"
        );
        let each = Self::words_for(len);
        assert!(words.len() >= 4 * each, "bitmap too short for {len} chunks");
        let (used, rest) = words.split_at(each);
        let (dirty, rest) = rest.split_at(each);
        let (purged, rest) = rest.split_at(each);
        assert!(
            control.len() >= Self::control_words(len),
            "control storage too short for {len} chunks"
        );
        let (header, levels) = control.split_at(CONTROL_HEADER);
        let (summary, levels) = levels.split_at(each.div_ceil(WORD));
        Self {
            used,
            dirty,
            purged,
            stamps: &rest[..each],
            summary,
            top: &levels[..summary.len().div_ceil(WORD)],
            holds: &header[0],
            cursor: &header[1],
            len,
            granule,
            coarse_parts: 0,
            coarse_wait: 1,
        }
    }

    /// These chunks with only the odd ones of `parts` parts purged in granules, and only after
    /// `wait` times the purge delay. See [`Chunks::coarse_parts`](Self#structfield.coarse_parts).
    pub(crate) const fn coarse_in_odd_parts(self, parts: usize, wait: u64) -> Self {
        Self {
            coarse_parts: parts,
            coarse_wait: wait,
            ..self
        }
    }

    /// Whether word `w` lies in an odd part, or there are no parts.
    const fn is_coarse(&self, w: usize) -> bool {
        let parts = self.coarse_parts;
        if parts == 0 {
            return true;
        }
        // The part whose words `p * words / parts..(p + 1) * words / parts` hold `w`.
        let words = Self::words_for(self.len);
        let part = ((w + 1) * parts).div_ceil(words) - 1;
        part % 2 == 1
    }

    /// How many chunks of word `w` are purged together.
    const fn granule_of(&self, w: usize) -> usize {
        if self.is_coarse(w) { self.granule } else { 1 }
    }

    /// How long the chunks of word `w` wait before a purge, for a purge delay of `delay`.
    const fn delay_of(&self, w: usize, delay: u64) -> u64 {
        if self.coarse_parts != 0 && self.is_coarse(w) {
            delay * self.coarse_wait
        } else {
            delay
        }
    }

    /// The number of chunks tracked.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// The number of chunks currently free. This walks the whole bitmap, which only tests afford.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn free_chunks(&self) -> usize {
        let allocated: usize = self
            .used
            .iter()
            .take(Self::words_for(self.len))
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        self.len - allocated
    }

    /// As [`alloc_near`](Self::alloc_near), with the whole bitmap as the home.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn alloc(&self, n: usize, align: usize, hint: usize) -> Option<usize> {
        self.alloc_near(n, align, hint, 0..Self::words_for(self.len))
    }

    /// Claims `n` contiguous chunks and returns the index of the first.
    ///
    /// The run starts at a multiple of `align`, which must be a power of two and at most 64.
    /// `hint` is the bitmap word at which single-chunk searches begin. Returns `None` if no run
    /// is free. It looks in the bitmap words of `home` first and only then in the whole bitmap,
    /// which is how a heap keeps to the memory of its own NUMA node.
    pub(crate) fn alloc_near(
        &self,
        n: usize,
        align: usize,
        hint: usize,
        home: Range<usize>,
    ) -> Option<usize> {
        debug_assert!(n > 0 && align.is_power_of_two() && align <= WORD);
        if n > self.len {
            return None;
        }
        let words = Self::words_for(self.len);
        let home = home.start.min(words)..home.end.min(words);
        if !home.is_empty()
            && home.len() < words
            && let Some(first) = self.alloc_in(n, align, hint, home)
        {
            return Some(first);
        }
        self.alloc_in(n, align, hint, 0..words)
    }

    /// Claims a run whose words all lie in `words`, as [`alloc_near`](Self::alloc_near) places
    /// them.
    fn alloc_in(&self, n: usize, align: usize, hint: usize, words: Range<usize>) -> Option<usize> {
        let count = words.len();
        match n {
            1 => {
                let start = hint.wrapping_sub(words.start) % count;
                let start = if words.contains(&hint) || words.start == 0 {
                    start
                } else {
                    0
                };
                (0..count)
                    .map(|i| words.start + (start + i) % count)
                    .find_map(|w| self.claim(w, 1, align, false))
            }
            2..=WORD => words.rev().find_map(|w| self.claim(w, n, align, true)),
            _ => self.claim_span(n, words),
        }
    }

    /// Claims exactly the `n` chunks from `first` if every one of them is free, and returns whether
    /// it did. A run that spans words is claimed one word at a time and given back if a later word
    /// is taken, so this is obstruction-free like the claim of a long run.
    pub(crate) fn claim_at(&self, first: usize, n: usize) -> bool {
        debug_assert!(n > 0 && first + n <= self.len);
        let end = first + n;
        let mut chunk = first;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            let used = &self.used[word];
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
            self.used[word].fetch_and(!run_mask(take, offset), Ordering::Release);
            chunk += take;
        }
        self.announce(first / WORD..(end - 1) / WORD + 1);
    }

    /// Returns `n` chunks starting at `first`, which were freed at time `now` in milliseconds.
    ///
    /// The run must be exactly one previously returned by [`alloc_near`](Self::alloc_near), or a
    /// part of one. The time starts the clock that decides when the chunks are purged.
    pub(crate) fn free_at(&self, first: usize, n: usize, now: u64) {
        debug_assert!(n > 0 && first + n <= self.len);
        let mut chunk = first;
        let end = first + n;
        while chunk < end {
            let (word, offset) = (chunk / WORD, chunk % WORD);
            let take = (WORD - offset).min(end - chunk);
            let mask = run_mask(take, offset);
            // These change before the chunks become free, so that a pass that sees the chunks free
            // also sees them dirty. A pass that read the time before it moved may still take the
            // chunks at once, which costs them a page fault and nothing else.
            self.dirty[word].fetch_or(mask, Ordering::Relaxed);
            self.stamps[word].fetch_max(now, Ordering::Relaxed);
            let before = self.used[word].fetch_and(!mask, Ordering::Release);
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
        for w in 0..Self::words_for(self.len) {
            let valid = self.valid_mask(w);
            let free = !self.used[w].load(Ordering::Acquire) & valid;
            let dirty = self.dirty[w].load(Ordering::Acquire);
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
        let dirty = self.dirty[w].load(Ordering::Relaxed);
        let free = !self.used[w].load(Ordering::Relaxed) & valid;
        // A dirty chunk in use was reclaimed after it was freed, and one in a granule that is
        // partly in use waits for the rest. The free that makes either one purgeable announces
        // the word again.
        if self.purgeable(w, free, dirty, valid) == 0 {
            return false;
        }
        if now.saturating_sub(self.stamps[w].load(Ordering::Relaxed)) < self.delay_of(w, delay) {
            return true;
        }
        // The count is odd before the first chunk is claimed, so a thread that finds a chunk
        // missing because of the claim, which is a release operation, also finds the count odd
        // or moved on.
        let holds = self.holds.load(Ordering::Relaxed);
        self.holds.store(holds + 1, Ordering::Release);
        let mut seen = self.used[w].load(Ordering::Relaxed);
        let claimed = loop {
            let want = self.purgeable(
                w,
                !seen & valid,
                self.dirty[w].load(Ordering::Relaxed),
                valid,
            );
            if want == 0 {
                break 0;
            }
            match self.used[w].compare_exchange_weak(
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
            self.purged[w].fetch_or(purged, Ordering::Relaxed);
            self.dirty[w].fetch_and(!purged, Ordering::Relaxed);
            self.used[w].fetch_and(!claimed, Ordering::Release);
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
            let mut used = self.dirty[word].load(Ordering::Relaxed);
            if !purged_reads_zero {
                used |= self.purged[word].load(Ordering::Relaxed);
            }
            if used & mask != 0 {
                return false;
            }
            chunk += take;
        }
        true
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
            if self.purged[word].load(Ordering::Relaxed) & mask != 0 {
                let mut rest = self.purged[word].fetch_and(!mask, Ordering::Relaxed) & mask;
                while rest != 0 {
                    let start = rest.trailing_zeros() as usize;
                    let run = (rest >> start).trailing_ones() as usize;
                    visit(word * WORD + start..word * WORD + start + run);
                    rest &= !run_mask(run, start);
                }
            }
            chunk += take;
        }
    }

    /// Bits of word `w` that correspond to real chunks.
    const fn valid_mask(&self, w: usize) -> u64 {
        let remaining = self.len - w * WORD;
        if remaining >= WORD {
            u64::MAX
        } else {
            (1 << remaining) - 1
        }
    }

    /// Claims a run of `n <= 64` chunks inside word `w`, preferring the highest start if `highest`
    /// and the lowest otherwise.
    fn claim(&self, w: usize, n: usize, align: usize, highest: bool) -> Option<usize> {
        let word = &self.used[w];
        let unusable = !self.valid_mask(w);
        let mut seen = word.load(Ordering::Relaxed);
        loop {
            let starts = run_starts(!(seen | unusable), n, align);
            if starts == 0 {
                return None;
            }
            let offset = pick_start(starts, seen, highest);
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
    fn claim_span(&self, n: usize, words: Range<usize>) -> Option<usize> {
        let (full, rest) = (n / WORD, n % WORD);
        let end = (words.end * WORD).min(self.len);
        if end < words.start * WORD + n {
            return None;
        }
        (words.start..=(end - n) / WORD)
            .rev()
            .find(|&first| {
                self.looks_free(first, full, rest) && self.try_claim_span(first, full, rest)
            })
            .map(|first| first * WORD)
    }

    /// A cheap, racy pre-check that avoids claiming words that are obviously taken.
    fn looks_free(&self, first: usize, full: usize, rest: usize) -> bool {
        self.used[first..first + full]
            .iter()
            .all(|w| w.load(Ordering::Relaxed) == 0)
            && (rest == 0
                || self.used[first + full].load(Ordering::Relaxed) & run_mask(rest, 0) == 0)
    }

    /// Claims `full` whole words and the low `rest` bits of the next, undoing everything if any
    /// of them is taken.
    fn try_claim_span(&self, first: usize, full: usize, rest: usize) -> bool {
        for (claimed, word) in self.used[first..first + full].iter().enumerate() {
            if word
                .compare_exchange(0, u64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                self.undo(first, claimed);
                return false;
            }
        }
        if rest > 0 {
            let (word, mask) = (&self.used[first + full], run_mask(rest, 0));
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
        for word in &self.used[first..first + claimed] {
            word.store(0, Ordering::Release);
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

/// Chooses where a run starts among `starts`, given the word's `used` bits. A start in the fuller
/// half of the word wins, and within a half, or when the halves are equally full, the highest start
/// if `highest` and the lowest otherwise.
const fn pick_start(starts: u64, used: u64, highest: bool) -> usize {
    const LOW: u64 = u32::MAX as u64;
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
    use crate::bcmalloc::testing::{Bitmap, ChunkModel, Rng, iterations};
    use std::{vec, vec::Vec};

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
        // A pass that runs while a claim holds the chunk drops its word from the summary.
        assert!(chunks.claim_at(WORD + 1, 1));
        chunks.used[0].fetch_or(1, Ordering::Relaxed);
        chunks.purge_pass(1000, 10, |_| panic!("the chunk is in use"));
        chunks.used[0].fetch_and(!1, Ordering::Relaxed);
        assert_eq!(chunks.waiting(), (1, 1));
        // The claim finds the second word taken and gives the first back.
        assert!(!chunks.claim_at(0, WORD + 2));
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

    #[test]
    fn only_the_odd_parts_are_purged_in_huge_pages() {
        // Four words in two parts, so the huge page granule applies from chunk 128 on.
        let bitmap = Bitmap::with_granule(256, 32);
        let chunks = bitmap.chunks().coarse_in_odd_parts(2, 1);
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
        let bitmap = Bitmap::with_granule(256, 32);
        let chunks = bitmap.chunks().coarse_in_odd_parts(2, 10);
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
                let bitmap = Bitmap::with_granule(words * WORD, 32);
                let chunks = bitmap.chunks().coarse_in_odd_parts(parts, 1);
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
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use crate::bcmalloc::{sync::Ordering, testing::Bitmap};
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
        loom::model(|| {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0).unwrap();
            let (bitmap, a, b) = race(2, claim, claim);
            assert_ne!(a, b);
            assert_eq!(bitmap.chunks().free_chunks(), 0);
        });
    }

    #[test]
    fn exactly_one_thread_wins_the_last_chunk() {
        loom::model(|| {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(1, 1, 0);
            let (bitmap, a, b) = race(1, claim, claim);
            assert!(a.is_some() ^ b.is_some());
            assert_eq!(bitmap.chunks().free_chunks(), 0);
        });
    }

    #[test]
    fn a_free_racing_a_claim_never_loses_the_chunk() {
        loom::model(|| {
            let bitmap = Arc::new(Bitmap::new(1));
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
            let got = claimer.join().unwrap();
            // Either the claim ran before the free and failed, or after it and won the chunk.
            assert_eq!(bitmap.chunks().free_chunks(), usize::from(got.is_none()));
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
        loom::model(|| {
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
        loom::model(|| {
            let bitmap = one_dirty_chunk();
            let purger = pass(&bitmap);
            // The claim takes the dirty chunk, finds chunk 64 taken, and gives the chunk back.
            assert!(!bitmap.chunks().claim_at(0, 65));
            let purged = purger.join().unwrap();
            let (waiting, lost) = bitmap.chunks().waiting();
            assert_eq!(lost, 0, "a dirty free chunk fell out of the summary");
            assert_eq!(purged + waiting, 1);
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
        loom::model(|| {
            let claim = |bitmap: &Bitmap| bitmap.chunks().alloc(65, 1, 0);
            let (bitmap, a, b) = race(192, claim, claim);
            // 65 chunks need two words each and there are three, so at most one fits.
            assert!(a.is_some() ^ b.is_some(), "a={a:?} b={b:?}");
            assert_eq!(bitmap.chunks().free_chunks(), 192 - 65);
        });
    }
}
