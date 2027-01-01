//! The commit frontier, which says how much of each part of the region is accessible.
//!
//! On Linux the region is reserved as memory that nothing can read or write, and is made usable
//! in steps as chunks are needed. Memory that was never made usable is not charged to the program
//! under strict overcommit, is not filled when the program locks its memory, is not counted
//! against a limit on its data, and is not written to a core dump. PartitionAlloc, scudo and Go
//! reserve their large ranges the same way.
//!
//! The chunk bitmap is split into parts, and chunks are taken from both ends of a part: single
//! chunks from the bottom and runs from the top. Each part therefore has two marks that only
//! ever grow, the number of bitmap words that are committed at its low end and at its high end.
//!
//! ```text
//!   a part of the bitmap
//!   +--------------------+----------------------------------+---------------------+
//!   | committed          | reserved, not accessible          | committed           |
//!   +--------------------+----------------------------------+---------------------+
//!   start            low mark ->                      <- high mark              end
//! ```
//!
//! A commit covers the same range of words in every array that is indexed by chunk: the four
//! arrays of the bitmap, the chunk map, the slab descriptors, and the chunks themselves. The
//! metadata is committed first, so that a step the kernel refuses halfway leaves little behind.
//!
//! # Invariants
//!
//! - A mark is published only after every range it describes was committed, with `fetch_max`, so
//!   a mark never moves back and a reader that sees a mark may use everything below it.
//! - Nothing that a mark covers is ever made inaccessible again.
//! - One thread commits at a time, and a thread that waits for its turn stops waiting when the
//!   memory it needs is committed. This only saves work, since committing memory twice changes
//!   nothing.
//! - A refused step publishes nothing.
//!
//! The chunk allocator keeps the other half of the bargain: it claims a chunk only after it has
//! seen marks that cover the whole run, so every chunk that is in use is committed, and a free,
//! a remote free or a lookup of a valid pointer never touches memory that is not.
//!
//! # Steps
//!
//! A step is an eighth of what the part has committed so far, at most 256 bitmap words (1 GiB
//! of chunks) and never less than the request. How small it may be depends on what memory
//! costs the program once it is committed and before it is touched:
//!
//! - Where the system counts memory when it is committed, under strict overcommit or a limit on
//!   the program's data, an end grows by one bitmap word (4 MiB) at least, so that the program
//!   is charged for little more than it uses.
//! - Where the system counts memory when it is touched, which is how Linux comes, an end that
//!   has grown before grows by 16 words (64 MiB) at least. Threads that start together wait
//!   for every step, and 64 threads that each built 4 MiB waited 45 times with the small steps
//!   and 4 times with these, which is the difference between 13 and 22 million blocks a
//!   second. Go grows its heap in arenas of this size for the same reason.
//! - Where the kernel backs memory as it is committed, as it does for a program that has
//!   locked its memory, every step is as small as the request, since the rest of a larger step
//!   would be resident and unused. A step that would commit more than its request first
//!   commits one page of the request and looks whether it is backed.
//!
//! The first step of an end is not raised to 64 MiB. It commits its request and an eighth of
//! what the part holds already, at its other end, so a program that uses little holds little
//! more than it asked for. If the kernel refuses a step, the smallest step that covers the
//! request is tried before the request fails, because a limit that refuses a large step may
//! still have room for a small one.
//!
//! # Turns
//!
//! The kernel changes the mappings of a process one call at a time. Threads that run out of
//! committed memory together, as the threads of a program that has just started do, would queue
//! up there and then each commit what the one before it just did. So a thread takes a turn
//! before it commits and looks at the marks again on its turn, and a thread that waits for one
//! looks at the marks between its looks at the turn and leaves when another thread has committed
//! what it needs.
//!
//! The turn is a word that holds the process id of the thread that has it. The child of a fork
//! has none of the other threads of its parent, so a turn that names another process id is one
//! that nobody will give back, and the child takes it over. A child whose id is that of the
//! holder cannot tell the turn from one of its own, and waits for it without end.

use crate::mailloc::sync::{AtomicBool, AtomicU64, Ordering, backoff};
use core::ops::Range;

/// The least bitmap words that an end grows by after its first step where memory that is
/// committed and never touched costs nothing: 64 MiB of chunks, the size of the arenas in which
/// Go's heap grows.
const FREE_STEP: usize = 16;

/// The most bitmap words one step commits beyond its request, 1 GiB of chunks.
const MAX_STEP: usize = 256;

/// Which end of a part a commit extends when both would cost the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Low,
    High,
}

/// One of the arrays that a commit covers, as bytes per bitmap word.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Table {
    pub(crate) base: *mut u8,
    /// How many bytes of the array belong to one bitmap word.
    pub(crate) stride: usize,
    /// The length of the array in bytes.
    pub(crate) len: usize,
}

impl Table {
    /// The pages that hold the entries of the bitmap words in `words`, which other entries may
    /// share, as their first page and their length in bytes. These are the pages that a
    /// [`Backing`] commits for the words.
    pub(crate) fn pages(&self, words: &Range<usize>, page: usize) -> (*mut u8, usize) {
        let base = self.base.addr();
        let from = (base + (words.start * self.stride).min(self.len)) / page * page;
        let to = (base + (words.end * self.stride).min(self.len)).next_multiple_of(page);
        (self.base.with_addr(from), to - from)
    }
}

/// How the memory behind a range of bitmap words becomes accessible.
#[derive(Debug)]
pub(crate) enum Backing {
    /// All of it is accessible from the start.
    Ready,
    /// The operating system makes it accessible, one call for each table. The tables are in the
    /// order in which they are committed, metadata first and the chunks last.
    Stepped {
        tables: [Table; 7],
        page: usize,
        /// Set once the kernel was seen to back memory as it is committed.
        eager: AtomicBool,
        /// Whether the system counts memory against the program when it is committed (strict
        /// overcommit), as it said when the region was made.
        counted: bool,
    },
    /// A test records which words were committed and checks every use against the record. The
    /// record outlives whatever it backs.
    #[cfg(any(test, feature = "fuzz"))]
    Recorded(*const crate::mailloc::testing::Recorder),
}

impl Backing {
    /// The record of a recorded backing.
    #[cfg(any(test, feature = "fuzz"))]
    const fn recorder(&self) -> Option<&crate::mailloc::testing::Recorder> {
        match self {
            // SAFETY: the record outlives the backing, as its variant requires.
            Self::Recorded(recorder) => Some(unsafe { &**recorder }),
            _ => None,
        }
    }

    /// Makes the memory of the bitmap words in `words` accessible, and returns whether the
    /// operating system agreed. Memory that is accessible already is left as it is.
    fn commit(&self, words: &Range<usize>) -> bool {
        match self {
            Self::Ready => true,
            Self::Stepped { tables, page, .. } => tables.iter().all(|table| {
                let (from, len) = table.pages(words, *page);
                // SAFETY: the tables lie in one reservation, which also holds the pages that
                // rounding outward adds, and committing changes no contents.
                unsafe { crate::mailloc::sys::commit(from, len) }
            }),
            #[cfg(any(test, feature = "fuzz"))]
            Self::Recorded(_) => self.recorder().is_some_and(|record| record.commit(words)),
        }
    }

    /// Finds out whether the kernel backs memory with pages as it is committed, as it does for
    /// memory that the program has locked, and remembers a yes. It commits one page of the
    /// chunks of bitmap word `word`, the first or the last, and looks whether the page is
    /// there. The word is one that the caller is about to commit and that no mark covers, so
    /// no thread can have touched the page. A step asks this before it commits more than its
    /// request, because the rest would be memory in use for nothing.
    fn backs_at_once(&self, word: usize, last: bool) -> bool {
        #[cfg(any(test, feature = "fuzz"))]
        if let Some(record) = self.recorder() {
            record.probe(word);
            return record.is_eager();
        }
        let Self::Stepped {
            tables,
            page,
            eager,
            ..
        } = self
        else {
            return false;
        };
        let chunks = &tables[tables.len() - 1];
        let offset = if last {
            ((word + 1) * chunks.stride).min(chunks.len) - page
        } else {
            word * chunks.stride
        };
        // SAFETY: the page lies in the reservation, and committing it changes no contents.
        let backed = unsafe {
            let at = chunks.base.add(offset);
            crate::mailloc::sys::commit(at, *page) && crate::mailloc::sys::resident(at)
        };
        if backed {
            eager.store(true, Ordering::Relaxed);
        }
        backed
    }

    /// The least bitmap words that an end grows by once it has grown before: [`FREE_STEP`]
    /// where memory that is committed and never touched costs the program nothing, and one word
    /// where the system counts it, under strict overcommit or a limit on the program's data.
    fn least_step(&self) -> usize {
        let free = match self {
            Self::Ready => false,
            Self::Stepped { counted, .. } => !counted && !crate::mailloc::sys::data_is_limited(),
            #[cfg(any(test, feature = "fuzz"))]
            Self::Recorded(_) => self.recorder().is_some_and(|record| !record.is_counted()),
        };
        if free { FREE_STEP } else { 1 }
    }

    /// Whether the kernel backs memory as it is committed, so that a step should be no larger
    /// than its request.
    fn is_eager(&self) -> bool {
        match self {
            Self::Ready => false,
            Self::Stepped { eager, .. } => eager.load(Ordering::Relaxed),
            #[cfg(any(test, feature = "fuzz"))]
            Self::Recorded(_) => self.recorder().is_some_and(|record| record.is_eager()),
        }
    }
}

/// The committed words of one part of the bitmap: `start..low` and `high..end`. The two meet or
/// cross once the whole part is committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) low: usize,
    pub(crate) high: usize,
}

impl Extent {
    /// Whether bitmap word `w` of the part is committed.
    pub(crate) const fn covers(&self, w: usize) -> bool {
        w < self.low || w >= self.high
    }

    /// How many words of the part are committed.
    pub(crate) const fn committed(&self) -> usize {
        if self.low >= self.high {
            self.end - self.start
        } else {
            (self.low - self.start) + (self.end - self.high)
        }
    }

    /// The words of `piece`, which lies in the part, from its first to its last one that is not
    /// committed. They all lie between the marks.
    fn gap(&self, piece: &Range<usize>) -> Range<usize> {
        if self.low >= self.high {
            return 0..0;
        }
        piece.start.max(self.low)..piece.end.min(self.high)
    }
}

/// The marks of every part of a bitmap. See the [module documentation](self).
#[derive(Debug)]
pub(crate) struct Frontier<'a> {
    /// For each part, how many words are committed at its low end and at its high end, and
    /// after the marks of the last part the turn: the process id of the thread that is
    /// committing memory of the region, or zero.
    marks: &'a [AtomicU64],
    /// How many bitmap words there are, and into how many parts they are split.
    words: usize,
    pub(crate) parts: usize,
    backing: Backing,
}

impl<'a> Frontier<'a> {
    /// How many words of zeroed storage the marks of `parts` parts and the turn take.
    pub(crate) const fn mark_words(parts: usize) -> usize {
        2 * parts + 1
    }

    /// The frontier of `words` bitmap words in `parts` parts of which nothing is committed yet,
    /// or all of it if the backing is [`Backing::Ready`].
    ///
    /// # Panics
    ///
    /// Panics if there are no parts, more parts than words, or too few marks.
    pub(crate) fn new(
        marks: &'a [AtomicU64],
        words: usize,
        parts: usize,
        backing: Backing,
    ) -> Self {
        assert!(parts > 0 && parts <= words.max(1), "bad split into {parts}");
        assert!(marks.len() >= Self::mark_words(parts), "too few marks");
        Self {
            marks,
            words,
            parts,
            backing,
        }
    }

    /// The part that bitmap word `w` lies in.
    #[inline(always)]
    pub(crate) const fn part_of(&self, w: usize) -> usize {
        if self.parts == 1 {
            return 0;
        }
        if self.parts == 2 {
            return (w >= self.words / 2) as usize;
        }
        // The part whose words `p * words / parts..(p + 1) * words / parts` hold `w`.
        ((w + 1) * self.parts).div_ceil(self.words) - 1
    }

    /// The bitmap words of part `part`.
    pub(crate) const fn bounds(&self, part: usize) -> Range<usize> {
        part * self.words / self.parts..(part + 1) * self.words / self.parts
    }

    /// Whether memory has to be committed before it is used.
    pub(crate) const fn is_stepped(&self) -> bool {
        !matches!(self.backing, Backing::Ready)
    }

    /// The committed words of part `part`. What it reports stays committed.
    pub(crate) fn extent(&self, part: usize) -> Extent {
        let Range { start, end } = self.bounds(part);
        if !self.is_stepped() {
            return Extent {
                start,
                end,
                low: end,
                high: start,
            };
        }
        let len = end - start;
        let low = self.marks[2 * part].load(Ordering::Acquire) as usize;
        let high = self.marks[2 * part + 1].load(Ordering::Acquire) as usize;
        Extent {
            start,
            end,
            low: start + low.min(len),
            high: end - high.min(len),
        }
    }

    /// The committed words of the part that bitmap word `w` lies in.
    pub(crate) fn extent_at(&self, w: usize) -> Extent {
        self.extent(self.part_of(w))
    }

    /// How many bitmap words are committed in all, and whether the last word of the bitmap is
    /// one of them. Both come from one look at the marks of each part, so they agree with each
    /// other whatever is committed meanwhile.
    pub(crate) fn committed(&self) -> (usize, bool) {
        (0..self.parts).fold((0, false), |(words, _), part| {
            let extent = self.extent(part);
            (words + extent.committed(), extent.covers(extent.end - 1))
        })
    }

    /// Commits every bitmap word of `words` that is not committed yet, and returns whether all of
    /// them are committed now. Where either end of a part could grow to cover a word, the one that
    /// needs fewer new words does, and `prefer` breaks a tie.
    pub(crate) fn ensure(&self, words: Range<usize>, prefer: End) -> bool {
        self.ensure_with(words, prefer, true)
    }

    /// Like [`ensure`](Self::ensure), but asks for only the minimum range needed to cover `words`
    /// without speculative multi-word growth. Used when a larger commit was already refused.
    pub(crate) fn ensure_least(&self, words: Range<usize>, prefer: End) -> bool {
        self.ensure_with(words, prefer, false)
    }

    fn ensure_with(&self, words: Range<usize>, prefer: End, speculate: bool) -> bool {
        if !self.is_stepped() {
            return true;
        }
        let mut next = words.start;
        while next < words.end {
            let part = self.part_of(next);
            let end = self.bounds(part).end;
            let piece = next..words.end.min(end);
            let committed = || self.extent(part).gap(&piece).is_empty();
            if !self.alone(committed, || self.step(part, &piece, prefer, speculate)) {
                return false;
            }
            next = end;
        }
        true
    }

    /// Runs `commit`, which commits memory of the region, while no other thread does, and
    /// returns whether the memory is committed. `committed` tells whether it is already, which
    /// ends the wait for a turn, since the thread that is waited for has often committed the
    /// same memory. `commit` has to look again at what is committed, because the answer may have
    /// changed by the time its turn comes. See the [module documentation](self#turns).
    pub(crate) fn alone(
        &self,
        committed: impl Fn() -> bool,
        commit: impl FnOnce() -> bool,
    ) -> bool {
        if committed() {
            return true;
        }
        let turn = &self.marks[2 * self.parts];
        // SAFETY: getpid has no preconditions and cannot fail.
        let me = unsafe { libc::getpid() } as u64;
        let mut spins = 0;
        loop {
            // A thread that waits only reads the turn, and writes it once it has seen that it
            // may have it: nobody has it, or a thread of the process this one was forked from.
            let holder = turn.load(Ordering::Relaxed);
            if holder != me
                && turn
                    .compare_exchange(holder, me, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
            // The holder is in the kernel for a few system calls.
            backoff(&mut spins);
            if committed() {
                return true;
            }
        }
        let result = commit();
        turn.store(0, Ordering::Release);
        result
    }

    /// Commits the words of `piece`, which lie in part `part`, that are not committed yet.
    fn step(&self, part: usize, piece: &Range<usize>, prefer: End, speculate: bool) -> bool {
        let extent = self.extent(part);
        let Extent {
            start,
            end,
            low,
            high,
        } = extent;
        let gap = extent.gap(piece);
        if gap.is_empty() {
            return true;
        }
        let (up, down) = (gap.end - low, high - gap.start);
        let grow_low = up < down || (up == down && prefer == End::Low);
        let step = if !speculate || self.backing.is_eager() {
            0
        } else {
            // The first step of an end brings no more than an eighth of the part with it, which
            // for an end of a part that holds nothing yet is its request.
            let grown = if grow_low { low - start } else { end - high };
            let least = if grown == 0 {
                1
            } else {
                self.backing.least_step()
            };
            (extent.committed() / 8).clamp(least, MAX_STEP)
        };
        // The smallest range that covers the request, and the range a whole step would commit,
        // which never goes past the other mark.
        let (least, most) = if grow_low {
            (low..gap.end, low..(low + step).min(high).max(gap.end))
        } else {
            (
                gap.start..high,
                high.saturating_sub(step).max(low).min(gap.start)..high,
            )
        };
        // More than the request is only committed where it would not be backed at once.
        let asked = if grow_low { low } else { high - 1 };
        let most = if most != least && self.backing.backs_at_once(asked, !grow_low) {
            least.clone()
        } else {
            most
        };
        let done = if self.backing.commit(&most) {
            most
        } else if most != least && self.backing.commit(&least) {
            least
        } else {
            return false;
        };
        // Published only now that the commit has succeeded, and never lowered.
        if grow_low {
            self.marks[2 * part].fetch_max((done.end - start) as u64, Ordering::Release);
        } else {
            self.marks[2 * part + 1].fetch_max((end - done.start) as u64, Ordering::Release);
        }
        true
    }

    /// Whether the record of a recorded backing lets `slots` heap slots be committed with their
    /// bin slots, or None if the operating system is to be asked.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn recorded_slots(&self, slots: usize) -> Option<bool> {
        self.backing
            .recorder()
            .map(|record| record.commit_slots(slots))
    }

    /// Panics if bitmap word `w`, which is about to be read or written, was never committed
    /// according to the record of a recorded backing.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn check(&self, w: usize) {
        if let Some(record) = self.backing.recorder() {
            assert!(
                record.is_committed(w),
                "bitmap word {w} is used and was never committed"
            );
        }
    }
}

#[cfg(all(test, not(feature = "loom")))]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use crate::mailloc::testing::Recorder;
    use std::{boxed::Box, vec::Vec};

    /// The storage of a frontier whose commits go to a record.
    struct Recorded {
        marks: Vec<AtomicU64>,
        recorder: Box<Recorder>,
        words: usize,
        parts: usize,
    }

    impl Recorded {
        fn new(words: usize, parts: usize) -> Self {
            Self {
                marks: (0..Frontier::mark_words(parts))
                    .map(|_| AtomicU64::new(0))
                    .collect(),
                recorder: Box::new(Recorder::new(words)),
                words,
                parts,
            }
        }

        fn frontier(&self) -> Frontier<'_> {
            let backing = Backing::Recorded(&raw const *self.recorder);
            Frontier::new(&self.marks, self.words, self.parts, backing)
        }
    }

    /// The marks of a part as the words they cover: `start..low` and `high..end`.
    fn marks(frontier: &Frontier<'_>, part: usize) -> (Range<usize>, Range<usize>) {
        let extent = frontier.extent(part);
        (extent.start..extent.low, extent.high..extent.end)
    }

    #[test]
    fn nothing_is_committed_until_it_is_asked_for() {
        let storage = Recorded::new(1000, 1);
        let frontier = storage.frontier();
        assert_eq!(marks(&frontier, 0), (0..0, 1000..1000));
        assert_eq!(frontier.committed().0, 0);
        assert!(!frontier.extent(0).covers(0) && !frontier.extent(0).covers(999));
        assert!(frontier.ensure(0..1, End::Low));
        assert_eq!(marks(&frontier, 0), (0..1, 1000..1000));
        assert!(frontier.extent_at(0).covers(0) && !frontier.extent_at(1).covers(1));
        assert_eq!(storage.recorder.committed(), 1);
        // Asking again for what is committed asks the system for nothing.
        assert!(frontier.ensure(0..1, End::High));
        assert_eq!(storage.recorder.calls(), 1);
    }

    #[test]
    fn steps_grow_with_what_is_committed_and_are_at_least_the_request() {
        let storage = Recorded::new(100_000, 1);
        let frontier = storage.frontier();
        // A request far larger than a step is committed whole.
        assert!(frontier.ensure(0..800, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..800);
        // The next word brings an eighth of what is committed with it.
        assert!(frontier.ensure(800..801, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..900);
        // A step is never more than 1 GiB of chunks.
        assert!(frontier.ensure(900..9000, End::Low));
        assert!(frontier.ensure(9000..9001, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..9000 + MAX_STEP);
        // One word at a time, the calls stay far below the words.
        let before = storage.recorder.calls();
        for w in 9000..50_000 {
            assert!(frontier.ensure(w..w + 1, End::Low));
        }
        assert!(storage.recorder.calls() - before <= 41_000 / MAX_STEP + 1);
    }

    #[test]
    fn the_end_that_needs_fewer_new_words_grows() {
        let storage = Recorded::new(1000, 1);
        let frontier = storage.frontier();
        assert!(frontier.ensure(10..11, End::High));
        assert_eq!(
            marks(&frontier, 0),
            (0..11, 1000..1000),
            "eleven words against 990"
        );
        assert!(frontier.ensure(990..991, End::Low));
        assert_eq!(
            marks(&frontier, 0),
            (0..11, 990..1000),
            "ten words against 980"
        );
        // The middle word is as far from either mark, so the caller's preference decides.
        let middle = (11 + 990) / 2;
        assert!(frontier.ensure(middle..middle + 1, End::High));
        assert_eq!(marks(&frontier, 0), (0..11, middle..1000));
    }

    #[test]
    fn the_marks_meet_when_the_whole_part_is_committed() {
        let storage = Recorded::new(20, 1);
        let frontier = storage.frontier();
        assert!(frontier.ensure(0..12, End::Low));
        assert!(frontier.ensure(12..20, End::High));
        let extent = frontier.extent(0);
        assert!(extent.low >= extent.high);
        assert!((0..20).all(|w| extent.covers(w)));
        assert_eq!(frontier.committed().0, 20);
        assert_eq!(storage.recorder.committed(), 20);
        // A step stops at the other mark.
        let storage = Recorded::new(2000, 1);
        let frontier = storage.frontier();
        assert!(frontier.ensure(1990..2000, End::High));
        assert!(frontier.ensure(0..1800, End::Low));
        assert!(frontier.ensure(1800..1801, End::Low));
        assert_eq!(marks(&frontier, 0), (0..1990, 1990..2000));
        assert_eq!(storage.recorder.committed(), 2000);
    }

    #[test]
    fn a_run_across_parts_commits_the_near_end_of_each() {
        let storage = Recorded::new(100, 2);
        let frontier = storage.frontier();
        assert!(frontier.ensure(45..55, End::High));
        assert_eq!(marks(&frontier, 0), (0..0, 45..50));
        assert_eq!(marks(&frontier, 1), (50..55, 100..100));
        assert_eq!(frontier.committed().0, 10);
        assert!((45..55).all(|w| storage.recorder.is_committed(w)));
        assert!(!storage.recorder.is_committed(44) && !storage.recorder.is_committed(55));
    }

    /// A frontier that the threads of a test share, as the threads of a program share a region's.
    struct Shared<'a>(Frontier<'a>);

    // SAFETY: the record that the backing points to is made of atomics and outlives the frontier.
    unsafe impl Sync for Shared<'_> {}

    impl<'a> Shared<'a> {
        const fn frontier(&self) -> &Frontier<'a> {
            &self.0
        }
    }

    #[test]
    fn threads_that_need_the_same_step_commit_it_once() {
        let storage = Recorded::new(100, 1);
        let shared = Shared(storage.frontier());
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    assert!(shared.frontier().ensure(0..1, End::Low));
                    assert!(storage.recorder.is_committed(0));
                });
            }
        });
        assert_eq!(storage.recorder.calls(), 1);
        assert_eq!(marks(shared.frontier(), 0).0, 0..1);
    }

    #[test]
    fn a_thread_that_waits_for_its_turn_stops_when_its_memory_is_committed() {
        let storage = Recorded::new(100, 1);
        let shared = Shared(storage.frontier());
        // Another thread of this process has the turn, and keeps it for now.
        let me = u64::from(std::process::id());
        storage.marks[2].store(me, Ordering::Release);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| shared.frontier().ensure(0..1, End::Low));
            std::thread::sleep(std::time::Duration::from_millis(10));
            // It commits the word that the waiter needs and publishes it.
            assert!(storage.recorder.commit(&(0..1)));
            storage.marks[0].store(1, Ordering::Release);
            assert!(waiter.join().unwrap());
        });
        assert_eq!(
            storage.recorder.calls(),
            1,
            "the waiter committed the word again"
        );
        assert_eq!(
            storage.marks[2].load(Ordering::Acquire),
            me,
            "the waiter gave back a turn that was not its own"
        );
    }

    #[test]
    fn a_turn_that_a_thread_of_another_process_had_is_taken_over() {
        let storage = Recorded::new(100, 1);
        let frontier = storage.frontier();
        // The thread that had the turn is in the process this one was forked from.
        let parent = u64::from(std::process::id()) + 1;
        storage.marks[2].store(parent, Ordering::Release);
        assert!(frontier.ensure(0..1, End::Low));
        assert_eq!(storage.recorder.calls(), 1);
        assert_eq!(storage.marks[2].load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_step_looks_whether_memory_is_backed_before_it_commits_more_than_was_asked() {
        let storage = Recorded::new(10_000, 1);
        let frontier = storage.frontier();
        // A step that is all request has nothing to decide.
        assert!(frontier.ensure(0..800, End::Low));
        assert_eq!(storage.recorder.probed(), None);
        // A hundred words up for the sake of one: it looks at the one, next to the mark.
        assert!(frontier.ensure(800..801, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..900);
        assert_eq!(storage.recorder.probed(), Some(800));
        // And down from the top, where the request is the last word.
        assert!(frontier.ensure(9999..10_000, End::High));
        assert_eq!(marks(&frontier, 0).1, 9888..10_000);
        assert_eq!(storage.recorder.probed(), Some(9999));
    }

    #[test]
    fn an_end_grows_by_64_mib_at_least_where_untouched_memory_is_free() {
        let storage = Recorded::new(100_000, 1);
        let frontier = storage.frontier();
        storage.recorder.count_nothing();
        // The first step of an end is its request, so that a program that never asks again
        // holds no more than it asked for.
        assert!(frontier.ensure(0..1, End::Low));
        assert_eq!(marks(&frontier, 0), (0..1, 100_000..100_000));
        assert!(frontier.ensure(99_998..100_000, End::High));
        assert_eq!(marks(&frontier, 0), (0..1, 99_998..100_000));
        // From then on a step is sixteen words at least, at either end.
        assert!(frontier.ensure(1..2, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..1 + FREE_STEP);
        assert!(frontier.ensure(99_997..99_998, End::High));
        assert_eq!(marks(&frontier, 0).1, 99_998 - FREE_STEP..100_000);
        assert!(frontier.ensure(17..18, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..17 + FREE_STEP);
        // An eighth of what is committed takes over once that is more.
        assert!(frontier.ensure(33..800, End::Low));
        assert!(frontier.ensure(800..801, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..800 + (800 + 18) / 8);
        // Memory that is backed as it is committed gets steps of the request whatever it costs.
        storage.recorder.back_eagerly();
        let low = marks(&frontier, 0).0.end;
        assert!(frontier.ensure(low..low + 1, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..low + 1);
    }

    #[test]
    fn an_end_grows_by_an_eighth_where_committed_memory_is_counted() {
        let storage = Recorded::new(100_000, 1);
        let frontier = storage.frontier();
        // One word at a time, as under strict overcommit or a limit on data.
        for w in 0..16 {
            assert!(frontier.ensure(w..w + 1, End::Low));
            assert_eq!(marks(&frontier, 0).0, 0..w + 1);
        }
        assert!(frontier.ensure(16..17, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..18);
    }

    #[test]
    fn a_refused_step_is_tried_again_at_the_size_of_the_request() {
        let storage = Recorded::new(10_000, 1);
        let frontier = storage.frontier();
        assert!(frontier.ensure(0..800, End::Low));
        // The step would be a hundred words, and the system has room for three.
        storage.recorder.limit(3);
        assert!(frontier.ensure(800..801, End::Low));
        assert_eq!(marks(&frontier, 0).0, 0..801);
        assert_eq!(storage.recorder.refusals(), 1);
        assert!(frontier.ensure(801..803, End::Low));
        // Nothing is left, and a refusal publishes nothing.
        assert!(!frontier.ensure(803..804, End::Low));
        assert!(!frontier.ensure(9999..10_000, End::High));
        assert_eq!(marks(&frontier, 0), (0..803, 10_000..10_000));
        assert_eq!(storage.recorder.committed(), 803);
        // What is committed stays usable.
        assert!(frontier.ensure(0..803, End::Low));
        storage.recorder.limit(usize::MAX);
        assert!(frontier.ensure(803..804, End::Low));
    }

    #[test]
    fn steps_are_no_larger_than_the_request_when_commits_back_memory() {
        let storage = Recorded::new(10_000, 1);
        let frontier = storage.frontier();
        assert!(frontier.ensure(0..800, End::Low));
        storage.recorder.back_eagerly();
        assert!(frontier.ensure(800..801, End::Low));
        assert!(frontier.ensure(9990..9992, End::High));
        assert_eq!(marks(&frontier, 0), (0..801, 9990..10_000));
    }

    #[test]
    fn a_region_that_is_accessible_from_the_start_has_nothing_to_commit() {
        let marks: Vec<AtomicU64> = (0..Frontier::mark_words(3))
            .map(|_| AtomicU64::new(0))
            .collect();
        let frontier = Frontier::new(&marks, 10, 3, Backing::Ready);
        assert!(frontier.ensure(0..10, End::Low));
        assert_eq!(frontier.committed().0, 10);
        assert!((0..10).all(|w| frontier.extent_at(w).covers(w)));
    }

    #[test]
    fn every_word_lies_in_the_part_whose_bounds_hold_it() {
        for words in 1..60 {
            for parts in 1..=words.min(9) {
                let storage = Recorded::new(words, parts);
                let frontier = storage.frontier();
                let mut next = 0;
                for part in 0..parts {
                    let bounds = frontier.bounds(part);
                    assert_eq!(bounds.start, next, "the parts tile the bitmap");
                    assert!(bounds.clone().all(|w| frontier.part_of(w) == part));
                    next = bounds.end;
                }
                assert_eq!(next, words);
            }
        }
    }
}
