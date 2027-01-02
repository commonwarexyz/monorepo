//! Memory that a run does not share with other runs.
//!
//! The allocator of the system keeps its state between runs and can give each new thread another
//! part of the heap. Where the blocks of a run are then depends on the other tests of the process.
//! The functions of that allocator can also leave addresses on the stack, where the unwritten part
//! of a value picks them up. So two runs with one secret can differ.
//!
//! The blocks of a run come one after the other from a region of its own instead, and no two of
//! them share memory, even if the first one is free:
//!
//! ```text
//!     | owners | block | gap | block | gap | block | gap |   unused   |
//!     ^ multiple of SIZE                                 ^ NEXT       ^ start + SIZE
//! ```
//!
//! This has two limits:
//!
//! - A block that is not smaller than a region comes from the allocator of the system, which can
//!   use memory again. If a smaller one does not fit any more, the run fails.
//! - The next run of the test gets the same region, and so the same addresses, only if no block of
//!   the last run is left. Otherwise it gets a new one.

use std::{
    alloc::{GlobalAlloc as _, Layout, System},
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    thread,
};

/// Size and alignment of a region.
const SIZE: usize = 64 << 20;

const LAYOUT: Layout = match Layout::from_size_align(SIZE, SIZE) {
    Ok(layout) => layout,
    Err(_) => panic!("the size must be a power of two"),
};

/// Least space after the owners and after each block, and the least alignment. It keeps the end of
/// a block apart from the start of the next one.
const GAP: usize = 16;

/// Has a bit for each multiple of [SIZE] in an address space of 48 bits, which is set if a region
/// starts there. No region starts above it, where the system can still have blocks.
static STARTS: [AtomicU64; 1 << 16] = [const { AtomicU64::new(0) }; 1 << 16];

thread_local! {
    /// Where the next block of the run on this thread starts, before it is aligned. It is null if
    /// no run uses the thread.
    static NEXT: Cell<*mut u8> = const { Cell::new(ptr::null_mut()) };

    /// Whether a block that is smaller than a region did not fit since the last call of
    /// [Region::lend]. An allocator cannot fail the run itself, because it must not unwind.
    static FULL: Cell<bool> = const { Cell::new(false) };

    /// The region of the last run that this thread started.
    static LAST: Cell<Option<Region>> = const { Cell::new(None) };
}

/// Returns the word and the bit of [STARTS] for an address, or [None] if the table does not reach
/// it.
///
/// The allocator looks up every block that it frees and must not unwind.
fn place(address: usize) -> Option<(&'static AtomicU64, u64)> {
    let number = address / SIZE;
    Some((STARTS.get(number / 64)?, 1 << (number % 64)))
}

/// The memory of one run. It starts with the number of its owners, which are this value and every
/// block in it. The last owner frees it, because a block can outlive the run.
pub struct Region(NonNull<u8>);

// SAFETY: The region is plain memory, and its owners are counted with atomic operations.
unsafe impl Send for Region {}

impl Region {
    /// Returns the region of the last run, or a new one if a block of that run is still in use.
    pub fn get() -> Self {
        let last = LAST.take().filter(Self::is_unused);
        last.unwrap_or_else(Self::new)
    }

    /// Returns whether no block of the region is in use.
    fn is_unused(&self) -> bool {
        // SAFETY: The counter is at the start of the region.
        let owners = unsafe { self.0.cast::<AtomicUsize>().as_ref() };
        owners.load(Ordering::Acquire) == 1
    }

    /// Keeps the region for the next run of this thread.
    pub fn keep(self) {
        LAST.set(Some(self));
    }

    fn new() -> Self {
        // SAFETY: The layout is not empty.
        let start = NonNull::new(unsafe { System.alloc(LAYOUT) }).expect("out of memory");
        let Some((word, bit)) = place(start.addr().get()) else {
            // SAFETY: The memory is from this allocator and has this layout.
            unsafe { System.dealloc(start.as_ptr(), LAYOUT) };
            panic!("the table of regions does not reach {start:?}");
        };
        // SAFETY: The region is new, aligned and larger than the counter.
        unsafe { start.cast().write(AtomicUsize::new(1)) };
        word.fetch_or(bit, Ordering::Relaxed);
        Self(start)
    }

    /// Runs on memory of the region, from its start. Once `run` returns or unwinds, the thread
    /// takes no more blocks from it.
    ///
    /// # Panics
    ///
    /// Panics if the thread already runs on a region, or if a block of an earlier run is still in
    /// use, because the region would give out its memory again. Panics after the run if the region
    /// was too small for it.
    pub fn lend<T>(&mut self, run: impl FnOnce() -> T) -> T {
        struct End;

        impl Drop for End {
            fn drop(&mut self) {
                NEXT.set(ptr::null_mut());
            }
        }

        assert!(NEXT.get().is_null(), "the thread already runs on a region");
        assert!(self.is_unused(), "a block of the region is still in use");
        FULL.set(false);
        let end = End;
        // SAFETY: The region is larger than the counter and the gap.
        NEXT.set(unsafe { self.0.add(GAP) }.as_ptr());
        let value = run();
        drop(end);
        assert!(!FULL.get(), "the run needs more than {SIZE} bytes");
        value
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: This value is an owner.
        unsafe { release(self.0.as_ptr()) };
    }
}

/// Removes one owner of a region.
///
/// # Safety
///
/// `start` must be the start of a region, and the caller must give up an owner of it.
unsafe fn release(start: *mut u8) {
    // SAFETY: The region is live, because the caller is an owner.
    let owners = unsafe { &*start.cast::<AtomicUsize>() };
    if owners.fetch_sub(1, Ordering::AcqRel) == 1 {
        if let Some((word, bit)) = place(start.addr()) {
            word.fetch_and(!bit, Ordering::Relaxed);
        }
        // SAFETY: [Region::new] allocated it with this layout, and no owner is left.
        unsafe { System.dealloc(start, LAYOUT) };
    }
}

/// Returns a new block from the region of this thread. Returns null if the thread has none or if
/// the block does not fit.
pub fn allocate(layout: Layout) -> *mut u8 {
    let next = NEXT.get();
    if next.is_null() {
        return next;
    }
    let used = next.addr() % SIZE;
    let at = used.next_multiple_of(layout.align().max(GAP));
    let end = at.saturating_add(layout.size()).saturating_add(GAP);
    if end >= SIZE {
        FULL.set(FULL.get() || layout.size() < SIZE);
        return ptr::null_mut();
    }

    // SAFETY: The region is live, because [Region::lend] borrows it and is not done. All of these
    // addresses are inside it, and the counter is at its start.
    unsafe {
        let start = next.sub(used);
        NEXT.set(start.add(end));
        (*start.cast::<AtomicUsize>()).fetch_add(1, Ordering::Relaxed);
        start.add(at)
    }
}

/// Returns whether the region around an address exists.
fn exists(address: usize) -> bool {
    place(address).is_some_and(|(word, bit)| word.load(Ordering::Relaxed) & bit != 0)
}

/// Takes back a block if it is from a region, and returns whether it is. Any thread may call this.
///
/// # Safety
///
/// The caller must own the block, and must not use it again if this returns true.
pub unsafe fn free(block: *mut u8) -> bool {
    if !exists(block.addr()) {
        return false;
    }
    // SAFETY: The block is an owner of the region around it, which starts at a multiple of its
    // size.
    unsafe { release(block.sub(block.addr() % SIZE)) };
    true
}

#[test]
fn blocks_follow_each_other_and_share_no_memory() {
    let mut region = Region::new();
    let start = region.0.addr().get();
    let layouts = [(1, 1), (24, 8), (0, 1), (100, 64), (8, 8)];
    let layouts = layouts.map(|(size, align)| Layout::from_size_align(size, align).unwrap());
    let blocks = region.lend(|| layouts.map(allocate));
    assert_eq!(
        blocks.map(|block| block.addr() - start),
        [16, 48, 96, 128, 256]
    );

    // A block that is free does not come back.
    let [first, others @ ..] = blocks;
    // SAFETY: The block is not used again.
    assert!(unsafe { free(first) });
    for block in others {
        // SAFETY: As above.
        assert!(unsafe { free(block) });
    }
    assert!(exists(start));
    drop(region);
}

/// The largest block ends before the gap at the end of the region. A larger one comes from the
/// system if it is not smaller than a region, and else fails the run, also if the run frees all of
/// its blocks.
#[test]
fn block_that_does_not_fit_is_refused() {
    let layout = |size| Layout::from_size_align(size, 1).unwrap();
    let run = |sizes: [usize; 2]| {
        let mut given = [false; 2];
        let run = || {
            given = sizes.map(|size| {
                let block = allocate(layout(size));
                // SAFETY: The block is not used again.
                !block.is_null() && unsafe { free(block) }
            });
        };
        let ends = catch_unwind(AssertUnwindSafe(|| Region::new().lend(run))).is_ok();
        (given, ends)
    };
    let largest = SIZE - 2 * GAP - 1;
    assert_eq!(run([largest, SIZE]), ([true, false], true));
    assert_eq!(run([isize::MAX as usize, 1]), ([false, true], true));
    assert_eq!(run([largest + 1, 1]), ([false, true], false));
    assert_eq!(run([largest, 1]), ([true, false], false));

    // A thread without a run has no region.
    assert!(allocate(layout(1)).is_null());
}

/// The last owner can be a block that another thread frees after the run. The next run gets another
/// region.
#[test]
fn block_can_outlive_its_run() {
    let mut region = Region::get();
    let start = region.0.addr().get();
    let block = region.lend(|| vec![7u8; 64]);
    assert_eq!(block.as_ptr().addr() / SIZE, start / SIZE);
    region.keep();
    let next = Region::get();
    assert_ne!(next.0.addr().get(), start);
    assert!(exists(start));
    assert_eq!(block, [7; 64]);
    thread::spawn(move || drop(block)).join().unwrap();
}

/// A second run on the same region would get the memory of the block that is left. It starts only
/// once that block is free, and then from the start of the region.
#[test]
fn region_with_a_block_in_use_is_not_lent_again() {
    let mut region = Region::new();
    let block = region.lend(|| vec![7u8; 64]);
    let address = block.as_ptr().addr();
    let mut ran = false;
    let second = catch_unwind(AssertUnwindSafe(|| region.lend(|| ran = true)));
    assert!(second.is_err() && !ran);
    assert_eq!(block, [7; 64]);

    drop(block);
    let block = region.lend(|| vec![8u8; 64]);
    assert_eq!(block.as_ptr().addr(), address);
}

/// The thread does not use the region after a run that unwinds, and a run cannot start another one.
#[test]
fn region_is_not_used_after_an_unwind() {
    let mut first = Region::new();
    let mut second = Region::new();
    for nested in [false, true] {
        let mut ran = false;
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            first.lend(|| {
                if nested {
                    second.lend(|| ran = true);
                }
                resume_unwind(Box::new(()));
            });
        }));
        assert!(unwound.is_err() && !ran);
        assert!(NEXT.get().is_null());
    }
}

/// A block of the system can be above the addresses that the table holds.
#[test]
fn address_outside_of_the_table_is_in_no_region() {
    let end = STARTS.len() * 64 * SIZE;
    assert_eq!(end, 1 << 48);
    let (word, bit) = place(end - 1).unwrap();
    assert!(ptr::eq(word, STARTS.last().unwrap()));
    assert_eq!(bit, 1 << 63);
    for address in [end, usize::MAX] {
        assert!(place(address).is_none());
        assert!(!exists(address));
    }
}
