//! Memory that a run does not share with other runs.
//!
//! The allocator of the system keeps its state between runs and gives each new thread one of
//! several parts of the heap. Which one a run gets, and where its blocks are, then depends on the
//! other tests of the process. The functions of that allocator also leave such addresses on the
//! stack, where the unwritten part of a value picks them up. So two runs with one secret would
//! differ.
//!
//! The blocks of a run come one after the other from a region of its own instead, and a run uses no
//! memory twice. The runs of one test get the same region, so their blocks have the same addresses:
//!
//! ```text
//!     | owners | block | gap | block | gap | block | gap |   unused   |
//!     ^ multiple of SIZE                                 ^ NEXT       ^ start + SIZE
//! ```

use std::{
    alloc::{GlobalAlloc as _, Layout, System},
    cell::Cell,
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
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
/// starts there.
static STARTS: [AtomicU64; 1 << 16] = [const { AtomicU64::new(0) }; 1 << 16];

thread_local! {
    /// Where the next block of the run on this thread starts, before it is aligned. It is null if
    /// no run uses the thread.
    static NEXT: Cell<*mut u8> = const { Cell::new(ptr::null_mut()) };

    /// The region of the last run that this thread started.
    static LAST: Cell<Option<Region>> = const { Cell::new(None) };
}

/// Returns the word and the bit of [STARTS] for an address.
const fn place(address: usize) -> (&'static AtomicU64, u64) {
    let number = address / SIZE;
    (&STARTS[number / 64], 1 << (number % 64))
}

/// The memory of one run. It starts with the number of its owners, which are this value and every
/// block in it. The last owner frees it, because a block can outlive the run.
pub struct Region(NonNull<u8>);

// SAFETY: The region is plain memory, and its owners are counted with atomic operations.
unsafe impl Sync for Region {}

impl Region {
    /// Returns the region of the last run, or a new one if a block of that run is still in use.
    pub fn get() -> Self {
        let last = LAST.take().filter(|region| {
            // SAFETY: The counter is at the start of the region.
            let owners = unsafe { region.0.cast::<AtomicUsize>().as_ref() };
            owners.load(Ordering::Acquire) == 1
        });
        last.unwrap_or_else(Self::new)
    }

    /// Keeps the region for the next run of this thread.
    pub fn keep(self) {
        LAST.set(Some(self));
    }

    fn new() -> Self {
        // SAFETY: The layout is not empty.
        let start = NonNull::new(unsafe { System.alloc(LAYOUT) }).expect("out of memory");
        // SAFETY: The region is new, aligned and larger than the counter.
        unsafe { start.cast().write(AtomicUsize::new(1)) };
        let (word, bit) = place(start.addr().get());
        word.fetch_or(bit, Ordering::Relaxed);
        Self(start)
    }

    /// Runs on memory of the region. If `run` unwinds, the thread keeps using the region.
    pub fn lend<T>(&self, run: impl FnOnce() -> T) -> T {
        // SAFETY: The region is larger than the counter and the gap.
        NEXT.set(unsafe { self.0.add(GAP) }.as_ptr());
        let value = run();
        NEXT.set(ptr::null_mut());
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
        let (word, bit) = place(start.addr());
        word.fetch_and(!bit, Ordering::Relaxed);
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
        return ptr::null_mut();
    }

    // SAFETY: The region is live, because the run that uses it is an owner. All of these addresses
    // are inside it, and the counter is at its start.
    unsafe {
        let start = next.sub(used);
        NEXT.set(start.add(end));
        (*start.cast::<AtomicUsize>()).fetch_add(1, Ordering::Relaxed);
        start.add(at)
    }
}

/// Returns whether the region around an address exists.
fn exists(address: usize) -> bool {
    let (word, bit) = place(address);
    word.load(Ordering::Relaxed) & bit != 0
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
    let region = Region::new();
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

#[test]
fn block_that_does_not_fit_is_refused() {
    let region = Region::new();
    let layout = |size| Layout::from_size_align(size, 1).unwrap();
    region.lend(|| {
        assert!(allocate(layout(SIZE)).is_null());
        assert!(allocate(layout(isize::MAX as usize)).is_null());
        assert!(allocate(layout(SIZE - 2 * GAP)).is_null());

        // The largest one ends before the gap at the end of the region.
        let block = allocate(layout(SIZE - 2 * GAP - 1));
        assert!(!block.is_null());
        assert!(allocate(layout(1)).is_null());
        // SAFETY: The block is not used again.
        assert!(unsafe { free(block) });
    });

    // A thread without a run has no region.
    assert!(allocate(layout(1)).is_null());
}

/// The last owner can be a block that another thread frees after the run. The next run gets another
/// region.
#[test]
fn block_can_outlive_its_run() {
    let region = Region::get();
    let start = region.0.addr().get();
    let block = region.lend(|| vec![7u8; 64]);
    assert_eq!(block.as_ptr().addr() / SIZE, start / SIZE);
    region.keep();
    let next = Region::get();
    assert_ne!(next.0.addr().get(), start);
    assert!(exists(start));
    assert_eq!(block, [7; 64]);
    std::thread::spawn(move || drop(block)).join().unwrap();
}
