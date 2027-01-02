//! An allocator that records the contents of the blocks that a thread frees.

use crate::region::{self, Region};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::{BTreeMap, HashMap},
    fs::File,
    hint::black_box,
    io,
    mem::MaybeUninit,
    os::unix::fs::FileExt as _,
    ptr, thread,
};

/// Fills new blocks, and marks the addresses in the blocks that [freed] returns.
pub const FILL: u8 = 0xaa;

/// Bytes that the log of one run can hold.
const CAPACITY: usize = 32 << 20;

/// Size of the stack of a run.
pub const STACK: usize = 8 << 20;

/// Size of an address or a length.
const WORD: usize = size_of::<usize>();

/// Size of the address and the length that precede each block in a log.
const HEADER: usize = 2 * WORD;

/// Length of a log that ran out of space. No entry follows it.
const FULL: usize = usize::MAX;

/// Takes the place of the length in the entry of a new block, which has no contents.
///
/// No block is that large.
const NEW: usize = usize::MAX;

/// Where a thread logs the blocks that it allocates and frees.
///
/// ```text
///     | address | NEW | address | length | contents | unused |
///     ^ start                                       ^ start + len
/// ```
#[derive(Clone, Copy)]
struct Log {
    /// Start of a buffer of [CAPACITY] bytes, or null if the thread does not log.
    start: *mut MaybeUninit<u8>,
    /// Size of all entries so far, or [FULL].
    len: usize,
}

thread_local! {
    static LOG: Cell<Log> = const {
        Cell::new(Log {
            start: ptr::null_mut(),
            len: 0,
        })
    };
}

/// Returns the length of a log of `len` bytes with one more block of `size` bytes, or [FULL].
///
/// A full log stays full. The sum saturates, because an allocator must not unwind.
const fn extended(len: usize, size: usize) -> usize {
    let end = len.saturating_add(HEADER).saturating_add(size);
    if end > CAPACITY { FULL } else { end }
}

impl Log {
    /// Returns the log with one more entry for `block`, and copies `size` bytes of it.
    ///
    /// # Safety
    ///
    /// The log must have a buffer, and `block` must be valid for reads of `size` bytes.
    unsafe fn with(self, block: *const u8, length: usize, size: usize) -> Self {
        let end = extended(self.len, size);
        if end != FULL {
            // SAFETY: The log has space for the entry, and the caller provides the block, which is
            // another allocation. Copying as [MaybeUninit] allows uninitialized bytes.
            unsafe {
                let entry = self.start.add(self.len);
                entry
                    .cast::<[usize; 2]>()
                    .write_unaligned([block.addr(), length]);
                ptr::copy_nonoverlapping(block.cast(), entry.add(HEADER), size);
            }
        }
        Self { len: end, ..self }
    }
}

struct Recorder;

// SAFETY: Every block comes from a region or, with the layout of the caller, from [System], and
// returns there. Neither path unwinds. The other methods keep their default, which allocates and
// frees through these two.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut block = region::allocate(layout);
        if block.is_null() {
            // SAFETY: The caller upholds the contract of [GlobalAlloc].
            block = unsafe { System.alloc(layout) };
        }
        if layout.size() < CAPACITY && !block.is_null() {
            // A new block can hold what an earlier owner of the memory left in it. Every thread
            // fills its blocks, because a run can free a block that a thread pool allocated. The
            // buffer of a log is left out for speed.
            //
            // SAFETY: The block is new and has `layout.size()` bytes.
            unsafe { block.write_bytes(FILL, layout.size()) };
        }
        let log = LOG.get();
        if !log.start.is_null() && !block.is_null() {
            // SAFETY: The log has a buffer, and the entry takes no bytes from the block.
            LOG.set(unsafe { log.with(block, NEW, 0) });
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let log = LOG.get();
        if !log.start.is_null() {
            // SAFETY: The log has a buffer, and the caller still owns the block.
            LOG.set(unsafe { log.with(block, layout.size(), layout.size()) });
        }
        // SAFETY: The caller upholds the contract of [GlobalAlloc]. A block that is from no region
        // is from [System].
        unsafe {
            if !region::free(block) {
                System.dealloc(block, layout);
            }
        }
    }
}

#[global_allocator]
static RECORDER: Recorder = Recorder;

/// Reads memory of this process through the kernel.
///
/// A block can have bytes that hold no Rust value, so a reference to them would not be sound.
pub fn read(address: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    File::open("/proc/self/mem")?.read_exact_at(&mut bytes, address as u64)?;
    Ok(bytes)
}

/// Returns the ranges that the blocks cover, as the end of each range by its start.
///
/// Blocks can overlap, because memory outside of a [Region] is used again. Blocks that overlap or
/// touch form one range, and a range includes its end.
///
/// ```text
///     block 1     |-----------------|
///     block 2          |---|
///     block 3                           |---|
///     range       |-----------------|   |---|
/// ```
fn ranges(blocks: impl Iterator<Item = (usize, usize)>) -> BTreeMap<usize, usize> {
    let mut ends = BTreeMap::new();
    for (start, size) in blocks {
        let end = ends.entry(start).or_insert(start);
        *end = (*end).max(start + size);
    }
    let mut ranges = BTreeMap::<usize, usize>::new();
    for (start, end) in ends {
        match ranges.last_entry() {
            Some(mut last) if start <= *last.get() => {
                let furthest = (*last.get()).max(end);
                last.insert(furthest);
            }
            _ => {
                ranges.insert(start, end);
            }
        }
    }
    ranges
}

/// Returns whether one of the `ranges` holds `address`.
fn within(ranges: &BTreeMap<usize, usize>, address: usize) -> bool {
    let range = ranges.range(..=address).next_back();
    range.is_some_and(|(_, end)| address <= *end)
}

/// A block that a run freed.
#[derive(Clone, Copy)]
struct Freed {
    start: usize,
    size: usize,
    /// Number of blocks that the run had freed when it allocated this one. It is zero if another
    /// thread allocated the block, or if it is older than the run. Such a block counts as live from
    /// the start of the run.
    born: usize,
}

/// Returns the blocks that a log says were freed, and their contents.
fn parse(log: &[u8]) -> (Vec<Freed>, Vec<&[u8]>) {
    let mut rest = log;
    let mut contents = Vec::new();
    let mut blocks = Vec::new();
    let mut born = HashMap::new();
    while let Some((header, entry)) = rest.split_first_chunk::<HEADER>() {
        let [start, size] =
            [0, WORD].map(|at| usize::from_ne_bytes(header[at..][..WORD].try_into().unwrap()));
        if size == NEW {
            born.insert(start, blocks.len());
            rest = entry;
            continue;
        }
        let (block, next) = entry.split_at(size);
        blocks.push(Freed {
            start,
            size,
            born: born.remove(&start).unwrap_or(0),
        });
        contents.push(block);
        rest = next;
    }
    (blocks, contents)
}

/// Returns the distance of `address` from the start of the block that it points into, for a word in
/// block `holder`. `blocks` holds every block in the order of the frees.
///
/// Memory outside of a [Region] is used again, so more than one block can hold an address. The one
/// that was live when the holder was freed is the target, wherever other blocks started at another
/// time:
///
/// ```text
///     freed
///     0       earlier             |--x---|
///     1       holder      |x|
///     2       target               |-----x-----------|
///     3       later                      |x----|          born after the holder was freed
/// ```
///
/// A block holds its end too. The first live block in the order of the frees that holds the address
/// is the target, because a block without a birth in the log can only have used that memory later.
/// Only if the address is the end of that block and another live block starts there, it is the
/// start of the second.
///
/// If no such block was live, the word outlived its target, or the run does not free the target. An
/// address at which any block starts then has distance zero, because such a word mostly points to
/// the start, and another block in that memory must not change what it reads as. Otherwise the rule
/// takes the last block that holds the address and was freed before the holder, and then the first
/// after it.
fn distance(blocks: &[Freed], holder: usize, address: usize) -> Option<usize> {
    let holds = |block: &&Freed| (block.start..=block.start + block.size).contains(&address);
    let (before, after) = blocks.split_at(holder);
    let mut live = after
        .iter()
        .filter(|block| block.born <= holder)
        .filter(holds);
    if let Some(first) = live.next() {
        let ends = first.start != address && first.start + first.size == address;
        if ends && live.any(|block| block.start == address) {
            return Some(0);
        }
        return Some(address - first.start);
    }
    if blocks.iter().any(|block| block.start == address) {
        return Some(0);
    }
    before
        .iter()
        .rfind(holds)
        .or_else(|| after.iter().find(holds))
        .map(|block| address - block.start)
}

/// Returns the contents of the blocks that `run` frees on its own thread, in order.
///
/// The result does not include blocks that other threads free.
///
/// Addresses change between runs that do the same. A word that points into one of the blocks or the
/// stack of the run, or to its end, therefore reads as its distance from the start of that block
/// (see [distance]), or from the low end of the stack. The distance is combined with the fill bytes
/// by exclusive or, so the start of a block reads as if the word was never written:
///
/// ```text
///     address     freed                      returned
///     0x7f20c0    07 00                      07 00
///     0x7f20e0    c0207f0000000000 01..      aaaaaaaaaaaaaaaa 01..
///     0x7f2100    c1207f0000000000           abaaaaaaaaaaaaaa
/// ```
///
/// A distance that depends on the secret stays visible this way. Which block a word points to does
/// not.
pub fn freed(run: impl FnOnce() + Send) -> Vec<Vec<u8>> {
    let (log, top) = record(run);
    let (mut blocks, contents) = parse(&log);

    // The stack outlives every block.
    blocks.push(Freed {
        start: top - STACK,
        size: STACK,
        born: 0,
    });
    let ranges = ranges(blocks.iter().map(|block| (block.start, block.size)));
    contents
        .into_iter()
        .enumerate()
        .map(|(holder, block)| {
            let mut block = block.to_vec();
            for word in block.as_chunks_mut::<WORD>().0 {
                let address = usize::from_ne_bytes(*word);
                if within(&ranges, address)
                    && let Some(distance) = distance(&blocks, holder, address)
                {
                    *word = (usize::from_ne_bytes([FILL; WORD]) ^ distance).to_ne_bytes();
                }
            }
            block
        })
        .collect()
}

/// Runs `run` on a thread of its own, and returns the log of that thread and an address above the
/// frames of the run.
///
/// The blocks are in a [Region]. The next run from the same thread gets the same one if no block of
/// this run is left. Its stack can be at another address. A word that holds part of such an address
/// then changes between runs, which shows a part that nothing wrote.
fn record(run: impl FnOnce() + Send) -> (Vec<u8>, usize) {
    #[inline(never)]
    fn call(run: impl FnOnce()) {
        run();
    }

    let mut buffer = vec![MaybeUninit::<u8>::uninit(); CAPACITY];
    let start = buffer.as_mut_ptr() as usize;
    let mut region = Region::get();
    let (len, top) = thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                // The run gets a frame of its own, so its stack is below this value.
                let top = 0u8;
                let top = black_box(&raw const top).addr();
                LOG.set(Log {
                    start: start as *mut _,
                    len: 0,
                });
                region.lend(|| call(run));
                let log = LOG.replace(Log {
                    start: ptr::null_mut(),
                    len: 0,
                });
                (log.len, top)
            })
            .unwrap()
            .join()
            .unwrap()
    });
    assert!(len != FULL, "the log needs more than {CAPACITY} bytes");
    region.keep();
    (read(start, len).unwrap(), top)
}

/// The second block is allocated after the first one is freed.
#[test]
fn births_of_a_run_are_logged() {
    let (log, _) = record(|| {
        drop(black_box(vec![1u8; 8]));
        drop(black_box(vec![2u8; 16]));
    });
    let born: Vec<_> = parse(&log)
        .0
        .iter()
        .map(|block| (block.size, block.born))
        .collect();
    assert_eq!(born, [(8, 0), (16, 1)]);
}

/// A small block never gets the memory of an earlier one of the run, and the next run from the same
/// thread gets the same addresses once nothing of this one is left. The allocator of the system
/// would use the first block again, and its state depends on other threads.
#[test]
fn runs_get_the_same_blocks() {
    let run = |kept: &mut Option<Vec<u8>>| {
        let mut addresses = [0; 2];
        freed(|| {
            addresses = addresses.map(|_| {
                let block = black_box(vec![1u8; 24]);
                block.as_ptr().addr()
            });
            *kept = Some(vec![2u8; 24]);
        });
        addresses
    };
    let mut kept = None;
    let [first, second] = run(&mut kept);
    assert_ne!(first, second);
    drop(kept.take());
    assert_eq!(run(&mut kept), [first, second]);

    // The block that is left keeps its memory.
    let others = run(&mut None);
    assert_ne!(others, [first, second]);
    assert_eq!(kept.unwrap(), [2; 24]);
}

/// A block holds the start, the middle and the end of another one, and an address on the stack.
#[test]
fn addresses_are_replaced() {
    let run = || {
        freed(|| {
            let local = 0u8;
            let target = vec![7u8; 2];
            let start = target.as_ptr().addr();
            let stack = (&raw const local).addr();
            black_box(vec![start, start + 1, start + 2, stack, 1]);
            drop(black_box(target));
        })
    };
    let blocks = run();
    let fill = usize::from_ne_bytes([FILL; WORD]);
    let [owner, target] = &blocks[..] else {
        panic!("the run frees two blocks");
    };
    let words: Vec<_> = owner
        .as_chunks::<WORD>()
        .0
        .iter()
        .map(|word| usize::from_ne_bytes(*word))
        .collect();
    let [start, middle, end, stack, data] = words[..] else {
        panic!("the block holds five words");
    };
    assert_eq!([start, middle, end, data], [fill, fill ^ 1, fill ^ 2, 1]);
    assert_eq!(target, &[7; 2]);

    // The local is at the same distance from the low end of the stack in every run.
    assert!((stack ^ fill) < STACK);
    assert_eq!(run(), blocks);
}

#[test]
fn blocks_that_overlap_or_touch_form_one_range() {
    let blocks = [(100, 50), (100, 10), (110, 10), (150, 5), (200, 10)];
    assert_eq!(
        ranges(blocks.into_iter()),
        BTreeMap::from([(100, 155), (200, 210)])
    );
}

#[test]
fn ranges_hold_their_blocks_and_ends() {
    let ranges = ranges([(1000, 512), (1128, 64), (2000, 8)].into_iter());
    assert!(!within(&ranges, 999));
    assert!(within(&ranges, 1000) && within(&ranges, 1512));
    assert!(!within(&ranges, 1513) && !within(&ranges, 1999));
    assert!(within(&ranges, 2008));
}

/// Returns blocks from their start, size and birth.
fn blocks<const N: usize>(blocks: [(usize, usize, usize); N]) -> [Freed; N] {
    blocks.map(|(start, size, born)| Freed { start, size, born })
}

/// Other blocks in the memory of the target do not move the start that a word into it is measured
/// from, even if they start where the word points to.
#[test]
fn distance_is_from_the_block_that_was_live() {
    let blocks = blocks([(1128, 64, 0), (2000, 8, 0), (1000, 512, 1), (1128, 64, 3)]);
    assert_eq!(distance(&blocks, 1, 1032), Some(32));
    assert_eq!(distance(&blocks, 1, 1128), Some(128));
    assert_eq!(distance(&blocks, 1, 1160), Some(160));
    assert_eq!(distance(&blocks, 1, 1512), Some(512));
    assert_eq!(distance(&blocks, 1, 1513), None);

    // The holder points into itself.
    assert_eq!(distance(&blocks, 1, 2004), Some(4));
}

#[test]
fn distance_of_a_word_that_outlived_its_target() {
    // The last block that was freed before the holder counts, and not one that is born later.
    let blocks = blocks([
        (1000, 512, 0),
        (1128, 64, 1),
        (2000, 8, 0),
        (1064, 128, 3),
        (3000, 64, 4),
    ]);
    assert_eq!(distance(&blocks, 2, 1160), Some(32));
    assert_eq!(distance(&blocks, 2, 1032), Some(32));

    // The start of any block has distance zero.
    assert_eq!(distance(&blocks, 2, 1064), Some(0));
    assert_eq!(distance(&blocks, 2, 1128), Some(0));

    // Only a later block holds the address.
    assert_eq!(distance(&blocks, 2, 3032), Some(32));
}

/// The log has no birth for a block that another thread allocated, so it counts as live from the
/// start, also for a word that was freed before the block existed.
#[test]
fn distance_into_a_block_without_a_birth() {
    let blocks = blocks([(1000, 512, 0), (2000, 8, 0), (1128, 64, 0)]);
    assert_eq!(distance(&blocks, 1, 1160), Some(32));
    assert_eq!(distance(&blocks, 1, 1032), Some(32));
}

#[test]
fn distance_where_two_live_blocks_touch() {
    let blocks = blocks([(2000, 8, 0), (1000, 128, 0), (1128, 512, 0)]);
    assert_eq!(distance(&blocks, 0, 1127), Some(127));
    assert_eq!(distance(&blocks, 0, 1128), Some(0));
    assert_eq!(distance(&blocks, 0, 1256), Some(128));
}

/// A block without a birth starts inside the target, in memory that it got after the target was
/// freed. The word still points into the target, which is freed first.
#[test]
fn distance_into_a_target_whose_memory_another_thread_uses_later() {
    let blocks = blocks([(2000, 8, 0), (1000, 512, 0), (1128, 64, 0)]);
    assert_eq!(distance(&blocks, 0, 1000), Some(0));
    assert_eq!(distance(&blocks, 0, 1128), Some(128));
    assert_eq!(distance(&blocks, 0, 1512), Some(512));
}

/// A block without a birth lies across the end of the target. A word that points to that end still
/// points into the target.
#[test]
fn distance_to_the_end_of_a_target_whose_memory_another_thread_uses_later() {
    let blocks = blocks([(2000, 8, 0), (1024, 512, 0), (1472, 128, 0)]);
    assert_eq!(distance(&blocks, 0, 1088), Some(64));
    assert_eq!(distance(&blocks, 0, 1536), Some(512));

    let blocks = self::blocks([(2000, 8, 0), (1000, 128, 0), (1120, 64, 0)]);
    assert_eq!(distance(&blocks, 0, 1128), Some(128));
}

/// The memory of the first block is used again before the second one is freed, and after it.
#[test]
fn log_tells_when_a_block_is_born() {
    let mut log = Vec::new();
    let mut entry = |start: usize, length: usize, contents: &[u8]| {
        log.extend([start, length].map(usize::to_ne_bytes).as_flattened());
        log.extend(contents);
    };
    entry(3000, NEW, &[]);
    entry(1000, 2, &[1, 2]);
    entry(1000, NEW, &[]);
    entry(3000, 1, &[3]);
    entry(1000, 1, &[4]);
    entry(1000, NEW, &[]);
    entry(1000, 0, &[]);
    let (blocks, contents) = parse(&log);
    let blocks: Vec<_> = blocks
        .iter()
        .map(|block| (block.start, block.size, block.born))
        .collect();
    assert_eq!(
        blocks,
        [(1000, 2, 0), (3000, 1, 0), (1000, 1, 1), (1000, 0, 3)]
    );
    assert_eq!(contents, [&[1, 2][..], &[3], &[4], &[]]);
}

#[test]
fn full_log_stays_full() {
    // The last entry can end exactly at the end of the log.
    assert_eq!(extended(0, CAPACITY - HEADER), CAPACITY);
    assert_eq!(extended(0, CAPACITY - HEADER + 1), FULL);
    assert_eq!(extended(CAPACITY, 0), FULL);

    // A later block does not fit even if it is small, and no size wraps around.
    assert_eq!(extended(FULL, 0), FULL);
    assert_eq!(extended(HEADER, usize::MAX), FULL);
}

/// A run can free a block that a thread pool allocated. The unused part of it must not show what
/// that thread freed before.
#[test]
fn blocks_of_other_threads_are_filled() {
    let block = thread::spawn(|| {
        drop(black_box(vec![7u8; 64]));
        Vec::<u8>::with_capacity(64)
    })
    .join()
    .unwrap();
    assert_eq!(freed(|| drop(black_box(block))), [[FILL; 64]]);
}
