//! An allocator that records the contents of the blocks that a thread frees.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::BTreeMap,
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
const STACK: usize = 8 << 20;

/// Size of an address or a length.
const WORD: usize = size_of::<usize>();

/// Size of the address and the length that precede each block in a log.
const HEADER: usize = 2 * WORD;

/// Length of a log that ran out of space. No entry follows it.
const FULL: usize = usize::MAX;

/// Where a thread logs the blocks that it frees.
///
/// ```text
///     | address | length | contents | address | length | contents | unused |
///     ^ start                                                     ^ start + len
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

struct Recorder;

// SAFETY: Every block comes from and returns to [System] with the layout of the caller. The other
// methods keep their default, which allocates and frees through these two.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        let block = unsafe { System.alloc(layout) };
        if !LOG.get().start.is_null() && !block.is_null() {
            // A new block can hold what an earlier owner of the memory left in it.
            // SAFETY: The block is new and has `layout.size()` bytes.
            unsafe { block.write_bytes(FILL, layout.size()) };
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let log = LOG.get();
        if !log.start.is_null() {
            let end = extended(log.len, layout.size());
            if end != FULL {
                // SAFETY: The caller still owns the block, the log has space for the entry, and the
                // two are different allocations. Copying as [MaybeUninit] allows uninitialized
                // bytes.
                unsafe {
                    let entry = log.start.add(log.len);
                    entry
                        .cast::<[usize; 2]>()
                        .write_unaligned([block as usize, layout.size()]);
                    ptr::copy_nonoverlapping(block.cast(), entry.add(HEADER), layout.size());
                }
            }
            LOG.set(Log { len: end, ..log });
        }
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        unsafe { System.dealloc(block, layout) }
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
/// Blocks can overlap, because freed memory is used again. Blocks that overlap or touch form one
/// range, and a range includes its end.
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

/// Returns the distance of `address` from the start of the block that it points into, for a word in
/// block `holder`. `blocks` holds the start and the size of every block in the order of the frees.
///
/// Freed memory is used again, so more than one block can hold an address:
///
/// ```text
///     freed
///     0       holder      |x|
///     1       target               |------------x-----|
///     2       later                          |--x---|
/// ```
///
/// The rule takes the first block that holds the address and is freed with the holder or after it.
/// If the target was live when the holder was freed, this is the target, because every other such
/// block got that memory later. Without such a block, the rule takes the last block that holds the
/// address and was freed before the holder.
///
/// The log does not say when a block was allocated. For a word that outlived its target, the rule
/// can therefore take a block that got that memory later. For a word whose target the run does not
/// free, it takes a block that had that memory earlier.
///
/// An address at which any block starts has distance zero. A word that outlived its target mostly
/// points to its start, and another block in that memory must not change what the word reads as.
fn distance(blocks: &[(usize, usize)], holder: usize, address: usize) -> Option<usize> {
    if blocks.iter().any(|&(start, _)| start == address) {
        return Some(0);
    }
    let holds = |&&(start, size): &&(usize, usize)| (start..=start + size).contains(&address);
    let (before, after) = blocks.split_at(holder);
    after
        .iter()
        .find(holds)
        .or_else(|| before.iter().rfind(holds))
        .map(|&(start, _)| address - start)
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
    #[inline(never)]
    fn call(run: impl FnOnce()) {
        run();
    }

    let mut buffer = vec![MaybeUninit::<u8>::uninit(); CAPACITY];
    let start = buffer.as_mut_ptr() as usize;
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
                call(run);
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
    assert!(
        len != FULL,
        "the freed blocks need more than {CAPACITY} bytes"
    );

    let log = read(start, len).unwrap();
    let mut rest = &log[..];
    let mut entries = Vec::new();
    while let Some((header, entry)) = rest.split_first_chunk::<HEADER>() {
        let [start, size] =
            [0, WORD].map(|at| usize::from_ne_bytes(header[at..][..WORD].try_into().unwrap()));
        let (block, next) = entry.split_at(size);
        entries.push((start, block));
        rest = next;
    }

    // The stack outlives every block.
    let blocks: Vec<_> = entries
        .iter()
        .map(|(start, block)| (*start, block.len()))
        .chain([(top - STACK, STACK)])
        .collect();
    let ranges = ranges(blocks.iter().copied());
    entries
        .into_iter()
        .enumerate()
        .map(|(holder, (_, block))| {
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

/// A later block in the memory of the target does not move the start that a word into the target is
/// measured from.
#[test]
fn distance_is_from_the_block_that_was_live() {
    let blocks = [(2000, 8), (1000, 512), (1128, 64)];
    assert_eq!(distance(&blocks, 0, 1032), Some(32));
    assert_eq!(distance(&blocks, 0, 1160), Some(160));
    assert_eq!(distance(&blocks, 0, 1512), Some(512));
    assert_eq!(distance(&blocks, 0, 1513), None);

    // The holder points into itself.
    assert_eq!(distance(&blocks, 0, 2004), Some(4));
}

#[test]
fn distance_of_a_word_that_outlived_its_target() {
    // The last block that was freed before the holder counts.
    let blocks = [(1000, 512), (1128, 64), (2000, 8)];
    assert_eq!(distance(&blocks, 2, 1160), Some(32));
    assert_eq!(distance(&blocks, 2, 1032), Some(32));

    // A block that gets the memory after the holder is freed is taken for the target.
    let blocks = [(1000, 512), (2000, 8), (1128, 64), (1064, 128)];
    assert_eq!(distance(&blocks, 1, 1032), Some(32));
    assert_eq!(distance(&blocks, 1, 1160), Some(32));

    // The start of any block has distance zero, whatever else holds it.
    let blocks = [(1000, 512), (1128, 64), (2000, 8)];
    assert_eq!(distance(&blocks, 2, 1128), Some(0));
    assert_eq!(
        distance(&[(2000, 8), (1000, 512), (1128, 64)], 0, 1128),
        Some(0)
    );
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
