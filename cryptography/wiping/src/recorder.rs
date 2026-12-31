//! An allocator that records the contents of the blocks that a thread frees.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    fs::File,
    io,
    mem::MaybeUninit,
    os::unix::fs::FileExt as _,
    ptr, thread,
};

/// Fills new blocks.
pub const FILL: u8 = 0xaa;

/// Bytes that the log of one run can hold.
const CAPACITY: usize = 32 << 20;

/// Size of the length that precedes each block in a log.
const HEADER: usize = size_of::<usize>();

/// Length of a log that ran out of space. No entry follows it.
const FULL: usize = usize::MAX;

/// Where a thread logs the blocks that it frees.
///
/// ```text
///     | length | contents | length | contents | unused |
///     ^ start                                 ^ start + len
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
                    entry.cast::<usize>().write_unaligned(layout.size());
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

/// Returns the contents of the blocks that `run` frees on its own thread, in order.
///
/// The result does not include blocks that other threads free.
pub fn freed(run: impl FnOnce() + Send) -> Vec<Vec<u8>> {
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); CAPACITY];
    let start = buffer.as_mut_ptr() as usize;
    let len = thread::scope(|scope| {
        scope
            .spawn(|| {
                LOG.set(Log {
                    start: start as *mut _,
                    len: 0,
                });
                run();
                LOG.replace(Log {
                    start: ptr::null_mut(),
                    len: 0,
                })
                .len
            })
            .join()
            .unwrap()
    });
    assert!(
        len != FULL,
        "the freed blocks need more than {CAPACITY} bytes"
    );

    let log = read(start, len).unwrap();
    let mut rest = &log[..];
    let mut blocks = Vec::new();
    while let Some((size, entry)) = rest.split_first_chunk::<HEADER>() {
        let (block, next) = entry.split_at(usize::from_ne_bytes(*size));
        blocks.push(block.to_vec());
        rest = next;
    }
    blocks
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
