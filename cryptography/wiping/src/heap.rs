//! Checks that every heap block is clear of secrets when it is freed.
//!
//! The global allocator of the test binary copies each block that it frees or replaces into a log.

use crate::{
    cases,
    scan::{PASSES, Secret, Setup, differing, read},
    wrap::{OwnsHeap, Wrap},
};
use commonware_cryptography::{
    Blake3,
    blake3::XofReader,
    secret::{self, Stack, scrubbed},
    transcript::{self, Hasher as _, Transcript, Version},
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    ptr, thread,
};
use zeroize::{Zeroize, Zeroizing};

/// Bytes that the log of one run can hold.
const CAPACITY: usize = 8 << 20;

/// Where this thread logs the blocks that it frees.
#[derive(Clone, Copy)]
struct Log {
    /// Start of a buffer of [CAPACITY] bytes, or null if the thread does not log.
    start: *mut MaybeUninit<u8>,
    /// Bytes of all blocks so far, including those that did not fit.
    len: usize,
}

thread_local! {
    static LOG: Cell<Log> = const { Cell::new(Log { start: ptr::null_mut(), len: 0 }) };
}

struct Recorder;

impl Recorder {
    fn logs() -> bool {
        !LOG.get().start.is_null()
    }

    /// Copies a block to the log of this thread.
    ///
    /// # Safety
    ///
    /// `block` must be valid for reads of `len` bytes, which can be uninitialized.
    unsafe fn log(block: *const u8, len: usize) {
        let log = LOG.get();
        if log.len + len <= CAPACITY {
            // SAFETY: The caller provides the block, the log has space for it, and the two are
            // different allocations. Copying as [MaybeUninit] allows uninitialized bytes.
            unsafe { ptr::copy_nonoverlapping(block.cast(), log.start.add(log.len), len) };
        }
        LOG.set(Log {
            len: log.len + len,
            ..log
        });
    }
}

// SAFETY: Every block comes from and returns to [System] with the layout of the caller.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if Self::logs() {
            // A cleared block cannot show what an earlier owner of the memory left in it.
            // SAFETY: The caller upholds the contract of [GlobalAlloc].
            return unsafe { System.alloc_zeroed(layout) };
        }
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if Self::logs() {
            // SAFETY: The caller still owns the block of `layout.size()` bytes.
            unsafe { Self::log(block, layout.size()) };
        }
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        unsafe { System.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if Self::logs() {
            // The system allocator frees the old block if it moves the contents.
            // SAFETY: The caller still owns the block of `layout.size()` bytes.
            unsafe { Self::log(block, layout.size()) };
        }
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        unsafe { System.realloc(block, layout, size) }
    }
}

#[global_allocator]
static RECORDER: Recorder = Recorder;

/// Returns the contents of every block that `run` frees, in order.
fn freed(run: impl FnOnce() + Send) -> Vec<u8> {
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
    assert!(len <= CAPACITY, "the log needs {len} bytes");
    read(start, len).unwrap()
}

/// Returns how many bytes of freed blocks depend on the secret, over the whole life of a case.
pub fn residue(setup: &Setup) -> usize {
    differing(PASSES, |secret| freed(|| setup(secret)())).len()
}

/// Holds the outputs of a transcript on the heap.
fn outputs<H: transcript::Hasher>() -> Setup {
    Box::new(|secret| {
        let mut transcript = Box::new(Transcript::<H>::new(b"wiping", Version::V1));
        transcript.commit(&secret[..]);
        Box::new(move || {
            black_box(Box::new(transcript.fork(b"fork")));
            black_box(Box::new(transcript.noise(b"noise")));
            black_box(Box::new(Zeroizing::new(transcript.summarize())));
        })
    })
}

#[test]
fn freed_blocks_hold_no_secret() {
    let mut cases: Vec<_> = cases::all()
        .into_iter()
        .map(|case| (format!("{} {}", case.subject, case.call), case.scrubbed))
        .collect();
    macro_rules! outputs {
        ($($hasher:ty),* $(,)?) => {
            $(cases.push((stringify!($hasher).into(), outputs::<$hasher>()));)*
        };
    }
    outputs!(
        commonware_cryptography_blake3::Blake3,
        commonware_cryptography_keccak::Sha3_256,
        commonware_cryptography_keccak::Keccak256,
        commonware_cryptography::Blake3,
        commonware_cryptography::Sha3_256,
        commonware_cryptography::Keccak256,
    );
    let failures: Vec<_> = cases
        .iter()
        .map(|(name, setup)| (name, residue(setup)))
        .filter(|(_, bytes)| *bytes > 0)
        .collect();
    assert!(
        failures.is_empty(),
        "secret bytes in freed blocks: {failures:#?}"
    );
}

#[test]
fn check_finds_a_freed_copy() {
    let setup: Setup = Box::new(|secret| {
        let secret = Zeroizing::new(*secret);
        Box::new(move || {
            black_box(secret.to_vec());
        })
    });
    assert!(residue(&setup) >= size_of::<Secret>());
}

/// The byte that fills the values of [secrets_wipe_their_block].
const FILL: u8 = 0xaa;

/// Returns whether a freed block of `size` bytes or more still holds [FILL].
fn holds_fill(freed: &[u8], size: usize) -> bool {
    assert!(freed.len() >= size, "the block was not freed");
    freed.windows(8).any(|bytes| bytes == [FILL; 8])
}

/// A block holds zeros in every byte when it is freed, however its [secret::Secret] ends.
#[test]
fn secrets_wipe_their_block() {
    /// Has padding after its first field.
    struct Padded(#[expect(unused)] u8, #[expect(unused)] [u128; 2]);

    /// Unwinds when it drops.
    struct Panics(#[expect(unused)] [u8; 32]);

    impl Drop for Panics {
        fn drop(&mut self) {
            resume_unwind(Box::new(()));
        }
    }

    fn wrap<T>(value: T) -> secret::Secret<T> {
        scrubbed(Stack::bytes::<4096>(), |scrub| {
            secret::Secret::new(scrub, value)
        })
    }

    // Filling a slot of the type sets its padding as well.
    let padded = || {
        let mut value = MaybeUninit::<Padded>::uninit();
        // SAFETY: The write stays within the slot, and any bytes are valid for [MaybeUninit].
        unsafe { value.as_mut_ptr().write_bytes(FILL, 1) };
        value
    };
    let dropped = freed(|| drop(wrap([FILL; 32])));
    assert!(!holds_fill(&dropped, 32));
    let with_padding = freed(|| drop(wrap(padded())));
    assert!(!holds_fill(&with_padding, size_of::<Padded>()));
    let unwound = freed(|| {
        let secret = wrap(Panics([FILL; 32]));
        assert!(catch_unwind(AssertUnwindSafe(|| drop(secret))).is_err());
    });
    assert!(!holds_fill(&unwound, 32));
    let unwrapped = freed(|| {
        let secret = wrap([FILL; 32]);
        scrubbed(Stack::bytes::<4096>(), |scrub| {
            black_box(secret.expose_unwrap(scrub));
        });
    });
    assert!(!holds_fill(&unwrapped, 32));

    // A plain box leaves the bytes behind.
    assert!(holds_fill(
        &freed(|| drop(black_box(Box::new([FILL; 32])))),
        32
    ));
}

/// Dropping a transcript must clear memory that its hasher owns.
#[test]
fn transcript_clears_the_heap_memory_of_its_hasher() {
    let setup: Setup = Box::new(|secret| {
        let mut transcript = Some(Transcript::<Wrap<Blake3, OwnsHeap>>::new(
            b"wiping",
            Version::V1,
        ));
        transcript.as_mut().unwrap().append(&secret[..]);
        Box::new(move || {
            black_box(&mut transcript);
            transcript = None;
        })
    });
    assert_eq!(residue(&setup), 0);
}

/// A BLAKE3 reader that keeps its key on the heap and clears it only in [Zeroize::zeroize].
struct HeapReader(Vec<u8>);

impl Zeroize for HeapReader {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl XofReader for HeapReader {
    fn fill(&mut self, dest: &mut [u8]) {
        dest.fill(self.0[0]);
    }
}

#[test]
fn noise_reader_clears_its_heap_memory() {
    let setup: Setup = Box::new(|secret| {
        let mut noise = Some(scrubbed(Blake3::label_stack(0), |scrub| {
            HeapReader(secret.to_vec()).into_rng(scrub)
        }));
        Box::new(move || {
            black_box(&mut noise);
            noise = None;
        })
    });
    assert_eq!(residue(&setup), 0);
}

/// Growing a vector leaves its first block behind, even if the vector is cleared at the end.
#[test]
fn check_finds_a_moved_block() {
    let setup: Setup = Box::new(|secret| {
        let secret = Zeroizing::new(*secret);
        Box::new(move || {
            let mut copy = Zeroizing::new(Vec::with_capacity(secret.len()));
            copy.extend_from_slice(&secret[..]);
            copy.reserve_exact(64 << 10);
            black_box(&copy);
        })
    });
    assert!(residue(&setup) >= size_of::<Secret>());
}
