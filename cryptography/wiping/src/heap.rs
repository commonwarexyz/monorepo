//! Checks that every heap block is clear of secrets when it is freed.
//!
//! The global allocator of the test binary copies each block that it frees or replaces into a log.

use crate::{
    cases::{self, Case},
    scan::{PASSES, Public, Secret, Setup, differing, read},
    schemes,
    wrap::{Change, OwnsHeap, Wrap},
};
use commonware_cryptography::{
    Blake3,
    blake3::XofReader,
    secret::{self, Stack, scrubbed},
    transcript::{self, Hasher as _, Transcript, Version},
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, UnsafeCell},
    hint::black_box,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    ptr, thread,
};
use zeroize::{Zeroize, Zeroizing};

/// Fills new blocks and the values of [secrets_wipe_their_block].
const FILL: u8 = 0xaa;

/// Bytes that the log of one run can hold.
const CAPACITY: usize = 8 << 20;

/// Where this thread logs the blocks that it frees.
#[derive(Clone, Copy)]
struct Log {
    /// Start of a buffer of [CAPACITY] bytes, or null if the thread does not log.
    start: *mut MaybeUninit<u8>,
    /// Bytes of all blocks so far, including those that did not fit.
    len: usize,
    /// Address of the only block to log, or 0 for every block.
    only: usize,
    /// Address of the newest block.
    newest: usize,
}

impl Log {
    /// Logs every block to a buffer at `start`, or none if it is null.
    const fn new(start: *mut MaybeUninit<u8>) -> Self {
        Self {
            start,
            len: 0,
            only: 0,
            newest: 0,
        }
    }
}

thread_local! {
    static LOG: Cell<Log> = const { Cell::new(Log::new(ptr::null_mut())) };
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
        if log.only != 0 && log.only != block as usize {
            return;
        }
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
        // SAFETY: The caller upholds the contract of [GlobalAlloc].
        let block = unsafe { System.alloc(layout) };
        if Self::logs() && !block.is_null() {
            // A painted block cannot show what an earlier owner of the memory left in it, and it
            // shows every byte that nobody wrote.
            // SAFETY: The block is new and has `layout.size()` bytes.
            unsafe { block.write_bytes(FILL, layout.size()) };
            LOG.set(Log {
                newest: block as usize,
                ..LOG.get()
            });
        }
        block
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

/// Restricts the log of this thread to the block at `address`.
fn watch(address: usize) {
    LOG.set(Log {
        len: 0,
        only: address,
        ..LOG.get()
    });
}

/// Returns the contents of the blocks that `run` frees, in order. A call to [watch] selects one.
fn freed(run: impl FnOnce() + Send) -> Vec<u8> {
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); CAPACITY];
    let start = buffer.as_mut_ptr() as usize;
    let len = thread::scope(|scope| {
        scope
            .spawn(|| {
                LOG.set(Log::new(start as *mut _));
                run();
                LOG.replace(Log::new(ptr::null_mut())).len
            })
            .join()
            .unwrap()
    });
    assert!(len <= CAPACITY, "the log needs {len} bytes");
    read(start, len).unwrap()
}

/// Returns how many bytes of freed blocks depend on the secret, over the whole life of a case.
/// Bytes of a `public` value do not count.
pub fn residue(setup: &Setup, public: Option<&Public>) -> usize {
    differing(PASSES, public, |secret| freed(|| setup(secret)())).len()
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

/// Checks the blocks that each call frees.
fn check(cases: Vec<Case>) {
    let failures: Vec<_> = cases
        .iter()
        .map(|case| {
            let bytes = residue(&case.scrubbed, Some(&case.public));
            (case.subject, &case.call, bytes)
        })
        .filter(|(.., bytes)| *bytes > 0)
        .collect();
    assert!(
        failures.is_empty(),
        "secret bytes in freed blocks: {failures:#?}"
    );
}

#[test]
fn hashers_free_no_secret() {
    check(cases::hashers());
    assert_eq!(
        residue(&outputs::<commonware_cryptography_blake3::Blake3>(), None),
        0
    );
    assert_eq!(
        residue(&outputs::<commonware_cryptography_keccak::Sha3_256>(), None),
        0
    );
    assert_eq!(
        residue(
            &outputs::<commonware_cryptography_keccak::Keccak256>(),
            None
        ),
        0
    );
    assert_eq!(
        residue(&outputs::<commonware_cryptography::Blake3>(), None),
        0
    );
    assert_eq!(
        residue(&outputs::<commonware_cryptography::Sha3_256>(), None),
        0
    );
    assert_eq!(
        residue(&outputs::<commonware_cryptography::Keccak256>(), None),
        0
    );
}

#[test]
fn ml_kem_frees_no_secret() {
    check(schemes::ml_kem::cases());
}

#[test]
fn ml_dsa_frees_no_secret() {
    // The `ml-dsa` crate frees blocks with the public matrix of a key, which it does not expose, so
    // the check cannot tell them from blocks with a secret.
    let mut cases = schemes::ml_dsa::cases();
    cases.retain(|case| !case.subject.starts_with("rustcrypto"));
    check(cases);
}

#[test]
fn wots_c_frees_no_secret() {
    check(schemes::wots_c::cases());
}

#[test]
fn wots_c_profiles_free_no_secret() {
    check(schemes::wots_c::long_chains());
    check(schemes::wots_c::profiles());
}

#[test]
fn check_finds_a_freed_copy() {
    let setup: Setup = Box::new(|secret| {
        let secret = Zeroizing::new(*secret);
        Box::new(move || {
            black_box(secret.to_vec());
        })
    });
    assert!(residue(&setup, None) >= size_of::<Secret>());
}

/// Returns how many bytes of the only freed block are not zero.
fn unwiped(freed: &[u8], size: usize) -> usize {
    assert_eq!(freed.len(), size, "the block was not freed once");
    freed.iter().filter(|&&byte| byte != 0).count()
}

/// A block holds zeros in every byte when it is freed, however its [secret::Secret] ends.
#[test]
fn secrets_wipe_their_block() {
    /// Has padding after its first field. `E` takes no space.
    #[expect(dead_code)]
    struct Padded<E>(u8, [u128; 2], E);

    impl<E> Padded<E> {
        /// Lets [paint] write to a value that its owner lends.
        const fn new(end: E) -> UnsafeCell<Self> {
            const { assert!(size_of::<E>() == 0) }
            UnsafeCell::new(Self(0, [0; 2], end))
        }
    }

    /// Unwinds when it drops.
    struct Unwinds;

    impl Drop for Unwinds {
        fn drop(&mut self) {
            resume_unwind(Box::new(()));
        }
    }

    /// Fills the block that holds `value`, with its padding, and selects it for the log.
    fn paint<E>(value: &UnsafeCell<Padded<E>>) {
        let block = value.get();
        // SAFETY: The cell allows the write, and nothing else borrows the value. Its integers
        // accept any bytes.
        unsafe { block.write_bytes(FILL, 1) };
        let address = block as usize;
        let painted = read(address, size_of::<Padded<E>>()).unwrap();
        assert!(painted.iter().all(|&byte| byte == FILL));
        watch(address);
    }

    fn secret<E>(end: E) -> secret::Secret<UnsafeCell<Padded<E>>> {
        scrubbed(Stack::bytes::<4096>(), |scrub| {
            let secret = secret::Secret::new(scrub, Padded::new(end));
            secret.expose(scrub, paint);
            secret
        })
    }

    const SIZE: usize = size_of::<Padded<()>>();
    let dropped = freed(|| drop(secret(())));
    assert_eq!(unwiped(&dropped, SIZE), 0, "drop");
    let unwound = freed(|| {
        let secret = secret(Unwinds);
        assert!(catch_unwind(AssertUnwindSafe(|| drop(secret))).is_err());
    });
    assert_eq!(unwiped(&unwound, SIZE), 0, "unwinding drop");
    let unwrapped = freed(|| {
        let secret = secret(());
        scrubbed(Stack::bytes::<4096>(), |scrub| {
            black_box(secret.expose_unwrap(scrub));
        });
    });
    assert_eq!(unwiped(&unwrapped, SIZE), 0, "expose_unwrap");

    // A plain box leaves every byte behind.
    let plain = freed(|| {
        let plain = Box::new(Padded::new(()));
        paint(&plain);
        drop(black_box(plain));
    });
    assert_eq!(unwiped(&plain, SIZE), SIZE);
}

/// A hasher that unwinds while a transcript creates it must leave a wiped block.
#[test]
fn unwinding_constructor_wipes_the_block() {
    /// Selects the newest block, which waits for the hasher, and then unwinds.
    #[derive(Clone, Zeroize)]
    struct Unwinds;

    impl Default for Unwinds {
        fn default() -> Self {
            watch(LOG.get().newest);

            // The compiler drops a block that it knows nobody uses, so hide that this unwinds.
            if black_box(true) {
                resume_unwind(Box::new(()));
            }
            Self
        }
    }

    impl Change for Unwinds {}

    type Hasher = Wrap<Blake3, Unwinds>;
    let unwound = freed(|| {
        assert!(catch_unwind(|| Transcript::<Hasher>::new(b"wiping", Version::V1)).is_err());
    });
    assert_eq!(unwiped(&unwound, size_of::<Hasher>()), 0);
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
    assert_eq!(residue(&setup, None), 0);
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
        let secret = Zeroizing::new(*secret);
        Box::new(move || {
            scrubbed(Blake3::label_stack(0), |scrub| {
                black_box(&mut HeapReader(secret.to_vec()).into_rng(scrub));
            });
        })
    });
    assert_eq!(residue(&setup, None), 0);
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
    assert!(residue(&setup, None) >= size_of::<Secret>());
}
