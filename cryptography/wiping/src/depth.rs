//! Checks that every scrub is large enough for the operation that it covers.
//!
//! These tests need the hooks that `--cfg commonware_scrub_probe` adds to [scrubbed]. The hooks run
//! before and after the operation, whose source has no other version. Every crate compiles a
//! generic operation again and can inline its helpers differently, so its depth varies between
//! builds. The factor of 1.35 leaves room for that.
//!
//! ```text
//!     before      mark every byte below the call
//!     operation   overwrites the marks that its frames reach
//!     after       find the lowest byte without a mark
//!     scrub       clears as in every build
//! ```
//!
//! The hooks use the same stack as the operation, but only a few words of it. Another thread looks
//! for the marks while the second hook waits.
//!
//! A case can run several scrubs, one after another. Each counts on its own, and those of one size
//! share the deepest use:
//!
//! ```text
//!     refill   clears DERIVE   its depth against DERIVE
//!     sign     clears SIGN     its depth against SIGN
//! ```
//!
//! The hooks of a nested scrub would mark and measure the stack inside the outer one, so no case
//! may have one. The hooks belong to one thread. A strategy that uses others runs the same closure
//! for each item, so the cases run it on this thread, and a scan checks what the others leave.

use crate::{
    cases::{self, Case, Scrub},
    scan::{SECRETS, Secret, Setup, UNTOUCHED, WINDOW, mark, read, secret},
    schemes,
    stack::leave,
};
use bytes::{BufMut, BytesMut};
use commonware_codec::Write as _;
use commonware_cryptography::{
    Blake3, Sha3_256,
    secret::{
        BUFFER_STACK, GENERATOR_STACK, Stack,
        probe::{self, Phase},
        scrubbed,
    },
    transcript::{self, Transcript, Version},
};
use commonware_cryptography_blake3 as blake3;
use commonware_cryptography_keccak as keccak;
use commonware_utils::test_rng;
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng as _, UnwrapErr};
use std::{
    cell::Cell,
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};
use zeroize::optimization_barrier;

/// Passes the address of a hook to the thread that looks for the marks.
#[derive(Default)]
struct Search {
    /// Address of the hook that waits, or 0.
    from: AtomicUsize,
    /// Size of the scrub that follows the hook.
    size: AtomicUsize,
}

std::thread_local! {
    static SEARCH: Cell<Option<&'static Search>> = const { Cell::new(None) };
}

#[inline(never)]
fn hook(phase: Phase, stack: Stack) {
    match phase {
        Phase::Before => mark(),
        Phase::After => {
            let search = SEARCH.get().expect("a measurement must have started");
            search.size.store(stack.size(), Ordering::Relaxed);
            let local = 0u8;
            optimization_barrier(&local);
            search
                .from
                .store(&raw const local as usize, Ordering::Release);
            while search.from.load(Ordering::Acquire) != 0 {
                thread::yield_now();
            }
        }
    }
}

/// Runs a call with every secret. Returns the deepest use of stack for each size of scrub.
fn measure(setup: &Setup) -> BTreeMap<usize, usize> {
    // The hook reaches this through a thread local, which cannot borrow.
    let search: &'static Search = Box::leak(Box::default());
    let mut depths = BTreeMap::new();
    let mut failure = None;
    thread::scope(|scope| {
        let calls = thread::Builder::new()
            .stack_size(WINDOW + (2 << 20))
            .spawn_scoped(scope, || {
                SEARCH.set(Some(search));
                for index in 0..SECRETS {
                    let mut operation = setup(&secret(index));
                    probe::set(Some(hook));
                    operation();
                    probe::set(None);
                }
            })
            .unwrap();
        while !calls.is_finished() {
            let from = search.from.load(Ordering::Acquire);
            if from == 0 {
                thread::yield_now();
                continue;
            }
            let window = read(from - WINDOW, WINDOW);
            let size = search.size.load(Ordering::Relaxed);
            search.from.store(0, Ordering::Release);

            // A panic here would leave the other thread waiting in its next hook. Keep the error
            // until that thread is done.
            match window {
                Ok(window) => {
                    let lowest = window.iter().position(|&byte| byte != UNTOUCHED);
                    let depth = lowest.map_or(0, |at| WINDOW - at);
                    let deepest = depths.entry(size).or_insert(0);
                    *deepest = depth.max(*deepest);
                }
                Err(error) => failure = Some(error),
            }
        }
    });
    if let Some(error) = failure {
        panic!("cannot read the stack: {error}");
    }
    depths
}

/// Measures the only scrub of a call.
fn depth(setup: &Setup) -> usize {
    let depths = measure(setup);
    assert_eq!(depths.len(), 1, "{depths:?}");
    depths.into_values().next().unwrap()
}

/// Checks that a call runs the scrubs that its case lists and no other, and that each clears 1.35
/// times what its operation uses.
fn check(cases: Vec<Case>) {
    let mut failures = Vec::new();
    for Case {
        subject,
        call,
        scrubs,
        scrubbed,
        ..
    } in cases
    {
        let depths = measure(&scrubbed);
        for size in depths.keys() {
            if scrubs.iter().all(|scrub| scrub.size != *size) {
                failures.push(format!("{subject} {call}: a scrub clears {size} bytes."));
            }
        }
        for Scrub { method, size } in scrubs {
            let Some(depth) = depths.get(&size) else {
                failures.push(format!("{subject} {call}: no scrub clears `{method}`."));
                continue;
            };
            let report = format!("{subject} {call}: `{method}` clears {size} bytes for {depth}.");
            println!("{report}");
            let least = (depth * 135).div_ceil(100);
            if size < least {
                failures.push(format!("{report} Return at least {least}."));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn scrubs_cover_hashers() {
    check(cases::hashers());
}

#[test]
fn scrubs_cover_ml_kem() {
    check(schemes::ml_kem::cases());
}

#[test]
fn scrubs_cover_ml_dsa() {
    check(schemes::ml_dsa::cases());
}

#[test]
fn scrubs_cover_wots_c() {
    check(schemes::wots_c::cases());
    check(schemes::wots_c::long_chains());
}

#[test]
fn scrubs_cover_wots_c_profiles() {
    check(schemes::wots_c::profiles());
}

/// A scrub that has room for every callback that [callbacks_fit] measures.
const CALLBACKS: Stack = Stack::bytes::<{ 64 << 10 }>();

/// Returns how much stack a generator uses to draw a seed.
fn generator<R: CryptoRng + 'static>(make: impl Fn(&Secret) -> R + Copy + Sync + 'static) -> usize {
    let draw = |len: usize| {
        let setup: Setup = Box::new(move |secret| {
            let mut rng = Box::new(make(secret));
            Box::new(move || scrubbed(CALLBACKS, |_| rng.fill_bytes(&mut [0; 64][..len])))
        });
        depth(&setup)
    };
    draw(32).max(draw(64))
}

/// Returns how much stack a buffer uses to receive a seed.
fn buffer<B: BufMut + 'static>(make: impl Fn() -> B + Sync + 'static) -> usize {
    let setup: Setup = Box::new(move |secret| {
        let mut buffer = Box::new(make());
        let seed: [u8; 32] = *secret.first_chunk().unwrap();
        Box::new(move || scrubbed(CALLBACKS, |_| seed.write(&mut *buffer)))
    });
    depth(&setup)
}

/// The docs of [GENERATOR_STACK] and [BUFFER_STACK] name these callbacks.
#[test]
fn callbacks_fit() {
    fn noise<H: transcript::Hasher>() -> usize {
        generator(|secret| {
            let mut transcript = Transcript::<H>::new(b"wiping", Version::V1);
            transcript.commit(&secret[..]);
            transcript.noise(b"label")
        })
    }

    for (name, depth, allowance) in [
        ("noise, blake3", noise::<blake3::Blake3>(), GENERATOR_STACK),
        (
            "noise, sha3_256",
            noise::<keccak::Sha3_256>(),
            GENERATOR_STACK,
        ),
        ("noise, external blake3", noise::<Blake3>(), GENERATOR_STACK),
        (
            "noise, external sha3_256",
            noise::<Sha3_256>(),
            GENERATOR_STACK,
        ),
        ("TestRng", generator(|_| test_rng()), GENERATOR_STACK),
        ("SysRng", generator(|_| UnwrapErr(SysRng)), GENERATOR_STACK),
        (
            "ChaCha20Rng",
            generator(|secret| ChaCha20Rng::from_seed(*secret.first_chunk().unwrap())),
            GENERATOR_STACK,
        ),
        ("Vec", buffer(Vec::<u8>::new), BUFFER_STACK),
        ("full Vec", buffer(|| vec![1u8; 100_000]), BUFFER_STACK),
        ("BytesMut", buffer(BytesMut::new), BUFFER_STACK),
        (
            "full BytesMut",
            buffer(|| BytesMut::from(&[1u8; 100_000][..])),
            BUFFER_STACK,
        ),
        (
            "slice",
            buffer(|| &mut Box::leak(Box::new([0u8; 32]))[..]),
            BUFFER_STACK,
        ),
    ] {
        println!("{name}: uses {depth} of {allowance} bytes");
        assert!(depth <= allowance, "{name}: {depth}");
    }
}

#[test]
fn measurement_adds_little() {
    const STACK: Stack = Stack::bytes::<{ 16 << 10 }>();

    let nothing: Setup = Box::new(|_| Box::new(|| scrubbed(STACK, |_| ())));
    let unused = depth(&nothing);
    assert!(unused <= 256, "{unused}");

    let known: Setup = Box::new(|secret| {
        let secret = *secret;
        Box::new(move || scrubbed(STACK, |_| leave::<{ 8 << 10 }>(&secret)))
    });
    let used = depth(&known);
    assert!((8 << 10..9 << 10).contains(&used), "{used}");
}
