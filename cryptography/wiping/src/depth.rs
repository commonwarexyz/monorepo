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
//! A case can run several scrubs, but only one at a time. The hooks of a nested scrub would mark
//! and measure the stack inside the outer one.

use crate::{
    cases::{self, Case, Scrub},
    scan::{SECRETS, Setup, UNTOUCHED, WINDOW, mark, read, secret},
    stack::leave,
};
use commonware_cryptography::secret::{
    Stack,
    probe::{self, Phase},
    scrubbed,
};
use std::{
    cell::Cell,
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

/// What the scrubs of a call covered.
#[derive(Debug, Default)]
struct Measured {
    /// Stack that the deepest operation used.
    depth: usize,
    /// Size of the smallest scrub.
    size: usize,
}

/// Runs a call with every secret.
fn measure(setup: &Setup) -> Measured {
    // The hook reaches this through a thread local, which cannot borrow.
    let search: &'static Search = Box::leak(Box::default());
    let mut measured = Measured {
        depth: 0,
        size: usize::MAX,
    };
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
            measured.size = measured.size.min(search.size.load(Ordering::Relaxed));
            search.from.store(0, Ordering::Release);

            // A panic here would leave the other thread waiting in its next hook. Keep the error
            // until that thread is done.
            match window {
                Ok(window) => {
                    let lowest = window.iter().position(|&byte| byte != UNTOUCHED);
                    let depth = lowest.map_or(0, |at| WINDOW - at);
                    measured.depth = measured.depth.max(depth);
                }
                Err(error) => failure = Some(error),
            }
        }
    });
    if let Some(error) = failure {
        panic!("cannot read the stack: {error}");
    }
    measured
}

#[test]
fn scrubs_cover_their_operations() {
    let mut failures = Vec::new();
    for Case {
        subject,
        call,
        scrub: Scrub { method, size },
        scrubbed,
        ..
    } in cases::hashers()
    {
        let measured = measure(&scrubbed);
        assert_eq!(measured.size, size, "{subject} {call}");
        let depth = measured.depth;
        let report = format!("{subject} {call}: `{method}` clears {size} bytes for {depth}.");
        println!("{report}");
        let least = (depth * 135).div_ceil(100);
        if size < least {
            failures.push(format!("{report} Return at least {least}."));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn measurement_adds_little() {
    const STACK: Stack = Stack::bytes::<{ 16 << 10 }>();

    let nothing: Setup = Box::new(|_| Box::new(|| scrubbed(STACK, |_| ())));
    let depth = measure(&nothing).depth;
    assert!(depth <= 256, "{depth}");

    let known: Setup = Box::new(|secret| {
        let secret = *secret;
        Box::new(move || scrubbed(STACK, |_| leave::<{ 8 << 10 }>(&secret)))
    });
    let depth = measure(&known).depth;
    assert!((8 << 10..9 << 10).contains(&depth), "{depth}");
}
