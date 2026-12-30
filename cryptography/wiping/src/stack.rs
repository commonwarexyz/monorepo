//! Checks that every secret entry point clears the stack that it used.

use crate::{
    cases::{self, Case, Scrub},
    scan::{PASSES, Secret, Setup, stack},
    schemes,
};
use commonware_cryptography::secret::{Stack, scrubbed};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::atomic::{AtomicUsize, Ordering},
};
use zeroize::optimization_barrier;

/// A size that covers [leave] with a depth of 1 KiB.
const COVERS: Stack = Stack::bytes::<{ 8 << 10 }>();

/// A window for calls that use less than [COVERS].
const SMALL: usize = 64 << 10;

/// Leaves a copy of the secret below `DEPTH` bytes of other stack.
#[inline(never)]
pub fn leave<const DEPTH: usize>(secret: &Secret) {
    #[inline(never)]
    fn copy(secret: &Secret) {
        let copy = *secret;
        optimization_barrier(&copy);
    }

    let other = [0u8; DEPTH];
    optimization_barrier(&other);
    copy(secret);
    optimization_barrier(&other);
}

/// Uses a few KiB of its own frame and then ends in a scrub.
///
/// The compiler could release that frame first and jump to the scrub, which would then start too
/// high and miss the lowest frames of the operation.
///
/// ```text
///     high    scratch      zeros
///             operation    zeros
///     low     its secret   its secret
/// ```
#[inline(never)]
fn scrub_last(secret: &Secret) {
    // An index that the compiler does not know keeps the scratch in memory.
    static START: AtomicUsize = AtomicUsize::new(0);
    let start = START.load(Ordering::Relaxed);
    let mut scratch = [0u8; 4 << 10];
    for step in 0..=u8::MAX {
        scratch[(start + 61 * usize::from(step)) % scratch.len()] = step;
    }
    START.store(scratch[start % scratch.len()].into(), Ordering::Relaxed);

    scrubbed(COVERS, |_| leave::<{ 7 << 10 }>(secret));
}

fn setup(operation: impl Fn(&Secret) + Copy + Sync + 'static) -> Setup {
    Box::new(move |secret| {
        let secret = Box::new(*secret);
        Box::new(move || operation(&secret))
    })
}

#[test]
fn hashers_leave_no_secret() {
    check(cases::hashers());
}

#[test]
fn ml_kem_leaves_no_secret() {
    check(schemes::ml_kem());
}

#[test]
fn ml_dsa_leaves_no_secret() {
    check(schemes::ml_dsa());
}

#[test]
fn wots_c_leaves_no_secret() {
    check(schemes::wots_c());
}

#[test]
fn wots_c_profiles_leave_no_secret() {
    check(schemes::wots_c_profiles());
}

/// Checks that each call clears its stack and that its scrub has room to spare.
fn check(cases: Vec<Case>) {
    let mut failures = Vec::new();
    let mut leaves = BTreeMap::new();
    for Case {
        subject,
        call,
        scrub: Scrub { method, size },
        scrubbed,
        bare,
        public,
    } in cases
    {
        // The call returns some outputs above its scrub.
        let window = size + (32 << 10);
        let bare = stack(1, &bare, window, Some(&public));
        let clean = stack(PASSES, &scrubbed, window, Some(&public));
        let report = format!(
            "{subject} {call}: `{method}` clears {size} bytes and touches the stack down to {}. \
             Without the scrub, the call reaches an estimated {}.",
            clean.least, bare.most
        );
        println!("{report}");
        if let (Some(low), Some(high)) = (clean.residue.iter().max(), clean.residue.iter().min()) {
            failures.push(format!(
                "{report} It leaves {} secret bytes, {high} to {low} bytes below the call.",
                clean.residue.len()
            ));
        }
        *leaves.entry(method).or_insert(false) |= !bare.residue.is_empty();
    }

    // Calls that never leave anything without their scrub would not test the scrub.
    for (method, _) in leaves.iter().filter(|(_, leaves)| !**leaves) {
        failures.push(format!(
            "`{method}`: no call leaves anything without this scrub"
        ));
    }
    assert!(
        failures.is_empty(),
        "
{}",
        failures.join(
            "
"
        )
    );
}

#[test]
fn unwound_schemes_leave_no_secret() {
    for (call, setup) in schemes::unwound() {
        assert_eq!(stack(PASSES, &setup, SMALL, None).residue, [], "{call}");
    }
}

#[test]
fn scan_finds_a_copy() {
    let found = stack(PASSES, &setup(leave::<1024>), SMALL, None);
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
    assert!(found.least > 1024, "{found:?}");
}

#[test]
fn scan_finds_a_copy_below_the_scrub() {
    let found = stack(
        PASSES,
        &setup(|secret| scrubbed(COVERS, |_| leave::<{ 16 << 10 }>(secret))),
        SMALL,
        None,
    );
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
}

#[test]
fn scrub_clears_after_return_and_unwind() {
    let returned = stack(
        PASSES,
        &setup(|secret| scrubbed(COVERS, |_| leave::<1024>(secret))),
        SMALL,
        None,
    );
    assert_eq!(returned.residue, []);

    // A panic hook would run on the scanned stack, so unwind without one.
    let unwound = stack(
        PASSES,
        &setup(|secret| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                scrubbed(COVERS, |_| {
                    leave::<1024>(secret);
                    resume_unwind(Box::new(()))
                })
            }));
            assert!(result.is_err());
        }),
        SMALL,
        None,
    );
    assert_eq!(unwound.residue, []);
}

#[test]
fn scrub_starts_below_a_caller_that_ends_in_it() {
    assert_eq!(stack(PASSES, &setup(scrub_last), SMALL, None).residue, []);
}
