//! Checks that every secret entry point clears the stack that it used.

use crate::{
    cases::{self, Case, Scrub},
    scan::{PASSES, Secret, Setup, below, differing, stack},
    schemes::{self, Call, callbacks::Site},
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

/// A window for every call of a scheme.
const LARGE: usize = 768 << 10;

/// Leaves a copy of the secret below `DEPTH` bytes of other stack.
#[inline(never)]
pub fn leave<const DEPTH: usize>(secret: &Secret) {
    #[inline(never)]
    fn copy(secret: &Secret) {
        let copy = *secret;
        optimization_barrier(&copy);
    }

    below::<DEPTH, _>(|| copy(secret));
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
    check(schemes::ml_kem::cases());
}

#[test]
fn ml_dsa_leaves_no_secret() {
    check(schemes::ml_dsa::cases());
}

#[test]
fn wots_c_leaves_no_secret() {
    check(schemes::wots_c::cases());
}

#[test]
fn wots_c_long_chains_leave_no_secret() {
    check(schemes::wots_c::long_chains());
}

#[test]
fn wots_c_profiles_leave_no_secret() {
    check(schemes::wots_c::profiles());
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
        leaves_nothing,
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
        if leaves_nothing.is_none() {
            *leaves.entry(call).or_insert(false) |= !bare.residue.is_empty();
        }
    }

    // A call that never leaves anything without its scrub would not test the scrub.
    for (call, _) in leaves.iter().filter(|(_, leaves)| !**leaves) {
        failures.push(format!(
            "{call}: leaves nothing in any implementation without a scrub"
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

/// Returns how many secret bytes each call leaves.
fn residues(calls: Vec<Call>) -> Vec<(&'static str, usize)> {
    calls
        .into_iter()
        .map(|call| {
            let found = stack(PASSES, &call.setup, LARGE, Some(&call.public));
            (call.name, found.residue.len())
        })
        .collect()
}

fn assert_clean(calls: Vec<Call>) {
    let mut residues = residues(calls);
    residues.retain(|(_, bytes)| *bytes > 0);
    assert_eq!(residues, []);
}

/// The state of a generator that a call owns can be secret before the call.
#[test]
fn keyed_generator_leaves_no_secret() {
    assert_clean(vec![schemes::ml_kem::keyed_generator()]);
}

/// A call that takes a seed by value must wipe its copy on every path.
#[test]
fn seeds_by_value_leave_no_secret() {
    assert_clean(schemes::wots_c::seeds_by_value());
}

/// Checks the stack that each call leaves to a generator or a buffer of its caller.
fn check_callbacks(sites: Vec<Site>) {
    let failures: Vec<_> = sites.iter().flat_map(Site::check).collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn ml_kem_covers_callbacks() {
    check_callbacks(schemes::ml_kem::callbacks());
}

#[test]
fn ml_dsa_covers_callbacks() {
    check_callbacks(schemes::ml_dsa::callbacks());
}

/// Each thread that builds a subtree must clear its own stack.
#[test]
fn workers_leave_no_secret() {
    for tree in schemes::wots_c::workers() {
        let residue = differing(PASSES, Some(&tree.public), tree.build);
        assert_eq!(residue.len(), 0, "{}", tree.subject);
    }
}

/// A public value counts in a call that does not release it.
#[test]
fn check_finds_a_value_of_another_call() {
    let [(_, generating), (_, signing)] =
        <[_; 2]>::try_from(residues(schemes::ml_dsa::stray_signature().into())).unwrap();
    // Frames of later calls overwrite a part of the signature.
    assert!(generating >= 1024, "{generating}");
    assert_eq!(signing, 0);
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
