//! Checks that every secret entry point clears the stack that it used.

use crate::{
    cases::{self, Case},
    scan::{Secret, Setup, stack},
};
use commonware_cryptography::secret::{Stack, scrubbed};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};
use zeroize::optimization_barrier;

/// A size that covers [leave] with a depth of 1 KiB.
const COVERS: Stack = Stack::bytes::<{ 8 << 10 }>();

/// Leaves a copy of the secret below `DEPTH` bytes of other stack.
#[inline(never)]
fn leave<const DEPTH: usize>(secret: &Secret) {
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

fn setup(operation: impl Fn(&Secret) + Copy + Sync + 'static) -> Setup {
    Box::new(move |secret| {
        let secret = Box::new(*secret);
        Box::new(move || operation(&secret))
    })
}

/// Unoptimized builds use more stack than the sizes allow for.
#[test]
#[cfg_attr(debug_assertions, ignore = "needs an optimized build")]
fn entry_points_leave_no_secret() {
    let mut failures = Vec::new();
    let mut leaves = BTreeMap::new();
    for Case {
        hasher,
        call,
        setup,
    } in cases::all()
    {
        // Another compiler can use more stack, so a quarter of the scrub must be spare.
        let bare = stack(&setup, false);
        let clean = stack(&setup, true);
        if bare.depth > clean.depth / 4 * 3 {
            failures.push(format!(
                "{hasher} {call}: uses {} bytes of stack, too many for a scrub of about {}",
                bare.depth, clean.depth
            ));
        }
        if let (Some(low), Some(high)) = (clean.residue.iter().max(), clean.residue.iter().min()) {
            failures.push(format!(
                "{hasher} {call}: leaves {} secret bytes, {high} to {low} bytes below the call",
                clean.residue.len()
            ));
        }
        *leaves.entry(call).or_insert(false) |= !bare.residue.is_empty();
    }

    // A call that never leaves anything without its scrub would not test the scrub.
    for (call, _) in leaves.iter().filter(|(_, leaves)| !**leaves) {
        failures.push(format!(
            "{call}: leaves nothing on any hasher without a scrub"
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
fn scan_finds_a_copy() {
    let found = stack(&setup(leave::<1024>), true);
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
    assert!(found.depth > 1024, "{found:?}");
}

#[test]
fn scan_finds_a_copy_below_the_scrub() {
    let found = stack(
        &setup(|secret| scrubbed(COVERS, || leave::<{ 16 << 10 }>(secret))),
        true,
    );
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
}

#[test]
fn scrub_clears_after_return_and_unwind() {
    let returned = stack(
        &setup(|secret| scrubbed(COVERS, || leave::<1024>(secret))),
        true,
    );
    assert_eq!(returned.residue, []);

    // A panic hook would run on the scanned stack, so unwind without one.
    let unwound = stack(
        &setup(|secret| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                scrubbed(COVERS, || {
                    leave::<1024>(secret);
                    resume_unwind(Box::new(()))
                })
            }));
            assert!(result.is_err());
        }),
        true,
    );
    assert_eq!(unwound.residue, []);
}
