//! Checks that every secret entry point clears the stack that it used.

use crate::{
    cases::{self, Case, Scrub},
    scan::{PASSES, Secret, Setup, stack},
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

#[test]
fn entry_points_leave_no_secret() {
    let mut failures = Vec::new();
    let mut leaves = BTreeMap::new();
    for Case {
        hasher,
        call,
        scrub: Scrub { method, size },
        scrubbed,
        bare,
    } in cases::all()
    {
        let bare = stack(1, &bare);
        let clean = stack(PASSES, &scrubbed);
        let report = format!(
            "{hasher} {call}: `{method}` clears {size} bytes, down to {}. The call reaches {}.",
            clean.least, bare.most
        );
        println!("{report}");

        // Another compiler can use more stack, so a quarter of the scrub must be spare.
        if bare.most > clean.least / 4 * 3 {
            failures.push(format!("{report} Return a larger size."));
        }
        if let (Some(low), Some(high)) = (clean.residue.iter().max(), clean.residue.iter().min()) {
            failures.push(format!(
                "{report} It leaves {} secret bytes, {high} to {low} bytes below the call.",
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

/// Unwinding must also clear the summary that the caller passed.
#[test]
fn unwound_resume_leaves_no_secret() {
    use commonware_cryptography as external;

    for (hasher, setup) in [
        (
            "blake3",
            cases::resume_unwinds::<commonware_cryptography_blake3::Blake3>(),
        ),
        (
            "sha3_256",
            cases::resume_unwinds::<commonware_cryptography_keccak::Sha3_256>(),
        ),
        (
            "external blake3",
            cases::resume_unwinds::<external::Blake3>(),
        ),
        (
            "external sha3_256",
            cases::resume_unwinds::<external::Sha3_256>(),
        ),
    ] {
        assert_eq!(stack(PASSES, &setup).residue, [], "{hasher}");
    }
}

#[test]
fn scan_finds_a_copy() {
    let found = stack(PASSES, &setup(leave::<1024>));
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
    assert!(found.least > 1024, "{found:?}");
}

#[test]
fn scan_finds_a_copy_below_the_scrub() {
    let found = stack(
        PASSES,
        &setup(|secret| scrubbed(COVERS, || leave::<{ 16 << 10 }>(secret))),
    );
    assert!(found.residue.len() >= size_of::<Secret>(), "{found:?}");
}

#[test]
fn scrub_clears_after_return_and_unwind() {
    let returned = stack(
        PASSES,
        &setup(|secret| scrubbed(COVERS, || leave::<1024>(secret))),
    );
    assert_eq!(returned.residue, []);

    // A panic hook would run on the scanned stack, so unwind without one.
    let unwound = stack(
        PASSES,
        &setup(|secret| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                scrubbed(COVERS, || {
                    leave::<1024>(secret);
                    resume_unwind(Box::new(()))
                })
            }));
            assert!(result.is_err());
        }),
    );
    assert_eq!(unwound.residue, []);
}
