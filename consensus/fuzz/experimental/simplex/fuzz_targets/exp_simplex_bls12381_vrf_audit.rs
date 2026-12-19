#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{FuzzInput, SimplexBls12381ThresholdVrf, fuzz_audit};
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FuzzInput| {
        fuzz_audit::<SimplexBls12381ThresholdVrf>(input);
    });
}
