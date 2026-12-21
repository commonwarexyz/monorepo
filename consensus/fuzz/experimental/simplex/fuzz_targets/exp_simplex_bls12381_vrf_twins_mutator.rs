#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, FuzzInput, SimplexBls12381ThresholdVrf, TwinsMutator, fuzz,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FuzzInput| {
        fuzz::<SimplexBls12381ThresholdVrf, TwinsMutator, CodeCoverage>(input);
    });
}
