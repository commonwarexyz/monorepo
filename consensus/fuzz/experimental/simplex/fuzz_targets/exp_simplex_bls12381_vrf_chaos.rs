#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        Chaos, CodeCoverage, FuzzInput, SimplexBls12381ThresholdVrf, fuzz,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FuzzInput| {
        fuzz::<SimplexBls12381ThresholdVrf, Chaos, CodeCoverage>(input);
    });
}
