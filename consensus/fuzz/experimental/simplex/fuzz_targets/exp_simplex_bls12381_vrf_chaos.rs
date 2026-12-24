#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        Chaos, CodeCoverage, SimplexBls12381ThresholdVrf, fuzz, inputs::VrfChaosInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: VrfChaosInput| {
        fuzz::<SimplexBls12381ThresholdVrf, Chaos, CodeCoverage>(input.into_fuzz_input());
    });
}
