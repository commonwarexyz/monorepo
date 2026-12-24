#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, SimplexBls12381ThresholdVrf, TwinsMutator, fuzz, inputs::VrfTwinsMutatorInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: VrfTwinsMutatorInput| {
        fuzz::<SimplexBls12381ThresholdVrf, TwinsMutator, CodeCoverage>(input.into_fuzz_input());
    });
}
