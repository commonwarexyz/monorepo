#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, SimplexCertificateMockCustomRoundRobin, TwinsMutator, fuzz,
        inputs::TwinsMutatorInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: TwinsMutatorInput| {
        fuzz::<SimplexCertificateMockCustomRoundRobin, TwinsMutator, CodeCoverage>(
            input.into_fuzz_input(),
        );
    });
}
