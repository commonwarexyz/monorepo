#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMock, TwinsMutator, fuzz_twins_audit, inputs::TwinsMutatorInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: TwinsMutatorInput| {
        fuzz_twins_audit::<SimplexCertificateMock, TwinsMutator>(input.into_fuzz_input());
    });
}
