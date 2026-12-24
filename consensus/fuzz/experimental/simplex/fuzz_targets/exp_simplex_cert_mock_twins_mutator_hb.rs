#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        HappensBeforeCoverage, TwinsMutator, fuzz_cert_mock, inputs::TwinsMutatorInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: TwinsMutatorInput| {
        fuzz_cert_mock::<TwinsMutator, HappensBeforeCoverage>(input.into_fuzz_input());
    });
}
