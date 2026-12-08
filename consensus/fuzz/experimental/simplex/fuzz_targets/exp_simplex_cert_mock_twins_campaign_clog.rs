#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::clog::Clogged;
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, FuzzInput, SimplexCertificateMock, TwinsCampaign, fuzz,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: Clogged<FuzzInput>| {
        input.run(fuzz::<SimplexCertificateMock, TwinsCampaign, CodeCoverage>);
    });
}
