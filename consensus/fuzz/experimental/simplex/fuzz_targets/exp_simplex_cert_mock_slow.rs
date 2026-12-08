#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::slow::Slowed;
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, FuzzInput, SimplexCertificateMock, Standard, fuzz,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: Slowed<FuzzInput>| {
        input.run(fuzz::<SimplexCertificateMock, Standard, CodeCoverage>);
    });
}
