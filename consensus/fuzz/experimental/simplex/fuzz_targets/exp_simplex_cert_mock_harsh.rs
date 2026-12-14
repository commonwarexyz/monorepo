#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::HarshFuzzInput;
    use commonware_consensus_fuzz_simplex::{CodeCoverage, SimplexCertificateMock, Standard, fuzz};
    use libfuzzer_sys::fuzz_target;

    // Unlike the other Standard targets, this one starts from the harsh root:
    // its empty input runs an adaptive cut, `AnyScope` and `SilentLeader`.
    fuzz_target!(|input: HarshFuzzInput| {
        fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(input.0);
    });
}
