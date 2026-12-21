#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::HarshFuzzInput;
    use commonware_consensus_fuzz_simplex::{CodeCoverage, Standard, fuzz_cert_mock};
    use libfuzzer_sys::fuzz_target;

    // Unlike the other Standard targets, this one starts from the harsh root:
    // its empty input runs an adaptive cut, `AnyScope` and `SilentLeader`.
    fuzz_target!(|input: HarshFuzzInput| {
        fuzz_cert_mock::<Standard, CodeCoverage>(input.0);
    });
}
