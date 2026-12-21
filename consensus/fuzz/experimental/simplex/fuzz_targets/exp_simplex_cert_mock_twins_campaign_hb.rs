#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        FuzzInput, HappensBeforeCoverage, TwinsCampaign, fuzz_cert_mock,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FuzzInput| {
        fuzz_cert_mock::<TwinsCampaign, HappensBeforeCoverage>(input);
    });
}
