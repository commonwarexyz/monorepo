#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, TwinsCampaign, fuzz_cert_mock,
        inputs::{CampaignClogInput, clogged},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: CampaignClogInput| {
        clogged(input).run(fuzz_cert_mock::<TwinsCampaign, CodeCoverage>);
    });
}
