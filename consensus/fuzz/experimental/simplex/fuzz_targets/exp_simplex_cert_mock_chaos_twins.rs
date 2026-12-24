#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        ChaosTwins, CodeCoverage, fuzz_cert_mock, inputs::CampaignInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: CampaignInput| {
        fuzz_cert_mock::<ChaosTwins, CodeCoverage>(input.into_fuzz_input());
    });
}
