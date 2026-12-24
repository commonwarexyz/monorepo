#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMockAttributable, TwinsCampaign, fuzz_twins_audit, inputs::CampaignInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: CampaignInput| {
        fuzz_twins_audit::<SimplexCertificateMockAttributable, TwinsCampaign>(
            input.into_fuzz_input(),
        );
    });
}
