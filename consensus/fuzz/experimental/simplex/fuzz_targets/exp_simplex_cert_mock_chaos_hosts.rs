#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMock, fuzz_chaos_hosts, inputs::CampaignInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: CampaignInput| {
        fuzz_chaos_hosts::<SimplexCertificateMock>(input.into_fuzz_input());
    });
}
