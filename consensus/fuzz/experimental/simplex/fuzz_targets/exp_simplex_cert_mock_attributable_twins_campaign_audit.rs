#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        FuzzInput, SimplexCertificateMockAttributable, TwinsCampaign, fuzz_twins_audit,
    };
    use libfuzzer_sys::fuzz_target;

    fn fuzz(input: FuzzInput) {
        fuzz_twins_audit::<SimplexCertificateMockAttributable, TwinsCampaign>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
