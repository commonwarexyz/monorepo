#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        FuzzInput, SimplexCertificateMockAttributable, fuzz_audit,
    };
    use libfuzzer_sys::fuzz_target;

    fn fuzz(input: FuzzInput) {
        fuzz_audit::<SimplexCertificateMockAttributable>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
