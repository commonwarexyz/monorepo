#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        N7FuzzInput, SimplexCertificateMockAttributable, fuzz_n7_audit,
    };
    use libfuzzer_sys::fuzz_target;

    fn fuzz(input: N7FuzzInput) {
        fuzz_n7_audit::<SimplexCertificateMockAttributable>(input);
    }

    fuzz_target!(|input: N7FuzzInput| {
        fuzz(input);
    });
}
