#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        FloorFuzzInput, SimplexCertificateMockAttributable, fuzz_floor_audit,
    };
    use libfuzzer_sys::fuzz_target;

    fn fuzz(input: FloorFuzzInput) {
        fuzz_floor_audit::<SimplexCertificateMockAttributable>(input);
    }

    fuzz_target!(|input: FloorFuzzInput| {
        fuzz(input);
    });
}
