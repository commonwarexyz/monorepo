#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        N7AuditInput, SimplexCertificateMockAttributable, fuzz_n7_audit,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: N7AuditInput| {
        fuzz_n7_audit::<SimplexCertificateMockAttributable>(input);
    });
}
