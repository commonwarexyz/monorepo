#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMockAttributable,
        inputs::{AuditInput, fuzz_audit_input},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: AuditInput| {
        fuzz_audit_input::<SimplexCertificateMockAttributable>(input);
    });
}
