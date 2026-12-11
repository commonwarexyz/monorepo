#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, rollback::RollbackInput};
    use commonware_consensus_fuzz_marshal::marshal::fuzz_marshal_standard_rollback;
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: RollbackInput| {
        fuzz_marshal_standard_rollback::<SimplexCertificateMock>(input);
    });
}
