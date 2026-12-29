#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, rollback::RollbackInput};
    use commonware_consensus_fuzz_marshal::marshal::fuzz_marshal_standard_inline_rollback;
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = RollbackInput;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_inline_rollback::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
