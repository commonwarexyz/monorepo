#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::rollback::RollbackInput;
    use commonware_consensus_fuzz_simplex::{SimplexCertificateMock, rollback};
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: RollbackInput| {
        rollback::fuzz::<SimplexCertificateMock>(input);
    });
}
