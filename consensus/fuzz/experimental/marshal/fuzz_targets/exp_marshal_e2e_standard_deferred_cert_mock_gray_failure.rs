#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, gray_failure::GrayFailureInput};
    use commonware_consensus_fuzz_marshal::marshal::fuzz_marshal_standard_gray_failure;
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: GrayFailureInput| {
        fuzz_marshal_standard_gray_failure::<SimplexCertificateMock>(input);
    });
}
