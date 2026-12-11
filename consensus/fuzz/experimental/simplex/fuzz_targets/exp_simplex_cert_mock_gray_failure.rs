#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::gray_failure::GrayFailureInput;
    use commonware_consensus_fuzz_simplex::{SimplexCertificateMock, gray};
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: GrayFailureInput| {
        gray::fuzz::<SimplexCertificateMock>(input);
    });
}
