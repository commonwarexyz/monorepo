#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{SimplexCertificateMock, ghost};
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: ghost::GhostInput| {
        ghost::fuzz::<SimplexCertificateMock>(input);
    });
}
