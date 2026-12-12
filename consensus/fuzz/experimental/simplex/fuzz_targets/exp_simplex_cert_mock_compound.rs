#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::fault_envelope::FaultEnvelope;
    use commonware_consensus_fuzz_simplex::{FuzzInput, SimplexCertificateMock, compound};
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FaultEnvelope<FuzzInput>| {
        compound::fuzz::<SimplexCertificateMock>(input);
    });
}
