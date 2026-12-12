#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, fault_envelope::FaultEnvelope};
    use commonware_consensus_fuzz_marshal::marshal::{
        MarshalDisrupterInput, fuzz_marshal_standard_compound,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FaultEnvelope<MarshalDisrupterInput>| {
        fuzz_marshal_standard_compound::<SimplexCertificateMock>(input);
    });
}
