#![no_main]
#![recursion_limit = "256"]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, fault_envelope::FaultEnvelope};
    use commonware_consensus_fuzz_marshal::marshal::{
        MarshalMultiEpochInput, fuzz_marshal_standard_multi_epoch,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FaultEnvelope<MarshalMultiEpochInput>;

    fn fuzz(input: FuzzInput) {
        let _ = fuzz_marshal_standard_multi_epoch::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
