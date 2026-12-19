#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, fault_envelope::FaultEnvelope};
    use commonware_consensus_fuzz_marshal::marshal::{
        RingDisrupterInput, fuzz_marshal_standard_inline_disrupter_ring_compound,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FaultEnvelope<RingDisrupterInput>;

    fn fuzz(input: FuzzInput) {
        let _ =
            fuzz_marshal_standard_inline_disrupter_ring_compound::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
