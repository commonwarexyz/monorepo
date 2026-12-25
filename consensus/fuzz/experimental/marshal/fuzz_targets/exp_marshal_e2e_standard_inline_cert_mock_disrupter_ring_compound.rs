#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedRingCompoundDisrupter, fuzz_marshal_standard_inline_disrupter_ring_compound,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FramedRingCompoundDisrupter;

    fn fuzz(input: FuzzInput) {
        let _ = fuzz_marshal_standard_inline_disrupter_ring_compound::<SimplexCertificateMock>(
            input.into_inner(),
        );
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
