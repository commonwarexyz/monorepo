#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_consensus_fuzz_marshal::marshal::{
        RingDisrupterInput, fuzz_marshal_standard_inline_disrupter_ring,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = RingDisrupterInput;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
