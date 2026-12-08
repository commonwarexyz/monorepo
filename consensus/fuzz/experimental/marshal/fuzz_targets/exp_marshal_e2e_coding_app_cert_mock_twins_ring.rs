#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_consensus_fuzz_marshal::marshal::{
        RingTwinsInput, fuzz_marshal_coding_twins_ring,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = RingTwinsInput;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
