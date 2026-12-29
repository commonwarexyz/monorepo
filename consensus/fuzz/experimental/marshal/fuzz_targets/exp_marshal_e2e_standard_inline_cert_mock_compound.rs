#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedCompoundDisrupter, fuzz_marshal_standard_inline_compound,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FramedCompoundDisrupter;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(input.into_inner());
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
