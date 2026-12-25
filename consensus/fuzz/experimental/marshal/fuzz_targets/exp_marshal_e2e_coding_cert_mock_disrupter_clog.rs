#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMock;
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedCloggedDisrupter, fuzz_marshal_coding_disrupter,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: FramedCloggedDisrupter| {
        input
            .into_inner()
            .run(fuzz_marshal_coding_disrupter::<SimplexCertificateMock>);
    });
}
