#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, slow::Slowed};
    use commonware_consensus_fuzz_marshal::marshal::{
        MarshalDisrupterInput, fuzz_marshal_standard_inline_disrupter,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: Slowed<MarshalDisrupterInput>| {
        input.run(fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>);
    });
}
