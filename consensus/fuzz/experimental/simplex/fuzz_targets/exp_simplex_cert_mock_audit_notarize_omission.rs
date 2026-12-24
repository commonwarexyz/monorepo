#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMock,
        inputs::{NotarizeOmissionInput, fuzz_notarize_omission_input},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: NotarizeOmissionInput| {
        fuzz_notarize_omission_input::<SimplexCertificateMock>(input);
    });
}
