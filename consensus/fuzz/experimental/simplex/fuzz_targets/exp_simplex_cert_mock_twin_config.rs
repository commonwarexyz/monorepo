#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexCertificateMock,
        twin_config::{TwinConfigInput, fuzz_twin_config},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: TwinConfigInput| {
        fuzz_twin_config::<SimplexCertificateMock>(input);
    });
}
