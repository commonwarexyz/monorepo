#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        compound,
        inputs::{CompoundInput, enveloped},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: CompoundInput| {
        compound::fuzz_cert_mock(enveloped(input));
    });
}
