#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::clog::Clogged;
    use commonware_consensus_fuzz_marshal::marshal::{
        MarshalTwinsInput, fuzz_marshal_standard_twins,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: Clogged<MarshalTwinsInput>| {
        input.run(fuzz_marshal_standard_twins);
    });
}
