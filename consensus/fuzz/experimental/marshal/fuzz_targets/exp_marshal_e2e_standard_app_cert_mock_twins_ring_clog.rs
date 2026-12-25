#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedRingCloggedTwins, fuzz_marshal_standard_twins_ring_clog,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FramedRingCloggedTwins;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_twins_ring_clog(input.into_inner());
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
