#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::SimplexCertificateMockByzantineFirstLeader;
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedRingCloggedDisrupter, fuzz_marshal_standard_block_dissemination_ring_clog,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FramedRingCloggedDisrupter;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_block_dissemination_ring_clog::<
            SimplexCertificateMockByzantineFirstLeader,
        >(input.into_inner());
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
