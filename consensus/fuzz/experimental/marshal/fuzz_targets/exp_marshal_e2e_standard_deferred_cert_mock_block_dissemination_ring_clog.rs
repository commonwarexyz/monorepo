#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMockByzantineFirstLeader, clog::Clogged,
    };
    use commonware_consensus_fuzz_marshal::marshal::{
        RingDisrupterInput, fuzz_marshal_standard_block_dissemination_ring_clog,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = Clogged<RingDisrupterInput>;

    fn fuzz(input: FuzzInput) {
        fuzz_marshal_standard_block_dissemination_ring_clog::<
            SimplexCertificateMockByzantineFirstLeader,
        >(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
