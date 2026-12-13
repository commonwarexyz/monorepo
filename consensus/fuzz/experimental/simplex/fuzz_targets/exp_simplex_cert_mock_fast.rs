#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{
        BlockFilterChoice, CertifyChoice, MIN_REQUIRED_CONTAINERS, N4F0C4,
        QUIET_PAIR_MIN_CONTAINERS, utils::Partition,
    };
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, FuzzInput, SimplexCertificateMock, Standard, fuzz as run_fuzz,
    };
    use libfuzzer_sys::fuzz_target;

    const MAX_REQUIRED_CONTAINERS: u64 = QUIET_PAIR_MIN_CONTAINERS;
    const REQUIRED_CONTAINERS_SPAN: u64 = MAX_REQUIRED_CONTAINERS - MIN_REQUIRED_CONTAINERS + 1;

    fn fuzz(mut input: FuzzInput) {
        input.required_containers = input
            .required_containers
            .saturating_sub(MIN_REQUIRED_CONTAINERS)
            % REQUIRED_CONTAINERS_SPAN
            + MIN_REQUIRED_CONTAINERS;
        input.degraded_network = false;
        input.configuration = N4F0C4;
        input.partition = Partition::Connected;
        input.certify = CertifyChoice::Always;
        input.block_filter = BlockFilterChoice::None;
        run_fuzz::<SimplexCertificateMock, Standard, CodeCoverage>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
