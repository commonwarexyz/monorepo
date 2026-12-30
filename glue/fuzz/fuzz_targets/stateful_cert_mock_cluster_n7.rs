#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulClusterN7FuzzInput, fuzz_stateful_cert_mock_cluster_n7,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = StatefulClusterN7FuzzInput;

    fn fuzz(input: FuzzInput) {
        fuzz_stateful_cert_mock_cluster_n7(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
