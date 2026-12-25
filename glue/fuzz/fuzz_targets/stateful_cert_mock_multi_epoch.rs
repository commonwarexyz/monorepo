#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulMultiEpochClogFuzzInput, fuzz_stateful_cert_mock_multi_epoch,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = StatefulMultiEpochClogFuzzInput;

    fn fuzz(input: FuzzInput) {
        fuzz_stateful_cert_mock_multi_epoch(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
