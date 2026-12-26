#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulDbRestartsFuzzInput, fuzz_stateful_cert_mock_torn_crash_db,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = StatefulDbRestartsFuzzInput;

    fn fuzz(input: FuzzInput) {
        fuzz_stateful_cert_mock_torn_crash_db(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
