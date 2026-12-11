#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulRollbackDbFuzzInput, fuzz_stateful_cert_mock_rollback_db,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: StatefulRollbackDbFuzzInput| {
        fuzz_stateful_cert_mock_rollback_db(input);
    });
}
