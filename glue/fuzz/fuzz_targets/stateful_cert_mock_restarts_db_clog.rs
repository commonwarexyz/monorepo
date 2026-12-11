#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulDbRestartsClogFuzzInput, fuzz_stateful_cert_mock_restarts_db_clog,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: StatefulDbRestartsClogFuzzInput| {
        fuzz_stateful_cert_mock_restarts_db_clog(input);
    });
}
