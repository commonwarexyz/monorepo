#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_glue_fuzz::stateful::{
        StatefulTwinsDbFuzzInput, fuzz_stateful_cert_mock_twins_coding_db,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: StatefulTwinsDbFuzzInput| {
        fuzz_stateful_cert_mock_twins_coding_db(input);
    });
}
