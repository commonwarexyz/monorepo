#![no_main]

use commonware_glue_fuzz::transfers::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
