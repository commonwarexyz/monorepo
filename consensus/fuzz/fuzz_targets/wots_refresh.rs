#![no_main]

use commonware_consensus::wots_c::fuzz::{exercise, initialize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { initialize(); },
    |input: &[u8]| exercise(input)
);
