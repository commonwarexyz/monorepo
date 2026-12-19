#![no_main]

use commonware_consensus::wots_c::fuzz::exercise;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| exercise(input));
