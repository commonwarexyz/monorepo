#![no_main]

use commonware_p2p_fuzz::transport_boundary::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
