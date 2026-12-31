#![no_main]

use commonware_p2p_fuzz::authenticated_apps::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
