#![no_main]

use commonware_consensus::fuzz::simplex::{
    FN_DSA_MAX_REQUIRED_CONTAINERS, FuzzInput, Mode, Scheme,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    Scheme::FnDsa.run(
        input.with_max_containers(FN_DSA_MAX_REQUIRED_CONTAINERS),
        Mode::Standard,
    );
});
