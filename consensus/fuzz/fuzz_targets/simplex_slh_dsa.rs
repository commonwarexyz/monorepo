#![no_main]

use commonware_consensus::fuzz::simplex::{
    FuzzInput, Mode, SLH_DSA_MAX_REQUIRED_CONTAINERS, Scheme,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    Scheme::SlhDsa.run(
        input.with_max_containers(SLH_DSA_MAX_REQUIRED_CONTAINERS),
        Mode::Standard,
    );
});
