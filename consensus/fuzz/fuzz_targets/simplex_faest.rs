#![no_main]

use commonware_consensus::fuzz::simplex::{FAEST_MAX_REQUIRED_CONTAINERS, FuzzInput, Mode, Scheme};
use libfuzzer_sys::fuzz_target;

fn fuzz(input: FuzzInput) {
    Scheme::Faest.run(
        input.with_max_containers(FAEST_MAX_REQUIRED_CONTAINERS),
        Mode::Standard,
    );
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
