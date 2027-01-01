#![no_main]

use commonware_consensus::{fuzz::multimmit, multimmit::mocks::FnDsa};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| multimmit::fuzz::<FnDsa>(input));
