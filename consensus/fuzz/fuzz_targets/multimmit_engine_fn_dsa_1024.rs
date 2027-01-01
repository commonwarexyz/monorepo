#![no_main]

use commonware_consensus::{fuzz::multimmit, multimmit::mocks::FnDsa};
use commonware_cryptography_fn_dsa::FnDsa1024;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| multimmit::fuzz::<FnDsa<FnDsa1024>>(input));
