#![no_main]

use commonware_storage::interfaces::lawful::{Law, check};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|law: Law| assert!(check(&law)));
