#![no_main]

//! Fuzz test for Current QMDB crash recovery with fault injection
//! ([commonware_storage_fuzz::qmdb_current_recovery]).

use commonware_storage_fuzz::qmdb_current_recovery::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
