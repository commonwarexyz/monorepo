#![no_main]

//! Runs the formally verified laws about the floor walk, the index chain and exclusion proofs
//! (`cargo lawful`) on production.

use arbitrary::Arbitrary;
use commonware_storage::{
    index::lawful as index,
    qmdb::{current::ordered::lawful as ordered, floor::lawful as floor},
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Input {
    Floor(floor::Law),
    Index(index::Law),
    Ordered(ordered::Law),
}

fuzz_target!(|input: Input| {
    match input {
        Input::Floor(law) => assert!(floor::check(&law)),
        Input::Index(law) => assert!(index::check(&law)),
        Input::Ordered(law) => assert!(ordered::check(&law)),
    }
});
