#![no_main]

//! Runs the formally verified claims about the floor walk, the index chain and exclusion proofs
//! (`cargo lawful`) on production.

use arbitrary::Arbitrary;
use commonware_storage::{
    index::formal as index,
    qmdb::{current::ordered::formal as ordered, floor::formal as floor},
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Input {
    Floor(floor::Claim),
    Index(index::Claim),
    Ordered(ordered::Claim),
}

fuzz_target!(|input: Input| {
    match input {
        Input::Floor(claim) => assert!(floor::check(&claim)),
        Input::Index(claim) => assert!(index::check(&claim)),
        Input::Ordered(claim) => assert!(ordered::check(&claim)),
    }
});
