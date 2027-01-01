//! Tests that use only public APIs.
//!
//! They are unit tests of the library, not integration tests under `tests/`: Cargo builds every
//! fuzz target of a package for its integration tests, and no test runs a fuzz target.

mod deferred_poison_tape_acceptance;
mod knobs_validation;
mod poison_tape_acceptance;
mod restarting_release;
mod workloads_acceptance;
