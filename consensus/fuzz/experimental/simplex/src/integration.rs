//! Tests that use only public APIs.
//!
//! They are unit tests of the library, not integration tests under `tests/`: Cargo builds every
//! fuzz target of a package for its integration tests, and no test runs a fuzz target.

mod blackout_acceptance;
mod blackout_restart_race;
mod clog_families;
mod consensus_c4_acceptance;
mod consensus_c6_acceptance;
#[cfg(feature = "blame")]
mod consensus_c7_acceptance;
#[cfg(feature = "blame")]
mod invalid_certificates_acceptance;
mod knob_override;
mod knobs_validation;
mod named_stalls;
mod proposal_switch_acceptance;
mod restarting_release;
