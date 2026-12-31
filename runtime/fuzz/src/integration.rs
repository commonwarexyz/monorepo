//! Tests that use only public APIs.
//!
//! They are unit tests of the library, not integration tests under `tests/`: Cargo builds every
//! fuzz target of a package for its integration tests, and no test runs a fuzz target.

mod iobuf_ops_acceptance;
mod iobuf_replay;
mod shared_reads_acceptance;
mod storage_faults_acceptance;
