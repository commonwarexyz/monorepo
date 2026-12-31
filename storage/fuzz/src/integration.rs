//! Tests that use only public APIs.
//!
//! They are unit tests of the library, not integration tests under `tests/`: Cargo builds every
//! fuzz target of a package for its integration tests, and no test runs a fuzz target.

mod qmdb_partitioned_init_acceptance;
