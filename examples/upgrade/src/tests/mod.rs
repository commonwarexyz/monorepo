//! End-to-end runs of both upgrades, and of a node that joins two eras behind.
//!
//! The scenarios in [scenarios] run on two backends:
//!
//! - [simulated]: every node runs in one deterministic runtime over its simulated network.
//! - [processes]: every node runs in its own process over loopback TCP, optionally shaped by a
//!   [netem] profile. These tests are ignored by default.

mod netem;
mod processes;
mod scenarios;
mod simulated;
mod world;
