//! Fuzzing harnesses for `commonware-glue`.

// The cluster harnesses nest the runtime, consensus, marshal, the stateful
// actor, and QMDB in one future; computing its layout exceeds the default
// query depth.
#![recursion_limit = "256"]

#[cfg(test)]
mod integration;
#[cfg(feature = "stateful-all")]
pub mod reach_audit;
#[cfg(feature = "stateful-all")]
pub mod seed_gen;
pub mod stateful;
pub mod transfers;
