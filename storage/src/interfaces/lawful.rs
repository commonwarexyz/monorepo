//! Executable laws over buffers and fresh, healthy storage. See lawful/README.md.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
mod environment;
#[cfg(feature = "fuzzing")]
#[path = "lawful/fuzz.rs"]
mod fuzz;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use fuzz::{Law, check};
