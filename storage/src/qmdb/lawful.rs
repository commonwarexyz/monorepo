//! What the encoding of a QMDB operation guarantees, stated in Rust and proved in Lean.
//!
//! The harness calls production's `Write` implementation on keyless operations with raw value
//! encodings. The laws state when those bytes determine the operation and what a proof binds.
//! Cargo lawful extracts the laws and the production encoders together.
//!
//! An auditor reads `laws`, with its inputs and the terms it is stated in, `laws::attacker`,
//! the proofs the adversary sends, and the production encoders; `environment` only runs production's code. With
//! the `fuzzing` feature, `fuzz` runs the laws on production's keyless operations and checks that
//! production writes the bytes `environment::harness` renders.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::vec_init_then_push
)]
// cargo lawful compiles this module with cfg(lawful) for its laws alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[cfg(feature = "fuzzing")]
#[path = "lawful/fuzz.rs"]
mod fuzz;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use fuzz::{
    Law, check, encodes_fixed, encodes_variable, fixed_injective_law, keyless_proof_laws,
    variable_injective_law,
};
