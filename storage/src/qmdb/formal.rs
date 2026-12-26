//! What the encoding of a QMDB operation guarantees, stated in Rust and proved in Lean.
//!
//! The harness calls production's `Write` implementation on keyless operations with raw value
//! encodings. The claims state when those bytes determine the operation and what a proof binds.
//! Cargo lawful extracts the claims and the production encoders together.
//!
//! An auditor reads `claims`, with its inputs and the terms it is stated in, `claims::attacker`,
//! the proofs the adversary sends, and the production encoders; `environment` only runs production's code. With
//! the `fuzzing` feature, `fuzz` runs the claims on production's keyless operations and checks that
//! production writes the bytes `environment::harness` renders.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::vec_init_then_push
)]
// cargo lawful compiles this module with cfg(lawful) for its claims alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;
#[cfg(feature = "fuzzing")]
#[path = "formal/fuzz.rs"]
mod fuzz;
#[cfg(test)]
#[path = "formal/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use fuzz::{
    Claim, check, encodes_fixed, encodes_variable, fixed_injective_claim, keyless_proof_claims,
    variable_injective_claim,
};
