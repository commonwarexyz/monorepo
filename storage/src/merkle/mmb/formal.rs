//! That production's MMB meets what the claims about Merkle proofs assume of a family
//! (`merkle::formal::environment::model::family`), stated in Rust and proved in Lean.
//!
//! cargo lawful extracts these claims apart from the others of the crate (`part.families` of
//! `lawful.toml`).

// The code stays in the subset Aeneas translates.
#![allow(clippy::manual_is_multiple_of, clippy::option_if_let_else)]
// cargo lawful compiles this module with cfg(lawful) for its claims alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;
