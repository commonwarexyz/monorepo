//! That production's MMB meets what the laws about Merkle proofs assume of a family
//! (`merkle::lawful::environment::model::family`), stated in Rust and proved in Lean.
//!
//! cargo lawful extracts these laws apart from the others of the crate (`part.families` of
//! `lawful.toml`).

// The code stays in the subset Aeneas translates.
#![allow(clippy::manual_is_multiple_of, clippy::option_if_let_else)]
// cargo lawful compiles this module with cfg(lawful) for its laws alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
