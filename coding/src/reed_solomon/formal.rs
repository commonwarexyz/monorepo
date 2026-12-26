//! What the Reed-Solomon scheme guarantees, stated in Rust and proved in Lean.
//!
//! The claims run [`environment::rules`], a model of production's scheme over an abstract erasure
//! code and vector commitment. Cargo lawful extracts this module and production's `check` to Lean
//! and proves that every function of [`claims`] returns `true` on every input, for every
//! implementation of its traits whose functions return. One of them proves that production's
//! `check` does what the model's does; `encode` and `decode` are only compared by tests.
//!
//! The module is split by how much review each part needs, in the layout every formal module
//! follows (`formal/STYLE.md`):
//!
//! - [`claims`]: the claims, each taking the model (or any `Backend`, for the claims that hold
//!   on every one) and its input from [`claims::inputs`], and in [`claims::terms`] what they are
//!   stated in, such as what a collision is. An auditor reads all of it.
//! - [`claims::attacker`]: what the adversary controls, the shards it hands out and the values it
//!   commits to. An auditor reads all of it.
//! - [`environment::model`]: the instance of the rules' `Backend` the claims run on: any hash
//!   of the shared hash model, any vector commitment, and an erasure code given as a table of
//!   codewords ([`environment::model::code`]). These are the assumptions the claims rest on, so
//!   an auditor reads all of it.
//! - [`environment::rules`]: the model of production's scheme, to read beside `reed_solomon.rs`.
//! - [`environment::production`]: production's hasher and Merkle tree as a `Backend`, on which the
//!   model's `check` is compared with production's. It adds no assumption.
//! - [`environment::harness`]: plumbing that checks lists of shards for the claims. It adds no
//!   assumption.
//!
//! `fuzz` (under tests and the `fuzzing` feature) runs the claims on SHA-256, production's BMT
//! and tables of production's Reed-Solomon codewords, and compares the model's decisions with
//! production's decode; the tests run it on fixed inputs.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::match_like_matches_macro,
    clippy::needless_range_loop,
    clippy::ptr_arg
)]
// cargo lawful compiles this module with cfg(lawful) for its claims alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;

#[cfg(any(test, feature = "fuzzing"))]
#[path = "formal/fuzz.rs"]
pub(crate) mod fuzz;
#[cfg(test)]
#[path = "formal/tests.rs"]
mod tests;
