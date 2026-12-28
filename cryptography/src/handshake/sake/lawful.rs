//! What the SAKE handshake guarantees, stated in Rust and proved in Lean.
//!
//! Cargo lawful extracts both the handshake model in `environment/rules.rs` and production's
//! public steps in `protocol.rs`. Four refinement laws compare their results. The public
//! laws assume the BLAKE3, X25519 and codec functions they reach return.
//! The laws about single steps hold for every hash, and exhibit a collision where a hash with
//! collisions could break them. The laws about runs run the steps on a symbolic instance of the
//! traits, against an attacker who controls the network and the schedule and can compromise
//! identity keys and what a peer keeps between its steps.
//!
//! The module is split by how much review each part needs:
//!
//! - [`laws`]: the laws, and in [`laws::terms`] what they are stated in, such as which
//!   earlier event a law asks for. An auditor reads all of it.
//! - [`laws::attacker`]: what the attacker controls: what it computes from the terms it knows,
//!   and the actions of a run. An auditor reads all of it: it bounds what the laws about runs quantify
//!   over.
//! - [`environment`]: what the laws run on. In [`environment::model`] the assumptions: the
//!   terms that stand for the values of a handshake, the symbolic instances of the model's traits
//!   that honest peers run on, and runs of the model's steps against the attacker. An auditor
//!   reads all of it. [`environment::harness`] is plumbing that packages single steps for the
//!   laws, and [`environment::extract`] holds the searches for the collisions the laws report;
//!   neither adds an assumption.
//!
//! The tests and the \`fuzz\` module, which the \`sake_lawful\` fuzz target drives, run the laws on
//! production's BLAKE3 and on small runs, and run production's public steps (BLAKE3, X25519 and
//! Ed25519) beside the hashed instance to check that both accept and reject the same messages
//! for the same reason.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::match_like_matches_macro,
    clippy::redundant_pattern_matching,
    clippy::vec_init_then_push
)]
#![allow(
    clippy::missing_const_for_fn,
    reason = "Laws and their harness run on arbitrary inputs, not at compile time."
)]
// cargo lawful extracts the laws about production's public steps without the tests
// and the fuzz glue, the only callers of the rest of this module.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;

#[cfg(any(test, feature = "fuzz"))]
#[path = "lawful/fuzz.rs"]
mod fuzz;
#[cfg(all(test, feature = "std"))]
#[path = "lawful/tests.rs"]
mod tests;

#[cfg(feature = "fuzz")]
pub use fuzz::fuzz;
