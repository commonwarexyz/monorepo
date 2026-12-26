//! What the SAKE handshake guarantees, stated in Rust and proved in Lean.
//!
//! Cargo lawful extracts both the handshake model in `environment/rules.rs` and production's
//! public steps in `protocol.rs`. Four refinement claims compare their results. The public
//! claims assume the BLAKE3, X25519 and codec functions they reach return.
//! The claims about single steps hold for every hash, and exhibit a collision where a hash with
//! collisions could break them. The claims about runs run the steps on a symbolic instance of the
//! traits, against an attacker who controls the network and the schedule and can compromise
//! identity keys and what a peer keeps between its steps.
//!
//! The module is split by how much review each part needs:
//!
//! - [`claims`]: the claims, and in [`claims::terms`] what they are stated in, such as which
//!   earlier event a claim asks for. An auditor reads all of it.
//! - [`claims::attacker`]: what the attacker controls: what it computes from the terms it knows,
//!   and the actions of a run. An auditor reads all of it: it bounds what the claims about runs quantify
//!   over.
//! - [`environment`]: what the claims run on. In [`environment::model`] the assumptions: the
//!   terms that stand for the values of a handshake, the symbolic instances of the model's traits
//!   that honest peers run on, and runs of the model's steps against the attacker. An auditor
//!   reads all of it. [`environment::harness`] is plumbing that packages single steps for the
//!   claims, and [`environment::extract`] holds the searches for the collisions the claims report;
//!   neither adds an assumption.
//!
//! The tests and the \`fuzz\` module, which the \`sake_formal\` fuzz target drives, run the claims on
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
    reason = "Claims and their harness run on arbitrary inputs, not at compile time."
)]
// cargo lawful extracts the claims about production's public steps without the tests
// and the fuzz glue, the only callers of the rest of this module.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;

#[cfg(any(test, feature = "fuzz"))]
#[path = "formal/fuzz.rs"]
mod fuzz;
#[cfg(all(test, feature = "std"))]
#[path = "formal/tests.rs"]
mod tests;

#[cfg(feature = "fuzz")]
pub use fuzz::fuzz;
