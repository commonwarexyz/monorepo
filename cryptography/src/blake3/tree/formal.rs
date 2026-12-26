//! What hashing across a [Strategy](commonware_parallel::Strategy) guarantees, stated in Rust and
//! proved in Lean.
//!
//! `hash_across` and `hash_many` split BLAKE3 trees at the batch boundaries that a strategy
//! chooses and join the subtrees in order. `claims` states that the digests are those of BLAKE3 for
//! every choice of boundaries. `cargo lawful` extracts the claims to Lean with Charon and Aeneas
//! and proves that every function of `claims` returns `true` on every input.
//!
//! - `claims`: the claims, and their inputs in `claims::inputs`. An auditor reads all of it.
//! - `environment`: `environment::model` is the definition of BLAKE3 that the claims of
//!   `commonware-cryptography-blake3` compare that crate with; `environment::backend` makes a
//!   [Backend](super::Backend) of it, and has a strategy that splits at given cuts.
//!   `environment::harness` is plumbing.
//!
//! `tests` runs the claims on production.

// Explicit loops keep the code in the subset Aeneas translates.
#![allow(clippy::needless_range_loop)]
// cargo lawful extracts the claims without the tests, their only callers.
#![cfg_attr(lawful, allow(dead_code))]

// The crate links `alloc` itself only without `std`.
extern crate alloc;

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;
#[cfg(test)]
#[path = "formal/tests.rs"]
mod tests;
