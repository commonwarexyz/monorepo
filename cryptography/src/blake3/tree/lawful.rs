//! What hashing across a [Strategy](commonware_parallel::Strategy) guarantees, stated in Rust and
//! proved in Lean.
//!
//! `hash_across` and `hash_many` split BLAKE3 trees at the batch boundaries that a strategy
//! chooses and join the subtrees in order. `laws` states that the digests are those of BLAKE3 for
//! every choice of boundaries. `cargo lawful` extracts the laws to Lean with Charon and Aeneas
//! and proves that every function of `laws` returns `true` on every input.
//!
//! - `laws`: the laws, and their inputs in `laws::inputs`. An auditor reads all of it.
//! - `environment`: `environment::model` is the definition of BLAKE3 that the laws of
//!   `commonware-cryptography-blake3` compare that crate with; `environment::backend` makes a
//!   [Backend](super::Backend) of it, and has a strategy that splits at given cuts.
//!   `environment::harness` is plumbing.
//!
//! `tests` runs the laws on production.

// Explicit loops keep the code in the subset Aeneas translates.
#![allow(clippy::needless_range_loop)]
// cargo lawful extracts the laws without the tests, their only callers.
#![cfg_attr(lawful, allow(dead_code))]

// The crate links `alloc` itself only without `std`.
extern crate alloc;

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;
