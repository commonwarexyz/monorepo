//! What this crate's hashing guarantees, stated in Rust and proved in Lean.
//!
//! Production hashes with batched kernels, a stack of pending subtrees and special cases for
//! common lengths. `claims` states that every one of these returns what the short recursive
//! definition of BLAKE3 in `environment::model` returns. `cargo lawful` extracts this crate from
//! the claims to Lean with Charon and Aeneas and proves that every function of `claims` returns
//! `true` on every input.
//!
//! The module is split by how much review each part needs:
//!
//! - `claims`: the claims, and their inputs in `claims::inputs`. An auditor reads all of it.
//! - `environment`: `environment::model` is the definition of BLAKE3 that the claims compare
//!   production with. An auditor reads all of it, beside the BLAKE3 paper.
//!   `environment::harness` hands production its arguments.
//!
//! `tests` runs the claims on production, and the model on the official implementation.

// Explicit loops keep the code in the subset Aeneas translates.
#![allow(clippy::needless_range_loop, clippy::manual_memcpy)]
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
