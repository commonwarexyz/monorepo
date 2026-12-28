//! What this crate's hashing guarantees, stated in Rust and proved in Lean.
//!
//! Production hashes with batched kernels, a stack of pending subtrees and special cases for
//! common lengths. `laws` states that every one of these returns what the short recursive
//! definition of BLAKE3 in `environment::model` returns. `cargo lawful` extracts this crate from
//! the laws to Lean with Charon and Aeneas and proves that every function of `laws` returns
//! `true` on every input.
//!
//! The module is split by how much review each part needs:
//!
//! - `laws`: the laws, and their inputs in `laws::inputs`. An auditor reads all of it.
//! - `environment`: `environment::model` is the definition of BLAKE3 that the laws compare
//!   production with. An auditor reads all of it, beside the BLAKE3 paper.
//!   `environment::harness` hands production its arguments.
//!
//! `tests` runs the laws on production, and the model on the official implementation.

// Explicit loops keep the code in the subset Aeneas translates.
#![allow(clippy::needless_range_loop, clippy::manual_memcpy)]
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
