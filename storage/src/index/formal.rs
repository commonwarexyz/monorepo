//! What the chain of a translated key guarantees, stated in Rust and proved in Lean.
//!
//! Every key whose translated key is the same shares one chain: production's `Cursor` and `Values`
//! (`storage.rs`) walk and change it. `environment::harness` runs them on one chain, whose inline
//! value is held by `Slot` in place of an entry of the index's hash or tree map and whose overflow
//! values are in production's overflow map, and `claims` states what holds. `cargo lawful` extracts
//! this module and `storage.rs` from this crate to Lean with Charon and Aeneas and proves that every
//! function of `claims` returns `true` on every input.
//!
//! The claims range over every chain, so over every way an adversary makes keys collide, and over
//! every way a caller may drive the cursor: how many values it steps over before it updates one,
//! or that it steps past the last before it inserts. Production's callers (`any::Db::get_with_loc`,
//! `index_build::find_update_op` and `index_build::update_at_cursor`) choose those steps by
//! reading the operation at each location; that choice is not proved.
//!
//! The claims compare production's cursor with production's iterator, so there is no model of
//! the chain: an auditor reads `claims` (with `claims::terms`); `environment::harness`
//! only runs production's code. The code uses explicit loops and matches, which Aeneas translates
//! without hand-written models.

// Explicit matches and loops, `mem::replace` over `mem::take`, and `while let Some(_)` over
// `is_some`, keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::manual_map,
    clippy::single_match,
    clippy::len_zero,
    clippy::manual_unwrap_or_default,
    clippy::mem_replace_with_default,
    clippy::redundant_pattern_matching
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
pub use fuzz::{Claim, check};
