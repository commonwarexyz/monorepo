//! What an ordered database's exclusion proofs guarantee, stated in Rust and proved in Lean.
//!
//! An ordered database's active updates each carry the next active key. `laws::terms::linked`
//! says each is the key production's `find_next_key` (`any/ordered/mod.rs`), which link repair
//! runs, picks after the update's own among the sorted active keys. `laws` states what
//! production's public [`ExclusionProof::verify`](super::proof::ExclusionProof) (`proof.rs`)
//! guarantees about such a database. `cargo lawful` extracts this module and both functions from
//! this crate with Charon and Aeneas and proves that every function of `laws` returns `true` on
//! every input.
//!
//! An auditor reads `laws`, with what an active key and a linked set of updates are
//! (`laws::terms`); `environment::harness` only runs `verify` on each update. That link
//! repair gives every rewritten update the next key `find_next_key` picks, and so keeps the updates
//! linked, is not proved here; the ordered fuzz target checks it.
//!
//! The laws take keys as `u64`. `verify` and `find_next_key` are generic over the key. They only
//! compare keys, clone them and, in `verify`, hand the update to `OperationProof::verify`, of which
//! the laws assume only that it returns. So what they return on a set of keys depends only on
//! how those keys are ordered. Any set of at most 2^64 keys under a strict total order, such as
//! production's fixed-size keys in byte order, maps to `u64` keys in the same order, so the laws
//! carry over to it. That transfer is argued here, not proved in Lean.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(clippy::option_if_let_else, clippy::len_zero)]
// cargo lawful compiles this module with cfg(lawful) for its laws alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[cfg(feature = "fuzzing")]
#[path = "lawful/fuzz.rs"]
mod fuzz;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use fuzz::{Law, check};
