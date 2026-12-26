//! What an ordered database's exclusion proofs guarantee, stated in Rust and proved in Lean.
//!
//! An ordered database's active updates each carry the next active key. `claims::terms::linked`
//! says each is the key production's `find_next_key` (`any/ordered/mod.rs`), which link repair
//! runs, picks after the update's own among the sorted active keys. `claims` states what
//! production's public [`ExclusionProof::verify`](super::proof::ExclusionProof) (`proof.rs`)
//! guarantees about such a database. `cargo lawful` extracts this module and both functions from
//! this crate with Charon and Aeneas and proves that every function of `claims` returns `true` on
//! every input.
//!
//! An auditor reads `claims`, with what an active key and a linked set of updates are
//! (`claims::terms`); `environment::harness` only runs `verify` on each update. That link
//! repair gives every rewritten update the next key `find_next_key` picks, and so keeps the updates
//! linked, is not proved here; the ordered fuzz target checks it.
//!
//! The claims take keys as `u64`. `verify` and `find_next_key` are generic over the key. They only
//! compare keys, clone them and, in `verify`, hand the update to `OperationProof::verify`, of which
//! the claims assume only that it returns. So what they return on a set of keys depends only on
//! how those keys are ordered. Any set of at most 2^64 keys under a strict total order, such as
//! production's fixed-size keys in byte order, maps to `u64` keys in the same order, so the claims
//! carry over to it. That transfer is argued here, not proved in Lean.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(clippy::option_if_let_else, clippy::len_zero)]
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
