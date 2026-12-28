//! What Merkle verification guarantees, stated in Rust and proved in Lean.
//!
//! Production verifies ranges, a single element included, with `Proof::verify_range_inclusion` and
//! multi-proofs with `Proof::verify_multi_inclusion` of `proof.rs`. The laws call them and reason
//! about the roots they rebuild with the reconstructions of `environment::proof`, which production
//! does not run. `cargo lawful` extracts
//! `commonware-storage` from this module's laws to Lean with Charon and Aeneas and proves that
//! every function of `laws` returns `true` on every input, for every implementation of its
//! traits (the cryptographic `Hasher` beneath production's `Standard` hasher, and `AsRef<[u8]>` for
//! elements) and of the traits they require (such as the `Digest` of a `Hasher`) whose functions
//! return, and for every family that meets the assumptions of
//! `environment::model::family::AssumedFamily`: on which inputs its functions return,
//! that its peaks tile the leaves and that no two of its nodes share a position. `mmr::lawful`
//! and `mmb::lawful` prove them of production's MMR and MMB, so the laws hold for both.
//! Digests are compared by their bytes, so nothing is assumed about their `==`, and the hash is
//! not assumed collision resistant.
//!
//! The module is split by how much review each part needs:
//!
//! - `laws`: the laws, their inputs in `laws::inputs`, and in `laws::terms` what they
//!   are stated in, such as what a collision is. An auditor reads all of it.
//! - `laws::attacker`: the openings and proofs the adversary sends, which bound what the
//!   binding laws quantify over. An auditor reads all of it.
//! - `environment`: what the laws run on. Its `environment::model` is the honest structure,
//!   which production computes in code that is not extracted, and its `environment::proof` the
//!   reconstruction of a root that defines the honest root and the nodes whose collisions the
//!   laws report. The laws are stated over them, so an auditor reads them too. Its
//!   `environment::extract` holds the searches that find the collisions the laws report, which
//!   need no review: a law returns `true` only if `is_collision` accepts what they find.
//!
//! With the `fuzzing` feature, `fuzz` runs the laws on production's MMR and MMB, and `tests`
//! runs them in unit tests.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::len_zero
)]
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
#[cfg(all(test, feature = "fuzzing"))]
#[path = "lawful/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use environment::model::family::AssumedFamily;
#[cfg(feature = "fuzzing")]
pub use fuzz::{
    Law, check, check_multi_verifier, check_range_verifier, multi_binding_laws,
    multi_completeness_law, range_completeness_law, range_laws,
};
