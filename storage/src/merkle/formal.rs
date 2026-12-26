//! What Merkle verification guarantees, stated in Rust and proved in Lean.
//!
//! Production verifies ranges, a single element included, with `Proof::verify_range_inclusion` and
//! multi-proofs with `Proof::verify_multi_inclusion` of `proof.rs`. The claims call them and reason
//! about the roots they rebuild with the reconstructions of `environment::proof`, which production
//! does not run. `cargo lawful` extracts
//! `commonware-storage` from this module's claims to Lean with Charon and Aeneas and proves that
//! every function of `claims` returns `true` on every input, for every implementation of its
//! traits (the cryptographic `Hasher` beneath production's `Standard` hasher, and `AsRef<[u8]>` for
//! elements) and of the traits they require (such as the `Digest` of a `Hasher`) whose functions
//! return, and for every family that meets the assumptions of
//! `environment::model::family::AssumedFamily`: on which inputs its functions return,
//! that its peaks tile the leaves and that no two of its nodes share a position. `mmr::formal`
//! and `mmb::formal` prove them of production's MMR and MMB, so the claims hold for both.
//! Digests are compared by their bytes, so nothing is assumed about their `==`, and the hash is
//! not assumed collision resistant.
//!
//! The module is split by how much review each part needs:
//!
//! - `claims`: the claims, their inputs in `claims::inputs`, and in `claims::terms` what they
//!   are stated in, such as what a collision is. An auditor reads all of it.
//! - `claims::attacker`: the openings and proofs the adversary sends, which bound what the
//!   binding claims quantify over. An auditor reads all of it.
//! - `environment`: what the claims run on. Its `environment::model` is the honest structure,
//!   which production computes in code that is not extracted, and its `environment::proof` the
//!   reconstruction of a root that defines the honest root and the nodes whose collisions the
//!   claims report. The claims are stated over them, so an auditor reads them too. Its
//!   `environment::extract` holds the searches that find the collisions the claims report, which
//!   need no review: a claim returns `true` only if `is_collision` accepts what they find.
//!
//! With the `fuzzing` feature, `fuzz` runs the claims on production's MMR and MMB, and `tests`
//! runs them in unit tests.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::question_mark,
    clippy::manual_map,
    clippy::len_zero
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
#[cfg(all(test, feature = "fuzzing"))]
#[path = "formal/tests.rs"]
mod tests;

#[cfg(feature = "fuzzing")]
pub use environment::model::family::AssumedFamily;
#[cfg(feature = "fuzzing")]
pub use fuzz::{
    Claim, check, check_multi_verifier, check_range_verifier, multi_binding_claims,
    multi_completeness_claim, range_claims, range_completeness_claim,
};
