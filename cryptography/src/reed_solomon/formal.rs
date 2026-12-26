//! What the Reed-Solomon codec guarantees, stated in Rust and proved in Lean: the public
//! `engine::tables::mul` is the field product, and the public encoders and decoders of both rates
//! with the `Scalar` engine restore the original shards from any sufficient set of shards.
//!
//! `cargo lawful` extracts production's tables, `Scalar` engine, encoders and decoders and this
//! module to Lean with Charon and Aeneas and proves that every function of [`claims`] returns
//! `true` on every input. Some claims run a model of the codec on one element per shard, and others
//! link it to production.
//!
//! The module is split by how much review each part needs:
//!
//! - [`claims`]: the claims, and in [`claims::inputs`] what each quantifies over. An auditor
//!   reads all of it.
//! - [`environment`]: what the claims run on. In [`environment::model::reference`] the textbook
//!   definitions of the field and the codewords, and in the other files of [`environment::model`] the
//!   model of the codec, element by element: an auditor reads all of it. [`environment::codec`] runs
//!   the public encoders and decoders on shards of bytes, and [`environment::harness`] copies and
//!   places elements for the claims. Neither adds an assumption.
//! - `fuzz`: the claims under a fuzzer, with inputs built from production's values.
//! - `tests`: the claims and the model run on production's functions.

#![allow(
    clippy::missing_const_for_fn,
    reason = "Claims and their harness run on arbitrary inputs, not at compile time."
)]
// cargo lawful compiles this module with cfg(lawful) for its claims alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[path = "formal/environment.rs"]
pub(crate) mod environment;
#[cfg(any(test, feature = "fuzz"))]
#[path = "formal/fuzz.rs"]
pub(crate) mod fuzz;
#[cfg(all(test, feature = "std"))]
#[path = "formal/tests.rs"]
mod tests;
