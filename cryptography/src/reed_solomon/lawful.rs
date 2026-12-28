//! What the Reed-Solomon codec guarantees, stated in Rust and proved in Lean: the public
//! `engine::tables::mul` is the field product, and the public encoders and decoders of both rates
//! with the `Scalar` engine restore the original shards from any sufficient set of shards.
//!
//! `cargo lawful` extracts production's tables, `Scalar` engine, encoders and decoders and this
//! module to Lean with Charon and Aeneas and proves that every function of [`laws`] returns
//! `true` on every input. Some laws run a model of the codec on one element per shard, and others
//! link it to production.
//!
//! The module is split by how much review each part needs:
//!
//! - [`laws`]: the laws, and in [`laws::inputs`] what each quantifies over. An auditor
//!   reads all of it.
//! - [`environment`]: what the laws run on. In [`environment::model::reference`] the textbook
//!   definitions of the field and the codewords, and in the other files of [`environment::model`] the
//!   model of the codec, element by element: an auditor reads all of it. [`environment::codec`] runs
//!   the public encoders and decoders on shards of bytes, and [`environment::harness`] copies and
//!   places elements for the laws. Neither adds an assumption.
//! - `fuzz`: the laws under a fuzzer, with inputs built from production's values.
//! - `tests`: the laws and the model run on production's functions.

#![allow(
    clippy::missing_const_for_fn,
    reason = "Laws and their harness run on arbitrary inputs, not at compile time."
)]
// cargo lawful compiles this module with cfg(lawful) for its laws alone, without the tests
// and the fuzzer that call the rest.
#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/environment.rs"]
pub(crate) mod environment;
#[cfg(any(test, feature = "fuzz"))]
#[path = "lawful/fuzz.rs"]
pub(crate) mod fuzz;
#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(all(test, feature = "std"))]
#[path = "lawful/tests.rs"]
mod tests;
