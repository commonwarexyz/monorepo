//! What `Strategy::fold` guarantees, stated in Rust and proved in Lean.
//!
//! A strategy may split the items of a fold into segments and combine their results in any
//! shape. `laws` states the one relation every shape must satisfy, and states it of
//! production's [`Sequential`](crate::Sequential). `cargo lawful` extracts
//! `commonware-parallel` from this module's laws to Lean with Charon and Aeneas and proves that
//! every function of `laws` returns `true` on every input.
//!
//! The module is split by how much review each part needs:
//!
//! - `laws`: the laws, their inputs in `laws::inputs`, and in `laws::terms` what they
//!   are stated in: the term a fold builds and what a fold tree is. An auditor reads all of it.
//!
//! `tests` runs the laws on production in unit tests.

// Explicit matches keep the code in the subset Aeneas translates.
#![allow(clippy::option_if_let_else, clippy::question_mark, clippy::manual_map)]
// cargo lawful extracts the laws without the tests, their only callers.
#![cfg_attr(lawful, allow(dead_code))]

// The crate links `alloc` itself only without `std`.
extern crate alloc;

#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;
