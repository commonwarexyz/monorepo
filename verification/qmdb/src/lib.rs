//! Extracts production's floor walk and the formal statement about it to Lean.
//!
//! Both are compiled unchanged from `storage`: `floor/walk.rs` is the code under proof and
//! `floor/spec.rs` states, in Rust, the claim that Lean proves. `spec.rs` reaches the walk as
//! `super::Walk`, as it does in `storage::qmdb::floor`. See the README for what an auditor reads.

#![allow(dead_code)]

#[path = "../../../storage/src/qmdb/floor/walk.rs"]
mod walk;

pub(crate) use walk::Walk;

#[path = "../../../storage/src/qmdb/floor/spec.rs"]
mod spec;

extern crate alloc;

#[path = "../../../storage/src/index/chain.rs"]
mod chain;

#[path = "../../../storage/src/index/spec.rs"]
mod index_spec;
