//! Extracts production's single-element verification and its formal statements to Lean.
//!
//! Both are compiled unchanged from `storage`: `proof/element.rs` is the code under proof and
//! `spec.rs` (with `spec/extract.rs`) states, in Rust, the assumption and the claims that Lean
//! proves. The modules mirror `storage::merkle`, so the files' relative paths resolve the same
//! way in both crates. See the README for what an auditor reads.

#![allow(dead_code)]

extern crate alloc;

#[path = "../../../storage/src/merkle/proof/element.rs"]
mod element;

#[path = "../../../storage/src/merkle/proof/multi.rs"]
mod multi;

#[path = "../../../storage/src/merkle/proof/range.rs"]
mod range;

mod proof {
    pub(crate) use super::{element, multi, range};
}

#[path = "../../../storage/src/merkle/spec.rs"]
mod spec;

#[path = "../../../storage/src/qmdb/operation/frame.rs"]
mod frame;

/// Mirrors `storage::merkle`, so that `crate::merkle::{proof, spec}` resolve in both crates.
mod merkle {
    pub(crate) use crate::{proof, spec};
}

/// Mirrors `storage::qmdb`, so that `crate::qmdb::operation::frame` resolves in both crates.
mod qmdb {
    pub(crate) mod operation {
        pub(crate) use crate::frame;
    }
}

#[path = "../../../storage/src/qmdb/spec.rs"]
mod qmdb_spec;
