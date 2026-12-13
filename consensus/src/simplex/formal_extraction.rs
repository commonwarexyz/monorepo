//! Extraction entry point for Simplex production decisions and their claims.
#![allow(dead_code)]
#[path = "collector_rules.rs"]
pub mod collector_rules;
#[path = "finality.rs"]
pub mod finality;
#[path = "../types/fixed_epoch.rs"]
pub(crate) mod fixed_epoch;
#[path = "formal.rs"]
pub mod formal;
#[path = "parent_span.rs"]
pub mod parent_span;
#[path = "recovery.rs"]
pub mod recovery;
#[path = "actors/voter/signing.rs"]
pub mod signing;
#[path = "actors/voter/slot_core.rs"]
pub mod slot_core;
#[path = "../../../utils/src/faults/threshold.rs"]
pub mod threshold;

#[cfg(feature = "arbitrary")]
pub use formal::fuzz::{Claim, check};

#[path = "formal/impl-spec.rs"]
pub mod impl_spec;
