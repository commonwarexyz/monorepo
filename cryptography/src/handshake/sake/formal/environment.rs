//! What the claims run on.
//!
//! - [`model`]: the assumptions: the terms that stand for the values of a handshake, the symbolic
//!   instances of the model's traits that honest peers run on, and runs of the model's steps
//!   against the attacker. An auditor reads all of it.
//! - [`harness`]: plumbing that runs the model's and production's steps for the claims. It adds no assumption.
//! - [`extract`]: the searches that find the collisions the claims report. They need no review.

#[path = "environment/extract.rs"]
pub(crate) mod extract;
#[path = "environment/harness.rs"]
pub(crate) mod harness;
#[path = "environment/model.rs"]
pub(crate) mod model;
#[path = "environment/rules.rs"]
pub(crate) mod rules;
