//! What the claims run on: the definition of BLAKE3 in [`model`], and the plumbing that hands
//! production its arguments in [`harness`].

#[path = "environment/harness.rs"]
pub(crate) mod harness;
#[path = "environment/model.rs"]
pub(crate) mod model;
