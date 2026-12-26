//! What the claims run on: the definition of BLAKE3 in [`model`], a hasher and a strategy made of
//! it and of the cuts of a claim in [`backend`], and plumbing in [`harness`].

#[path = "environment/backend.rs"]
pub(crate) mod backend;
#[path = "environment/harness.rs"]
pub(crate) mod harness;
// The claims here use the hash mode only.
#[allow(dead_code)]
#[path = "../../../../blake3/src/formal/environment/model.rs"]
pub(crate) mod model;
