//! What the laws run on: the definition of BLAKE3 in [`model`], a hasher and a strategy made of
//! it and of the cuts of a law in [`backend`], and plumbing in [`harness`].

#[path = "environment/backend.rs"]
pub(crate) mod backend;
#[path = "environment/harness.rs"]
pub(crate) mod harness;
// The laws here use the hash mode only.
#[allow(dead_code)]
#[path = "../../../../blake3/src/lawful/environment/model.rs"]
pub(crate) mod model;
