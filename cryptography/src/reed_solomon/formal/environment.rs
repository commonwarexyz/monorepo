//! What the claims run on:
//!
//! - [`model`]: what production does not compute. In [`model::reference`] the textbook
//!   definitions of the field and the codewords, and in the other files a model of the codec on
//!   shards of one field element each.
//! - [`codec`]: runs the public encoders and decoders on shards of bytes.
//! - [`harness`]: plumbing that copies and places elements for the claims. It adds no assumption.

#[path = "environment/codec.rs"]
pub(crate) mod codec;
#[path = "environment/harness.rs"]
pub(crate) mod harness;
#[path = "environment/model.rs"]
pub(crate) mod model;
