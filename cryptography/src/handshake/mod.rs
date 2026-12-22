//! Authenticated handshakes.

pub mod sake;

commonware_macros::stability_mod!(ALPHA, mod signed);
#[commonware_macros::stability(ALPHA)]
pub use signed::{commit_syn, commit_syn_ack, start_transcript};
