//! Authenticated handshakes.

pub mod sake;

mod signed;
#[commonware_macros::stability(ALPHA)]
pub use signed::{commit_names, commit_syn, commit_syn_ack, start_transcript};
