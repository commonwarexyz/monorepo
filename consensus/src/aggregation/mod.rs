//! Certify a deterministic digest at one position or across a finite range.
//!
//! Feed authenticated votes and certificates to an [Aggregator] in any order. Supply the
//! local digest when execution reaches the checkpoint. Only a certificate that matches
//! this digest can certify the checkpoint. A conflicting certificate or more than `f`
//! distinct signers who disagree with local execution indicate divergence, even if they
//! disagree with each other.
//!
//! Use [History] when each position needs its own certificate. It can recover a
//! certificate before local execution. The caller supplies repair and storage and
//! confirms each durable write before the window advances.
//!
//! Honest signers must compute the same digest for each checkpoint across restarts.
//! Use a distinct signing namespace for each chain and checkpoint schedule.

mod aggregator;
pub use aggregator::{Aggregator, BatchResult, Error};
#[cfg(not(target_arch = "wasm32"))]
pub mod budget;
#[cfg(not(target_arch = "wasm32"))]
pub mod driver;
mod history;
#[cfg(not(target_arch = "wasm32"))]
pub mod lifecycle;
pub use history::History;
pub mod scheme;
pub mod types;
