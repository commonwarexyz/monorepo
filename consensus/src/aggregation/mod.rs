//! Certify a deterministic digest at one epoch and height.
//!
//! Feed authenticated votes and certificates to an [Aggregator] in any order. Supply the
//! local digest when execution reaches the checkpoint. Only a certificate that matches
//! this digest can certify the checkpoint. A conflicting certificate or more than `f`
//! distinct signers who disagree with local execution indicate divergence, even if they
//! disagree with each other.
//!
//! Honest signers must compute the same digest for each checkpoint across restarts.
//! Use a distinct signing namespace for each chain and checkpoint schedule.

mod aggregator;
pub use aggregator::{Aggregator, BatchResult, Error};
pub mod scheme;
pub mod types;
