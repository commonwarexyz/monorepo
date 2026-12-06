//! Epoch-transition orchestrator managing epoch-scoped Vinaigrette presigner actors.
//!
//! Mirrors [`crate::dkg::orchestrator`]: runs one single-epoch
//! [`presigner::Actor`](commonware_consensus::simplex::scheme::vinaigrette::presigner::Actor)
//! per active epoch on a multiplexed P2P channel, cleanly shutting down the prior epoch's
//! presigner upon entering the next epoch after proactive resharing while keeping the
//! committee's compact public key `cpk` constant.

mod actor;
mod ingress;
mod metrics;

pub use actor::{Actor, Config, EpochSpec};
pub use ingress::{Mailbox, Message};
