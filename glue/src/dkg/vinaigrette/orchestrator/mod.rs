//! Epoch-transition orchestration for Vinaigrette presigners and Simplex consensus engines.
//!
//! Provides two composable orchestrators:
//! - [`Actor`] / [`Mailbox`]: Manages one multiplexed Vinaigrette
//!   [`presigner::Actor`](commonware_consensus::simplex::scheme::vinaigrette::presigner::Actor)
//!   per epoch over a single P2P MPC channel.
//! - [`EngineActor`] / [`EngineMailbox`]: Mirrors [`crate::dkg::orchestrator::Actor`],
//!   running one [`simplex::Engine`](commonware_consensus::simplex::Engine) per epoch gated
//!   on [`Gate`](crate::dkg::fence::Gate) and persisted in [`state_sync::Plan`](super::state_sync::Plan).

mod actor;
mod engine;
mod ingress;
mod metrics;

pub use actor::{Actor, Config, EpochSpec};
pub use engine::{EngineActor, EngineConfig, EngineMailbox, EngineMessage};
pub use ingress::{Mailbox, Message};
