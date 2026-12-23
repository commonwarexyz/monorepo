//! Build and verify blocks for the example log.
//!
//! The application returns the body digest as soon as Marshal accepts the block for storage.
//! This lets the producer prepare the next block while Marshal writes the previous one.
//!
//! Verification waits for a durable copy and checks it against the expected header. Marshal's
//! relay broadcasts the complete block when consensus publishes the signed header.

mod actor;
mod block;
mod mailbox;
mod reporter;

use crate::{bench::Schedule, committee::Suite};
pub use actor::Actor;
pub use block::{Block, Body};
use commonware_consensus::multimmit::{marshal, types::ChainId};
use commonware_cryptography::{Sha256, ed25519, sha256::Digest};
pub use mailbox::Mailbox;
pub use reporter::OutputReporter;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

/// Marshal mailbox type used by this example.
pub type Marshal = marshal::Mailbox<Sha256, Suite, Body>;

/// Marshal's relay that broadcasts this node's staged blocks to peers.
pub type Relay = marshal::Relay<Digest, ed25519::PublicKey>;

/// How a producer shapes its blocks.
#[derive(Clone, Debug)]
pub struct Production {
    /// Bytes of junk data placed in every block body.
    pub body_size: usize,
    /// Minimum time between builds. Zero adds no delay beyond waiting for input and capacity.
    pub interval: Duration,
    /// Payload arrival rate of each producer, independent of the others. `None` saturates input.
    pub offered_bytes_per_second: Option<NonZeroU64>,
    /// Finite benchmark arrivals, mutually exclusive with the constant input rate.
    pub schedule: Option<Schedule>,
}

/// Configuration for the application [`Actor`].
pub struct Config {
    /// Seed mixed into every junk body.
    pub seed: u64,
    /// How this producer shapes its blocks.
    pub production: Production,
    /// Most recent local blocks tracked from input submission to finality and ordering.
    pub tracked_blocks: NonZeroUsize,
    /// This node's producer chain, if it produces.
    pub producer_chain: Option<ChainId>,
    /// Consensus quorum, set when a [benchmark](crate::bench) is configured.
    pub benchmark_quorum: Option<NonZeroUsize>,
    /// Messages buffered by the actor's mailbox.
    pub mailbox_size: NonZeroUsize,
}
