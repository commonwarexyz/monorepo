//! Tracker

use crate::{
    Ingress,
    authenticated::discovery::types::{KnownSuites, Myself},
};
use commonware_utils::Array;
use std::{num::NonZeroUsize, time::Duration};

mod actor;
mod bit_set;
mod directory;
pub(crate) mod ingress;
mod metadata;
mod metrics;
mod record;
mod reservation;

pub use actor::Actor;
#[cfg(test)]
pub(crate) use ingress::Message;
pub use ingress::{Mailbox, Oracle};
pub use metadata::Metadata;
pub use reservation::Reservation;

#[derive(Clone, Debug)]
pub struct Config<N: Array, S> {
    pub myself: Myself<N, S>,
    /// The suite each tracked peer set registers for each of its names, by set index, keyed
    /// sets included. Shared with the peer actors, which read it to verify the records of a
    /// named gossip message under the suites of its set.
    pub known: KnownSuites<N, S>,
    /// Each bootstrapper with its configured address and the suite it is reached under until a
    /// tracked peer set first names it.
    pub bootstrappers: Vec<(N, Ingress, S)>,
    pub allow_private_ips: bool,
    pub allow_dns: bool,
    pub mailbox_size: NonZeroUsize,
    pub max_peers_per_set: usize,
    pub tracked_peer_sets: NonZeroUsize,
    pub peer_connection_cooldown: Duration,
    pub peer_gossip_max_count: usize,
    /// Largest message, in bytes, that a connection carries.
    pub max_frame_size: usize,
    pub dial_fail_limit: usize,
    pub block_duration: Duration,
}
