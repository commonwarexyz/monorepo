//! Tracker

use crate::authenticated::lookup::actors::listener;
use commonware_cryptography::PublicKey;
use std::{fmt::Debug, num::NonZeroUsize, time::Duration};

pub mod actor;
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

/// What a tracked peer set registers for each peer beside its address: the
/// [Upgrader::Suite](commonware_stream::Upgrader::Suite) to connect to that peer under.
///
/// The tracker compares suites to tell which ones a peer is accepted under and which connections
/// an evicted peer set leaves without one.
pub trait Suite: Clone + Debug + PartialEq + Send + Sync + 'static {}

impl<S: Clone + Debug + PartialEq + Send + Sync + 'static> Suite for S {}

#[derive(Clone, Debug)]
pub struct Config<C: PublicKey> {
    pub public_key: C,
    pub mailbox_size: NonZeroUsize,
    pub max_peers_per_set: usize,
    pub tracked_peer_sets: NonZeroUsize,
    pub peer_connection_cooldown: Duration,
    pub allow_private_ips: bool,
    pub allow_dns: bool,
    pub bypass_ip_check: bool,
    pub listener: listener::Mailbox,
    pub block_duration: Duration,
}
