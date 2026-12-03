//! Tracker

use crate::authenticated::lookup::actors::listener;
use commonware_cryptography::PublicKey;
use std::{num::NonZeroUsize, time::Duration};

pub mod actor;
mod directory;
pub(crate) mod ingress;
mod metadata;
mod metrics;
mod record;
mod reservation;

pub use crate::authenticated::Suite;
pub use actor::Actor;
#[cfg(test)]
pub(crate) use ingress::Message;
pub use ingress::{Mailbox, Oracle};
pub use metadata::Metadata;
pub use reservation::Reservation;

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
