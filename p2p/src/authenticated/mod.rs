//! Communicate with a fixed set of authenticated peers.
//!
//! [discovery] operates under the assumption that peer addresses aren't known in
//! advance, and that they need to be discovered. Bootstrappers are used to
//! connect to the network and discover peers.
//!
//! [lookup] operates under the assumption that peer addresses are known in advance,
//! and that they can be looked up by their identifiers.

use std::fmt::Debug;

mod channels;
mod connection;
mod data;
pub use crate::sizing::peer_set_limit;
pub use data::{MAX_PAYLOAD_OVERHEAD, max_size};
pub(crate) mod dialing;
pub mod discovery;
mod handshake;
pub mod lookup;
mod mailbox;
pub use mailbox::Mailbox;
mod relay;
mod router;
mod stream;
mod throttle;
#[cfg(test)]
mod utils;

/// What a tracked peer set registers for each peer: the
/// [Upgrader::Suite](commonware_stream::Upgrader::Suite) to connect to that peer under.
///
/// A tracker compares suites to tell which ones a peer is accepted under and which connections
/// an evicted peer set leaves without one.
pub trait Suite: Clone + Debug + Eq + Send + Sync + 'static {}

impl<S: Clone + Debug + Eq + Send + Sync + 'static> Suite for S {}

/// Tells whether two suites can be the two suites of one connection, as
/// [Upgrader::pairs](commonware_stream::Upgrader::pairs) of the network's handshake does. The
/// first is the own suite and the second the suite of the peer.
pub(crate) type Pairs<S> = fn(&S, &S) -> bool;
