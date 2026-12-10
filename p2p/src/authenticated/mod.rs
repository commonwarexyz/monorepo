//! Communicate with a fixed set of authenticated peers.
//!
//! [discovery] operates under the assumption that peer addresses aren't known in
//! advance, and that they need to be discovered. Bootstrappers are used to
//! connect to the network and discover peers.
//!
//! [lookup] operates under the assumption that peer addresses are known in advance,
//! and that they can be looked up by their identifiers.

use commonware_cryptography::PublicKey;
use commonware_stream::{SakeCupsSuite, cups, sake};
use std::fmt::Debug;

mod channels;
mod connection;
mod data;
pub use crate::sizing::peer_set_limit;
pub use data::{MAX_PAYLOAD_OVERHEAD, max_size};
pub(crate) mod dialing;
pub mod discovery;
pub mod lookup;
mod mailbox;
pub use mailbox::Mailbox;
mod relay;
mod router;
mod stream;
mod throttle;

/// What a tracked peer set registers for each peer: the
/// [Upgrader::Suite](commonware_stream::Upgrader::Suite) to connect to that peer under.
///
/// A tracker compares suites to tell which ones a peer is accepted under and which connections
/// an evicted peer set leaves without one.
pub trait Suite: Clone + Debug + Eq + Send + Sync + 'static {}

impl<S: Clone + Debug + Eq + Send + Sync + 'static> Suite for S {}

/// A [Suite] for peers identified directly by their keys.
///
/// Every peer is dialed and accepted under the suite its name gives. A suite that needs more than
/// the name, such as a key the name does not contain, does not implement this.
pub(crate) trait Keyed<N>: Suite {
    /// Returns the suite of the keyed peer `name`.
    fn keyed(name: &N) -> Self;
}

/// An upgrader with one way to connect uses the unit suite for every peer.
impl<N> Keyed<N> for () {
    fn keyed(_: &N) -> Self {}
}

/// A peer is named by the key it holds and runs SAKE V1 and CUPS V1.
///
/// A name that is a label of the key's type is not told apart from a key, so every peer must be
/// named by the key it holds.
impl<P: PublicKey> Keyed<P> for SakeCupsSuite {
    fn keyed(_: &P) -> Self {
        Self::keyed::<P, _>(sake::X25519, sake::Legacy::V1, cups::Version::V1)
    }
}

/// Tells whether two suites can be the two suites of one connection, as
/// [Upgrader::pairs](commonware_stream::Upgrader::pairs) of the network's handshake does. The
/// first is the own suite and the second the suite of the peer.
pub(crate) type Pairs<S> = fn(&S, &S) -> bool;
