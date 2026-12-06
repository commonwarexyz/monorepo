//! Communicate with a fixed set of authenticated peers.
//!
//! [discovery] operates under the assumption that peer addresses aren't known in
//! advance, and that they need to be discovered. Bootstrappers are used to
//! connect to the network and discover peers.
//!
//! [lookup] operates under the assumption that peer addresses are known in advance,
//! and that they can be looked up by their identifiers.

use commonware_stream::SakeCupsSuite;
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

/// A [Suite] that follows from a peer's name, so a peer set may register the peer without one.
///
/// `track` registers this suite for every peer. A suite that needs more than the name, such as a
/// key the name does not contain, does not implement this. Its peers are registered with
/// `track_suites`.
///
/// `discovery` does not consult this trait for bootstrappers. It reaches a bootstrapper that no
/// tracked peer set names under the suite its handshake gives the name
/// ([discovery::Upgrader::named]). On a [SakeCups](commonware_stream::SakeCups) network whose peers
/// are named by their keys (the name type is the key type), that is the suite this trait gives.
///
/// `track` derives the suite from the name in every peer set. A peer whose suite does not follow
/// from its name must never be registered with `track`, or the node expects the wrong suite from
/// it for as long as that set is tracked.
pub trait Named<N>: Suite {
    /// Returns the suite of the peer named `name`.
    fn named(name: &N) -> Self;
}

/// An upgrader with one way to connect uses the unit suite for every peer.
impl<N> Named<N> for () {
    fn named(_: &N) -> Self {}
}

/// A peer registered without a suite is named by the key it holds, and its suite names no
/// versions.
///
/// A name that is a label of the key's type is not told apart from a key, so a network whose
/// names are labels registers its peers with `track_suites` only.
impl<P: Clone + Debug + Eq + Send + Sync + 'static> Named<P> for SakeCupsSuite<P> {
    fn named(_: &P) -> Self {
        Self::keyed()
    }
}

/// Test suites are small integers that do not depend on the name.
#[cfg(test)]
impl<N> Named<N> for u8 {
    fn named(_: &N) -> Self {
        0
    }
}
