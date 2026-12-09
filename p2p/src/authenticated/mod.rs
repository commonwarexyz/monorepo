//! Communicate with a fixed set of authenticated peers.
//!
//! [discovery] operates under the assumption that peer addresses aren't known in
//! advance, and that they need to be discovered. Bootstrappers are used to
//! connect to the network and discover peers.
//!
//! [lookup] operates under the assumption that peer addresses are known in advance,
//! and that they can be looked up by their identifiers.

use commonware_cryptography::PublicKey;
use commonware_stream::{SakeCupsSuite, sake};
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
<<<<<<< HEAD
/// For the suite of a bootstrapper that no tracked peer set names, see
/// [discovery::Records::default_suite].
///
=======
>>>>>>> f6ba8c30d ([p2p] Remove unresolved discovery::Records link and extra blank lines)
/// `track` derives the suite from the name in every peer set. A peer whose suite does not follow
/// from its name must never be registered with `track`, or the node expects the wrong suite from
/// it for as long as that set is tracked.
pub trait Keyed<N>: Suite {
    /// Returns the suite of the peer named `name`.
    fn keyed(name: &N) -> Self;
}

/// An upgrader with one way to connect uses the unit suite for every peer.
impl<N> Keyed<N> for () {
    fn keyed(_: &N) -> Self {}
}

/// A peer registered without a suite is named by the key it holds, and its suite names no
/// versions.
///
/// A name that is a label of the key's type is not told apart from a key, so a network whose
/// names are labels registers its peers with `track_suites` only.
impl<P: PublicKey> Keyed<P> for SakeCupsSuite {
    fn keyed(_: &P) -> Self {
        Self::keyed::<P, _>(sake::X25519)
    }
}

/// Test suites are small integers that do not depend on the name.
#[cfg(test)]
impl<N> Keyed<N> for u8 {
    fn keyed(_: &N) -> Self {
        0
    }
}
