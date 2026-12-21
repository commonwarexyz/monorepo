use commonware_p2p::{Blocker, Provider};
use commonware_parallel::Strategy;
use commonware_utils::Array;
use std::num::NonZeroUsize;

/// Configuration for the [super::Engine].
pub struct Config<N, MCfg, D, B, T>
where
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    T: Strategy,
{
    /// The name of the participant.
    pub name: N,

    /// Capacity of the application inbox.
    ///
    /// Requests beyond this capacity wait in order. While in overflow, broadcasts with the same
    /// digest combine recipients and are handled once at the first broadcast's position, including
    /// cache updates and subscriber notifications. Canceled overflow requests are discarded.
    pub mailbox_size: NonZeroUsize,

    /// The maximum number of cached items per sender.
    pub deque_size: usize,

    /// Whether messages are sent over the network as priority.
    pub priority: bool,

    /// The configuration for the codec item.
    pub codec_config: MCfg,

    /// Provider for peer set changes (eviction follows the tracked primary sets; see
    /// [`buffered`](super)).
    pub peer_provider: D,

    /// Blocks peers whose messages fail to decode.
    pub blocker: B,

    /// Strategy for decoding inbound messages and computing their digests. The engine caches
    /// messages in the order it receives completed jobs, which can differ from arrival order.
    pub strategy: T,
}
