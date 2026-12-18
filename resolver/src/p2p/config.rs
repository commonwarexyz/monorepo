use crate::{Consumer, p2p::Producer};
use bytes::Bytes;
use commonware_p2p::{Blocker, Provider};
use commonware_utils::{Array, NonZeroDuration, Span};
use std::{num::NonZeroUsize, time::Duration};

/// Configuration for the peer actor.
pub struct Config<
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    Key: Span,
    Con: Consumer<Key = Key, Value = Bytes>,
    Pro: Producer<Key = Key>,
> {
    /// Manages the current set of peers.
    ///
    /// Peer selection for outbound fetches is documented in the [`p2p`](crate::p2p) module.
    pub peer_provider: D,

    /// Blocks peers that send undecodable messages or invalid response data
    /// and reports which peers are currently blocked.
    pub blocker: B,

    /// The consumer that gets notified when data is available
    pub consumer: Con,

    /// The producer that serves data requests
    pub producer: Pro,

    /// The maximum size of the mailbox backlog
    pub mailbox_size: NonZeroUsize,

    /// Local identity of the participant (if any).
    pub me: Option<N>,

    /// Maximum wait for a response.
    pub fetch_timeout: NonZeroDuration,

    /// Delay before retrying an unresolved fetch. Set to zero to retry it immediately.
    ///
    /// If a sender rejects a request, has closed, or accepts it without the selected peer, the
    /// submission fails. If a pass has a failed submission and no accepted submission includes its
    /// selected peer, the resolver schedules a retry after the longer of this delay and 1 ms. A
    /// quota refill or another fetch coming due can wake the resolver sooner.
    pub fetch_retry_delay: Duration,

    /// Whether requests are sent with priority over other network messages
    pub priority_requests: bool,

    /// Whether responses are sent with priority over other network messages
    pub priority_responses: bool,
}
