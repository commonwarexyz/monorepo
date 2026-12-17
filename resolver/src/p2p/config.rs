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

    /// Delay before retrying an unresolved fetch. Set to zero to retry immediately.
    ///
    /// A submission fails locally if the sender rejects it, has closed or accepts it without the
    /// selected peer. If a pass over due requests has a local failure and no submission succeeds
    /// for its selected peer, the resolver schedules another pass after the longer of this delay
    /// and 1 ms. A quota refill, another request coming due or a change to the queue, targets or
    /// peers can wake it sooner. If every attempt hits a rate limit, the resolver uses the refill
    /// times without adding this delay.
    pub fetch_retry_delay: Duration,

    /// Whether requests are sent with priority over other network messages
    pub priority_requests: bool,

    /// Whether responses are sent with priority over other network messages
    pub priority_responses: bool,
}
