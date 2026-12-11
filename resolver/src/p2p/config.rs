use crate::{Consumer, p2p::Producer};
use bytes::Bytes;
use commonware_cryptography::PublicKey;
use commonware_p2p::{Blocker, Provider};
use commonware_utils::{NonZeroDuration, Span};
use std::{num::NonZeroUsize, time::Duration};

/// Configuration for the peer actor.
pub struct Config<
    P: PublicKey,
    D: Provider<PublicKey = P>,
    B: Blocker<PublicKey = P>,
    Key: Span,
    Con: Consumer<Key = Key, Value = Bytes>,
    Pro: Producer<Key = Key>,
> {
    /// Manages the current set of peers.
    ///
    /// Peer selection for outbound fetches is documented in the [`p2p`](crate::p2p) module.
    pub peer_provider: D,

    /// Blocks peers that send invalid responses and reports which peers are
    /// currently blocked.
    pub blocker: B,

    /// The consumer that gets notified when data is available
    pub consumer: Con,

    /// The producer that serves data requests
    pub producer: Pro,

    /// The maximum size of the mailbox backlog
    pub mailbox_size: NonZeroUsize,

    /// Local identity of the participant (if any).
    pub me: Option<P>,

    /// Maximum wait for a response.
    pub fetch_timeout: NonZeroDuration,

    /// Delay after an unresolved attempt before retrying its fetch. Zero retries at once. When the
    /// resolver can send no request and at least one submission failed, it tries again after this
    /// delay, or after 1ms if the delay is zero, because a rejected submission spends no quota. It
    /// tries sooner if a peer's quota refills or another fetch becomes due first.
    pub fetch_retry_delay: Duration,

    /// Whether requests are sent with priority over other network messages
    pub priority_requests: bool,

    /// Whether responses are sent with priority over other network messages
    pub priority_responses: bool,
}
