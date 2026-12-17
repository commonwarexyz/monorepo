//! P2P resolver plumbing reused by the standard and coding marshal variants.

use crate::simplex::marshal::resolver::handler::{
    self, Annotation, Key, Receiver as HandlerReceiver,
};
use commonware_actor::mailbox;
use commonware_cryptography::Digest;
use commonware_p2p::{Blocker, Provider, Receiver as P2pReceiver, Sender};
use commonware_resolver::p2p;
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_utils::{Array, NonZeroDuration};
use rand_core::Rng;
use std::{num::NonZeroUsize, time::Duration};

/// Configuration for the P2P [Resolver](commonware_resolver::Resolver).
pub struct Config<N, C, B>
where
    N: Array,
    C: Provider<Name = N>,
    B: Blocker<Name = N>,
{
    /// The name that identifies this node.
    pub name: N,

    /// The provider of the peer set that fetches are sent to.
    ///
    /// A fetch without targets may be sent to any peer of the latest set, primary or secondary.
    /// A fetch with targets, such as one from
    /// [`hint_finalized`](crate::simplex::marshal::core::Mailbox::hint_finalized), is sent only to
    /// its targets in that set.
    pub peer_provider: C,

    /// Blocks peers that send undecodable backfill messages or invalid response data.
    pub blocker: B,

    /// The size of the request mailbox backlog.
    pub mailbox_size: NonZeroUsize,

    /// Timeout for requests.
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

/// Mailbox for issuing marshal backfill requests.
pub type Mailbox<D, N> = p2p::Mailbox<Key<D>, N, Annotation>;

/// Initialize a P2P resolver.
pub fn init<E, C, B, D, S, R, N>(
    context: E,
    config: Config<N, C, B>,
    backfill: (S, R),
) -> (HandlerReceiver<D>, Mailbox<D, N>)
where
    E: Rng + Spawner + Clock + Metrics,
    C: Provider<Name = N>,
    B: Blocker<Name = N>,
    D: Digest,
    S: Sender<Name = N>,
    R: P2pReceiver<Name = N>,
    N: Array,
{
    // Every handler entry is one message the network admitted on the backfill channel, and peer
    // requests are dropped once the ready queue is full, so hold as many as the channel.
    let (sender, receiver) = mailbox::new(context.child("handler"), backfill.1.capacity());
    let handler = handler::Handler::new(sender);
    let (resolver_engine, resolver) = p2p::Engine::new(
        context.child("resolver"),
        p2p::Config {
            peer_provider: config.peer_provider,
            blocker: config.blocker,
            consumer: handler.clone(),
            producer: handler,
            mailbox_size: config.mailbox_size,
            me: Some(config.name),
            fetch_timeout: config.fetch_timeout,
            fetch_retry_delay: config.fetch_retry_delay,
            priority_requests: config.priority_requests,
            priority_responses: config.priority_responses,
        },
    );
    resolver_engine.start(backfill);
    (HandlerReceiver::new(receiver), resolver)
}
