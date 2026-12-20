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

    /// Delay after an unresolved attempt before retrying its fetch.
    /// Zero permits immediate retries, subject to the sender's rate limit.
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
    configure(context, config, backfill, |engine| engine)
}

type Peer<E, N, C, B, D> =
    p2p::Engine<E, N, C, B, Key<D>, handler::Handler<D>, handler::Handler<D>>;

/// Starts backfill with a [dependency check](p2p::Preflight) for matched responses.
///
/// Use this when a proof can refer to verification material outside the
/// response. Route the check to the committee for the requested round or
/// height. A missing dependency retries the fetch without penalizing the peer.
/// For self-contained proofs use [init].
#[commonware_macros::stability(ALPHA)]
pub fn init_with_preflight<E, C, B, D, S, R, N>(
    context: E,
    config: Config<N, C, B>,
    backfill: (S, R),
    check: p2p::Preflight<N, Key<D>>,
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
    configure(context, config, backfill, |engine| {
        engine.with_preflight(check)
    })
}

fn configure<E, C, B, D, S, R, N>(
    context: E,
    config: Config<N, C, B>,
    backfill: (S, R),
    configure: impl FnOnce(Peer<E, N, C, B, D>) -> Peer<E, N, C, B, D>,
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
    configure(resolver_engine).start(backfill);
    (HandlerReceiver::new(receiver), resolver)
}
