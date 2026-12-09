//! Per-connection queues, counters and rate limiters shared by the peer actors.

use super::{
    channels::{self, Channels},
    data::{Data, EncodedData},
    relay::{self, Prioritized, Receivers},
    throttle::KeyedThrottle,
};
use crate::Channel;
use commonware_actor::mailbox;
use commonware_macros::select;
use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, IoBufs, KeyedRateLimiter, Quota, Spawner, Supervisor,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_utils::{Array, channel::oneshot, sync::Mutex};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    fmt::Display,
    future::{self, Future},
    hash::Hash,
    sync::Arc,
    vec::Drain,
};
use thiserror::Error;
use tracing::debug;

/// Errors that end a connection in shared peer code.
#[derive(Error, Debug)]
pub(crate) enum Error {
    #[error("peer killed: {0}")]
    Killed(String),
    #[error("peer disconnected")]
    Disconnected,
    #[error("invalid channel")]
    InvalidChannel,
}

/// Counter label for the messages of one connection.
pub(crate) trait Label<N>: Clone + Hash + Eq {
    /// Returns the label for data on `channel`.
    fn data(peer: &N, channel: Channel) -> Self;

    /// Returns the label for messages that fail to decode or name an unregistered channel.
    fn invalid(peer: &N) -> Self;
}

/// Control channel of one connection.
pub(crate) trait Control {
    /// Message received on the control channel.
    type Message;

    /// Awaits the next control message, returning `None` once the channel closes.
    fn recv(&mut self) -> impl Future<Output = Option<Self::Message>> + Send;

    /// Returns the next already-queued control message, if any.
    fn try_recv(&mut self) -> Option<Self::Message>;

    /// Records `msg` as sent and returns its payload.
    fn encode(&self, msg: Self::Message) -> IoBufs;
}

/// Inert control channel for peer actors without outbound control messages.
pub(crate) struct NoControl;

impl Control for NoControl {
    type Message = Infallible;

    fn recv(&mut self) -> impl Future<Output = Option<Self::Message>> + Send {
        future::pending()
    }

    fn try_recv(&mut self) -> Option<Self::Message> {
        None
    }

    fn encode(&self, msg: Self::Message) -> IoBufs {
        match msg {}
    }
}

/// Outbound queues, data send counters and the pending batch for one connection.
pub(crate) struct Outbox<T: Control> {
    control: T,
    high: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,
    low: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,

    sent: BTreeMap<Channel, Counter>,
    batch: Vec<IoBufs>,
    size: usize,
}

impl<T: Control> Outbox<T> {
    /// Creates an outbox that batches at most `size` payloads, with a send counter for each of
    /// `channels`.
    pub(crate) fn new<N: Array, L: Label<N>>(
        peer: &N,
        control: T,
        receivers: Receivers<EncodedData>,
        channels: impl Iterator<Item = Channel>,
        sent: &CounterFamily<L>,
        size: usize,
    ) -> Self {
        let sent = channels
            .map(|channel| (channel, sent.get_or_create_owned(&L::data(peer, channel))))
            .collect();
        Self {
            control,
            high: receivers.high,
            low: receivers.low,
            sent,
            batch: Vec::with_capacity(size),
            size,
        }
    }

    /// Awaits the next outbound message.
    ///
    /// Priority order: control > high > low.
    pub(crate) async fn recv(&mut self) -> Prioritized<T::Message, EncodedData> {
        select! {
            msg = self.control.recv() => msg.map_or(Prioritized::Closed, Prioritized::Control),
            msg = self.high.recv() => msg.map_or(Prioritized::Closed, |msg| Prioritized::Data(
                msg.into_inner()
            )),
            msg = self.low.recv() => msg.map_or(Prioritized::Closed, |msg| Prioritized::Data(
                msg.into_inner()
            )),
        }
    }

    /// Returns the next already-queued outbound message, if any.
    ///
    /// Priority order: control > high > low.
    fn try_recv(&mut self) -> Option<Prioritized<T::Message, EncodedData>> {
        if let Some(msg) = self.control.try_recv() {
            return Some(Prioritized::Control(msg));
        }
        self.high
            .try_recv()
            .or_else(|_| self.low.try_recv())
            .ok()
            .map(|msg| Prioritized::Data(msg.into_inner()))
    }

    /// Records a message as sent and appends its payload to the batch.
    ///
    /// Returns `Err(Error::Disconnected)` if `msg` is `Prioritized::Closed`.
    pub(crate) fn push(&mut self, msg: Prioritized<T::Message, EncodedData>) -> Result<(), Error> {
        let payload = match msg {
            Prioritized::Closed => return Err(Error::Disconnected),
            Prioritized::Control(msg) => self.control.encode(msg),
            Prioritized::Data(msg) => {
                self.sent
                    .get(&msg.channel)
                    .expect("outbound message on invalid channel")
                    .inc();
                msg.payload
            }
        };
        self.batch.push(payload);
        Ok(())
    }

    /// Appends `payload` to the batch without recording it as sent.
    pub(crate) fn append(&mut self, payload: IoBufs) {
        self.batch.push(payload);
    }

    /// Appends already-queued messages to the batch until it is full.
    ///
    /// Only consumes messages that are already ready, so batching adds no
    /// buffering latency.
    pub(crate) fn fill(&mut self) {
        while self.batch.len() < self.size
            && let Some(msg) = self.try_recv()
        {
            self.push(msg).expect("queued message cannot be Closed");
        }
    }

    /// Removes and returns the batched payloads.
    pub(crate) fn drain(&mut self) -> Drain<'_, IoBufs> {
        self.batch.drain(..)
    }
}

/// One-shot cancellation signal shared by a peer's mailbox handles and its connection loop.
#[derive(Clone)]
pub(crate) struct KillSwitch(Arc<Mutex<Option<oneshot::Sender<()>>>>);

impl KillSwitch {
    /// Creates a switch and the receiver passed to [`wait`].
    pub(crate) fn new() -> (Self, oneshot::Receiver<()>) {
        let (sender, receiver) = oneshot::channel();
        (Self(Arc::new(Mutex::new(Some(sender)))), receiver)
    }

    /// Signals [`wait`] to abort both I/O handlers immediately. Subsequent calls are no-ops.
    pub(crate) fn trigger(&self) {
        if let Some(sender) = self.0.lock().take() {
            let _ = sender.send(());
        }
    }
}

/// Shared per-channel keyed rate limiters for inbound application traffic across a network.
///
/// Old and replacement connections for the same peer share one bucket per channel, so overlapping
/// or rapid replacements cannot reset or multiply a peer's quota.
pub(crate) struct Limiters<E: Clock + Supervisor, N: Array> {
    inner: Arc<LimitersInner<E, N>>,
}

struct LimitersInner<E: Clock + Supervisor, N: Array> {
    context: E,
    channels: Mutex<BTreeMap<Channel, Arc<KeyedRateLimiter<N, E>>>>,
}

impl<E: Clock + Supervisor, N: Array> Clone for Limiters<E, N> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<E: Clock + Supervisor, N: Array> Limiters<E, N> {
    /// Creates a limiter store using `context` to derive one clock per channel.
    pub(crate) fn new(context: E) -> Self {
        Self {
            inner: Arc::new(LimitersInner {
                context,
                channels: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// Returns the shared rate limiter for `channel`, creating it with `quota` on first use and
    /// pruning peers whose buckets have fully replenished.
    fn channel(&self, channel: Channel, quota: Quota) -> Arc<KeyedRateLimiter<N, E>> {
        let limiter = self
            .inner
            .channels
            .lock()
            .entry(channel)
            .or_insert_with(|| {
                Arc::new(KeyedRateLimiter::hashmap_with_clock(
                    quota,
                    self.inner
                        .context
                        .child("rate_limiter")
                        .with_attribute("channel", channel),
                ))
            })
            .clone();
        limiter.retain_recent();
        limiter
    }
}

/// Rate limiter and application channel sender for one inbound channel.
type InboxChannel<E, N> = (
    KeyedThrottle<E, N>,
    mailbox::UnreliableSender<channels::Inbound<N>>,
);

/// Inbound rate limiters, application senders and the invalid counter for one connection.
pub(crate) struct Inbox<E: Clock, N: Array> {
    peer: N,
    channels: BTreeMap<Channel, InboxChannel<E, N>>,
    invalid: Counter,
}

impl<E: Clock + Supervisor, N: Array> Inbox<E, N> {
    /// Attaches this connection's channels to the shared per-`(peer, channel)` rate limiters.
    pub(crate) fn new<L: Label<N>>(
        peer: N,
        channels: Channels<N>,
        limiters: &Limiters<E, N>,
        received: &CounterFamily<L>,
        limited: &CounterFamily<L>,
    ) -> Self {
        let mut inbound = BTreeMap::new();
        for (channel, (rate, sender)) in channels.collect() {
            let label = L::data(&peer, channel);
            let limiter = limiters.channel(channel, rate);
            let throttle = KeyedThrottle::new(peer.clone(), limiter, received, limited, &label);
            inbound.insert(channel, (throttle, sender));
        }
        let invalid = received.get_or_create_owned(&L::invalid(&peer));
        Self {
            peer,
            channels: inbound,
            invalid,
        }
    }

    /// Returns the registered channels.
    pub(crate) fn channels(&self) -> impl Iterator<Item = Channel> + '_ {
        self.channels.keys().copied()
    }

    /// Counts a message that failed to decode.
    pub(crate) fn invalid(&self) {
        self.invalid.inc();
    }

    /// Rate limits `data` and enqueues it on its channel, dropping it if the channel is full or
    /// closed.
    ///
    /// Returns [Error::InvalidChannel] if `data` names an unregistered channel.
    pub(crate) async fn deliver(&self, data: Data) -> Result<(), Error> {
        let Some((throttle, sender)) = self.channels.get(&data.channel) else {
            debug!(peer = ?self.peer, channel = data.channel, "invalid channel");
            self.invalid.inc();
            return Err(Error::InvalidChannel);
        };
        throttle.receive(true).await;

        // Send message to application without blocking.
        //
        // We intentionally drop messages when the application buffer is
        // full rather than blocking. Blocking here would also block
        // processing of the peer's other messages, causing the peer
        // connection to stall and potentially disconnect.
        let _ = sender.enqueue(channels::Inbound((self.peer.clone(), data.message)));
        Ok(())
    }
}

/// Returns an error if `killed` has already fired or all of its senders have been dropped.
pub(crate) fn check_killed(
    peer: &impl Display,
    killed: &mut oneshot::Receiver<()>,
) -> Result<(), Error> {
    match killed.try_recv() {
        Ok(()) => Err(Error::Killed(peer.to_string())),
        Err(oneshot::error::TryRecvError::Closed) => Err(Error::Disconnected),
        Err(oneshot::error::TryRecvError::Empty) => Ok(()),
    }
}

/// Waits for `context` to stop, for `killed` to fire or close, or for either handler to finish,
/// aborting both handlers before returning.
///
/// Returns `Ok(Ok(()))` if `context` stops first, `Ok(Err(Error::Killed(_)))` if `killed` fires
/// first, `Ok(Err(Error::Disconnected))` if all kill senders drop without triggering, otherwise
/// the result of the first handler to finish.
pub(crate) async fn wait<E: From<Error> + Send + 'static>(
    context: &impl Spawner,
    peer: &impl Display,
    mut killed: oneshot::Receiver<()>,
    mut send: Handle<Result<(), E>>,
    mut receive: Handle<Result<(), E>>,
) -> Result<Result<(), E>, RuntimeError> {
    let mut shutdown = context.stopped();
    let result = select! {
        _ = &mut shutdown => {
            debug!("context shutdown, stopping peer");
            Ok(Ok(()))
        },
        res = &mut killed => match res {
            Ok(()) => Ok(Err(Error::Killed(peer.to_string()).into())),
            Err(_) => Ok(Err(Error::Disconnected.into())),
        },
        send_result = &mut send => send_result,
        receive_result = &mut receive => receive_result,
    };
    send.abort();
    receive.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::router;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{
        IoBuf, Runner as _, deterministic,
        telemetry::metrics::{EncodeStruct, MetricsExt},
    };
    use commonware_utils::{NZU32, NZUsize};
    use std::time::Duration;

    #[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
    struct TestLabel {
        peer: ed25519::PublicKey,
        channel: u64,
    }

    impl Label<ed25519::PublicKey> for TestLabel {
        fn data(peer: &ed25519::PublicKey, channel: Channel) -> Self {
            Self {
                peer: peer.clone(),
                channel,
            }
        }

        fn invalid(peer: &ed25519::PublicKey) -> Self {
            Self {
                peer: peer.clone(),
                channel: u64::MAX,
            }
        }
    }

    fn channels_for(
        context: &deterministic::Context,
        quota: Quota,
    ) -> Channels<ed25519::PublicKey> {
        let (tx, _rx) = mailbox::new_unreliable::<router::Message<ed25519::PublicKey>>(
            context.child("router"),
            NZUsize!(4),
        );
        let messenger = router::Messenger::unbound();
        messenger.bind(router::Mailbox::new(tx));
        let mut channels = Channels::new(messenger, 1024, NZUsize!(4));
        let _ = channels.register(0, quota, context.child("channel"));
        channels
    }

    #[test]
    fn shared_limiters_enforce_quota_across_connections() {
        deterministic::Runner::default().start(|context| async move {
            let peer_a = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_b = ed25519::PrivateKey::from_seed(2).public_key();
            let limiters = Limiters::new(context.child("limiters"));
            let received: CounterFamily<TestLabel> = context.family("received", "received");
            let limited: CounterFamily<TestLabel> = context.family("limited", "limited");
            let quota = Quota::per_second(NZU32!(1));

            let channels = channels_for(&context, quota);
            let old_a = Inbox::new(
                peer_a.clone(),
                channels.clone(),
                &limiters,
                &received,
                &limited,
            );
            let new_a = Inbox::new(
                peer_a.clone(),
                channels.clone(),
                &limiters,
                &received,
                &limited,
            );
            let inbox_b = Inbox::new(peer_b.clone(), channels, &limiters, &received, &limited);

            let msg = || Data {
                channel: 0,
                message: IoBuf::from(b"hi"),
            };

            // Old connection consumes peer A's burst at t = 0.
            let start = context.current();
            old_a.deliver(msg()).await.unwrap();
            assert_eq!(context.current(), start);

            // A different peer still has its own independent burst at t = 0.
            inbox_b.deliver(msg()).await.unwrap();
            assert_eq!(context.current(), start);

            // Replacement connection for peer A shares the exhausted bucket and waits 1s.
            new_a.deliver(msg()).await.unwrap();
            assert_eq!(context.current(), start + Duration::from_secs(1));
            assert_eq!(limited.get(&TestLabel::data(&peer_a, 0)).unwrap().get(), 1);
            assert_eq!(limited.get(&TestLabel::data(&peer_b, 0)).unwrap().get(), 0);
        });
    }
}
