//! Listener startup and per-connection queues, counters and rate limiters.

use super::{
    channels::{self, Channels},
    data::{Data, EncodedData},
    relay::{self, Prioritized, Receivers},
    throttle::Throttle,
};
use crate::Channel;
use commonware_actor::mailbox;
use commonware_macros::select;
use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, IoBufs, Network, RateLimiter, Spawner, Supervisor,
    iobuf::EncodeExt,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_stream::Sender as StreamSender;
use commonware_utils::Array;
use futures::FutureExt as _;
use std::{collections::BTreeMap, future::Future, hash::Hash, net::SocketAddr, pin::pin};
use thiserror::Error;
use tracing::debug;

/// A failed bind is fatal unless the listener is already shutting down.
pub(super) async fn bind<E: Network + Spawner>(
    context: &E,
    address: SocketAddr,
) -> Option<E::Listener> {
    match context.bind(address).await {
        Ok(listener) => Some(listener),
        Err(_) if context.stopped().now_or_never().is_some() => None,
        Err(err) => panic!("failed to bind listener: {err:?}"),
    }
}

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

    /// Unencoded payload of a control message that can go on the wire.
    type Payload: EncodeExt + Send;

    /// Separates the payload and its send counter, or returns `None` for a kill.
    fn prepare(&self, msg: Self::Message) -> Option<(Self::Payload, &Counter)>;
}

/// A message counts as sent when its batch is submitted to the stream.
enum Pending<M> {
    Control(M, Counter),
    Data(EncodedData),
}

/// Outbound queues, data send counters and the pending batch for one connection.
pub(crate) struct Outbox<N: Array, T: Control> {
    peer: N,

    control: T,
    high: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,
    low: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,

    sent: BTreeMap<Channel, Counter>,
    pending: Vec<Pending<T::Payload>>,
    sending: Vec<IoBufs>,
    size: usize,
}

impl<N: Array, T: Control> Outbox<N, T> {
    /// Creates an outbox that batches at most `size` payloads, with a send counter for each of
    /// `channels`.
    pub(crate) fn new<L: Label<N>>(
        peer: N,
        control: T,
        receivers: Receivers<EncodedData>,
        channels: impl Iterator<Item = Channel>,
        sent: &CounterFamily<L>,
        size: usize,
    ) -> Self {
        let sent = channels
            .map(|channel| (channel, sent.get_or_create_owned(&L::data(&peer, channel))))
            .collect();
        Self {
            peer,
            control,
            high: receivers.high,
            low: receivers.low,
            sent,
            pending: Vec::with_capacity(size),
            sending: Vec::with_capacity(size),
            size,
        }
    }

    /// Awaits the next outbound message.
    ///
    /// Priority order: control > high > low.
    async fn recv(&mut self) -> Prioritized<T::Message, EncodedData> {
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

    /// A kill ends the connection even when the next batch is full of gossip.
    fn stage_control(
        peer: &N,
        control: &T,
        msg: T::Message,
        pending: &mut Vec<Pending<T::Payload>>,
        size: usize,
    ) -> Result<(), Error> {
        let (payload, counter) = control
            .prepare(msg)
            .ok_or_else(|| Error::Killed(peer.to_string()))?;
        if pending.len() < size {
            pending.push(Pending::Control(payload, counter.clone()));
        }
        Ok(())
    }

    fn push(&mut self, msg: Prioritized<T::Message, EncodedData>) -> Result<(), Error> {
        match msg {
            Prioritized::Closed => return Err(Error::Disconnected),
            Prioritized::Control(msg) => {
                Self::stage_control(&self.peer, &self.control, msg, &mut self.pending, self.size)?
            }
            Prioritized::Data(msg) => self.pending.push(Pending::Data(msg)),
        }
        Ok(())
    }

    /// Processes one queued control message without taking application data.
    pub(super) fn check_control(&mut self) -> Result<(), Error> {
        if let Some(msg) = self.control.try_recv() {
            self.push(Prioritized::Control(msg))?;
        }
        Ok(())
    }

    /// Starts a batch with a greeting or ping ahead of queued messages.
    pub(crate) fn append(&mut self, payload: T::Payload, counter: Counter) {
        self.pending.push(Pending::Control(payload, counter));
    }

    /// Appends already-queued messages to the pending batch until it is full.
    ///
    /// Only consumes messages that are already ready, so batching adds no
    /// buffering latency.
    pub(crate) fn fill(&mut self) -> Result<(), Error> {
        while self.pending.len() < self.size
            && let Some(msg) = self.try_recv()
        {
            self.push(msg)?;
        }
        Ok(())
    }

    /// Waits until at least one item is staged for the next flush.
    ///
    /// Returns immediately when control messages captured during the previous write are already
    /// sitting in `self.pending`, allowing the caller's select loop to service timers and fill
    /// any remaining batch slots with application traffic before flushing again.
    pub(crate) async fn ready(&mut self) -> Result<(), Error> {
        if !self.pending.is_empty() {
            return Ok(());
        }
        let msg = self.recv().await;
        self.push(msg)
    }

    /// Polls one pinned write alongside the control mailbox. A kill or closed mailbox
    /// cancels the connection. Excess unreliable gossip can be dropped while stalled.
    pub(crate) async fn flush<S: StreamSender, E: From<Error>>(
        &mut self,
        sender: &mut S,
        map_send: impl Fn(S::Error) -> E,
    ) -> Result<(), E> {
        // Count at submission because a kill can discard the batch during fill.
        for entry in self.pending.drain(..) {
            let payload = match entry {
                Pending::Control(payload, counter) => {
                    counter.inc();
                    payload.encode_iobufs()
                }
                Pending::Data(msg) => {
                    self.sent
                        .get(&msg.channel)
                        .expect("outbound message on invalid channel")
                        .inc();
                    msg.payload
                }
            };
            self.sending.push(payload);
        }
        let mut send = pin!(sender.send_many(self.sending.drain(..)));

        // Keep draining control after the next batch fills so a kill can always pass.
        loop {
            select! {
                result = &mut send => return result.map_err(&map_send),
                msg = self.control.recv() => {
                    let msg = msg.ok_or(Error::Disconnected)?;
                    Self::stage_control(
                        &self.peer, &self.control, msg, &mut self.pending, self.size,
                    )?;
                },
            }
        }
    }
}

/// Inbound rate limiters, application senders and the invalid counter for one connection.
pub(crate) struct Inbox<E: Clock, N: Array> {
    peer: N,
    channels: BTreeMap<Channel, (Throttle<E>, mailbox::UnreliableSender<channels::Inbound<N>>)>,
    invalid: Counter,
}

impl<E: Clock + Supervisor, N: Array> Inbox<E, N> {
    /// Creates a rate limiter for each registered channel.
    pub(crate) fn new<L: Label<N>>(
        context: &E,
        peer: N,
        channels: Channels<N>,
        received: &CounterFamily<L>,
        limited: &CounterFamily<L>,
    ) -> Self {
        let mut inbound = BTreeMap::new();
        for (channel, (rate, sender)) in channels.collect() {
            let label = L::data(&peer, channel);
            let limiter = RateLimiter::new(
                rate,
                context
                    .child("rate_limiter")
                    .with_attribute("channel", channel),
            );
            let throttle = Throttle::new(limiter, received, limited, &label);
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
    pub(crate) async fn deliver(&mut self, data: Data) -> Result<(), Error> {
        let Some((throttle, sender)) = self.channels.get_mut(&data.channel) else {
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

/// Waits for `context` to stop or for either handler to finish, aborting any remaining handler
/// on exit.
///
/// Returns `Ok(Ok(()))` if `context` stops first, otherwise the result of the first handler to
/// finish.
pub(crate) async fn wait<E: Send + 'static>(
    context: &impl Spawner,
    send: Handle<Result<(), E>>,
    receive: Handle<Result<(), E>>,
) -> Result<Result<(), E>, RuntimeError> {
    let send = send.abort_on_drop();
    let receive = receive.abort_on_drop();
    let mut shutdown = context.stopped();
    select! {
        _ = &mut shutdown => {
            debug!("context shutdown, stopping peer");
            Ok(Ok(()))
        },
        send_result = send.join() => send_result,
        receive_result = receive.join() => receive_result,
    }
}
