//! Listener startup and per-connection queues, counters and rate limiters.

use super::{
    channels::{self, Channels},
    data::{Data, EncodedData, MAX_PAYLOAD_OVERHEAD},
    relay::{self, Receivers},
    throttle::Throttle,
};
use crate::Channel;
use commonware_actor::mailbox;
use commonware_codec::varint::MAX_U32_VARINT_SIZE;
use commonware_macros::select;
use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, IoBufs, Network, RateLimiter, Spawner, Supervisor,
    iobuf::EncodeExt,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_stream::Sender as StreamSender;
use commonware_utils::{Array, Widen, channel::oneshot};
use std::{collections::BTreeMap, future::Future, hash::Hash, net::SocketAddr};
use thiserror::Error;
use tracing::debug;

/// Revocation can interrupt listener startup. All other bind failures are fatal.
pub(super) async fn bind<E: Network>(context: &E, address: SocketAddr) -> Option<E::Listener> {
    match context.bind(address).await {
        Ok(listener) => Some(listener),
        Err(RuntimeError::Closed) => None,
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

/// Tracker replies ready to join an outbound batch.
pub(crate) trait Control {
    /// Waits for a reply, or returns `None` when the tracker disconnects.
    fn recv(&mut self) -> impl Future<Output = Option<Frame>> + Send;

    /// Takes a queued reply without waiting to fill the batch.
    fn try_recv(&mut self) -> Option<Frame>;
}

/// Data frames use the outbox's channel counter without cloning it per message.
enum Sent {
    Data(Channel),
    Control(Counter),
}

/// A wire frame and the counter to increment when the stream takes its batch.
pub(crate) struct Frame {
    payload: IoBufs,
    sent: Sent,
}

impl Frame {
    /// Encode a tracker reply, greeting or ping without counting it yet.
    pub(crate) fn control(message: impl EncodeExt, counter: Counter) -> Self {
        Self {
            payload: message.encode_iobufs(),
            sent: Sent::Control(counter),
        }
    }

    fn data(message: relay::Message<EncodedData>) -> Self {
        let EncodedData { channel, payload } = message.into_inner();
        Self {
            payload,
            sent: Sent::Data(channel),
        }
    }
}

/// The tracker can end a connection once. Each probe checks for termination
/// before taking more work or polling the stream.
///
/// ```text
/// idle or filling    kill > tracker reply > high data > low data
/// writing            kill > send_many
/// ```
pub(crate) struct Outbox<N: Array, T: Control> {
    peer: N,
    kill: oneshot::Receiver<()>,
    control: T,
    high: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,
    low: mailbox::UnreliableReceiver<relay::Message<EncodedData>>,

    sent: BTreeMap<Channel, Counter>,
    pending: Vec<Frame>,
    size: usize,

    /// Bytes of one application message at the limit. The stream's own limit can be larger,
    /// because it also fits gossip that depends on local settings.
    max_batch_bytes: usize,
}

impl<N: Array, T: Control> Outbox<N, T> {
    /// Creates an outbox that batches at most `size` payloads, with a send counter for each of
    /// `channels`. `max_message_size` is the application payload limit that peers share.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new<L: Label<N>>(
        peer: N,
        kill: oneshot::Receiver<()>,
        control: T,
        receivers: Receivers<EncodedData>,
        channels: impl Iterator<Item = Channel>,
        sent: &CounterFamily<L>,
        size: usize,
        max_message_size: usize,
    ) -> Self {
        let sent = channels
            .map(|channel| (channel, sent.get_or_create_owned(&L::data(&peer, channel))))
            .collect();
        Self {
            peer,
            kill,
            control,
            high: receivers.high,
            low: receivers.low,
            sent,
            pending: Vec::with_capacity(size),
            size,
            max_batch_bytes: max_message_size
                .saturating_add(Widen::<usize>::widen(MAX_PAYLOAD_OVERHEAD)),
        }
    }

    /// Start a batch with a locally generated greeting or ping.
    pub(crate) fn append(&mut self, message: impl EncodeExt, counter: Counter) {
        self.pending.push(Frame::control(message, counter));
    }

    /// Waits for the first frame of a batch. A dropped tracker ends the connection.
    pub(crate) async fn ready(&mut self) -> Result<(), Error> {
        let first = select! {
            kill = &mut self.kill => return Err(Self::terminated(&self.peer, kill)),
            msg = self.control.recv() => match msg {
                Some(frame) => frame,

                // The tracker can send Kill and close gossip between these two polls.
                // Only the one-shot distinguishes a kill from a dropped mailbox.
                None => return Err(Self::terminated(&self.peer, (&mut self.kill).await)),
            },
            msg = self.high.recv() => Frame::data(msg.ok_or(Error::Disconnected)?),
            msg = self.low.recv() => Frame::data(msg.ok_or(Error::Disconnected)?),
        };
        self.pending.push(first);
        Ok(())
    }

    /// Adds only frames already waiting. Recheck priority for each free slot.
    pub(crate) fn fill(&mut self) -> Result<(), Error> {
        while self.pending.len() < self.size {
            match self.kill.try_recv() {
                Ok(()) => return Err(Error::Killed(self.peer.to_string())),
                Err(oneshot::error::TryRecvError::Closed) => return Err(Error::Disconnected),
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
            if let Some(frame) = self.control.try_recv() {
                self.pending.push(frame);
            } else if let Ok(msg) = self.high.try_recv().or_else(|_| self.low.try_recv()) {
                self.pending.push(Frame::data(msg));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn terminated(peer: &N, kill: Result<(), oneshot::error::RecvError>) -> Error {
        match kill {
            Ok(()) => Error::Killed(peer.to_string()),
            Err(_) => Error::Disconnected,
        }
    }

    /// A ready kill takes priority over starting or resuming a write. The caller must
    /// discard the connection on error because the stream may have sent a partial frame.
    pub(crate) async fn flush<S: StreamSender, E: From<Error>>(
        &mut self,
        sender: &mut S,
        map_send: impl FnOnce(S::Error) -> E,
    ) -> Result<(), E> {
        // Count only when the write is first polled. The stream may consume
        // just a prefix of the submitted batch before it stalls or fails.
        let send = async {
            for frame in &self.pending {
                let counter = match &frame.sent {
                    Sent::Control(counter) => counter,
                    Sent::Data(channel) => self
                        .sent
                        .get(channel)
                        .expect("outbound message on invalid channel"),
                };
                counter.inc();
            }
            while !self.pending.is_empty() {
                let count = next_batch(&self.pending, self.max_batch_bytes);
                let batch = self.pending.drain(..count).map(|frame| frame.payload);
                sender.send_many(batch).await?;
            }
            Ok(())
        };

        // Poll termination first on every wake, leaving gossip in its mailbox.
        select! {
            kill = &mut self.kill => Err(Self::terminated(&self.peer, kill).into()),
            result = send => result.map_err(map_send),
        }
    }
}

/// Returns how many leading `frames` to pass to the stream together.
///
/// A stream may pack a batch into one record, with a length before each message. The peer must
/// accept that record, so together the frames and lengths take at most `max_bytes`. A larger
/// frame goes alone.
fn next_batch(frames: &[Frame], max_bytes: usize) -> usize {
    let mut bytes = 0usize;
    let fits = frames.iter().take_while(|frame| {
        bytes = bytes.saturating_add(frame.payload.len() + MAX_U32_VARINT_SIZE);
        bytes <= max_bytes
    });
    fits.count().max(1)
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

/// Waits for `context` to stop or for either handler to finish.
///
/// Returns `Ok(Ok(()))` if `context` stops first, otherwise the result of the first handler to
/// finish.
pub(crate) async fn wait<E: Send + 'static>(
    context: &impl Spawner,
    mut send: Handle<Result<(), E>>,
    mut receive: Handle<Result<(), E>>,
) -> Result<Result<(), E>, RuntimeError> {
    let mut shutdown = context.stopped();
    select! {
        _ = &mut shutdown => {
            debug!("context shutdown, stopping peer");
            Ok(Ok(()))
        },
        send_result = &mut send => send_result,
        receive_result = &mut receive => receive_result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_fit_one_message_at_the_limit() {
        let frames = |sizes: &[usize]| -> Vec<_> {
            sizes
                .iter()
                .map(|size| Frame {
                    payload: IoBufs::from(vec![0; *size]),
                    sent: Sent::Data(0),
                })
                .collect()
        };

        // Each frame also takes a length of up to 5 bytes.
        for (sizes, expected) in [
            (&[45, 45, 1][..], 2),
            (&[45, 46], 1),
            (&[5; 12], 10),
            (&[1_000, 1], 1),
            (&[1, 1_000], 1),
        ] {
            assert_eq!(next_batch(&frames(sizes), 100), expected);
        }
    }
}
