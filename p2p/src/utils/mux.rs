//! This utility wraps a [Sender] and [Receiver], providing lightweight sub-channels keyed by
//! [Channel].
//!
//! Usage:
//! - Call [Muxer::new] to obtain a ([Muxer], [MuxHandle]) pair.
//! - Call [Muxer::start] or run [Muxer::run] in a background task to demux incoming messages into
//!   per-subchannel queues.
//! - Call [MuxHandle::register] to obtain a ([SubSender], [SubReceiver]) pair for that subchannel,
//!   even if the muxer is already running.
//!
//! Each subchannel and the backup queue hold up to [Receiver::capacity] messages. An entire
//! admitted burst may target one queue. Full queues drop arriving messages so other queues can
//! continue receiving.
//!
//! ```text
//! Muxed message:
//! +---------------------------+----------------------------------------------+
//! | subchannel (varint, 1-10) | payload (wrapped sender's limit less prefix) |
//! +---------------------------+----------------------------------------------+
//! ```
//!
//! A subchannel payload may be at most the wrapped sender's limit less its prefix. A component that
//! sends on subchannels of a [Muxer] it owns includes the prefix in its largest payload. An
//! application that runs a component on a subchannel of a [Muxer] it created passes the component's
//! largest payload through [prefixed] before sizing the network with
//! [max_message_size](crate::max_message_size).

use crate::{Channel, CheckedSender, LimitedSender, Message, Receiver, Recipients, Sender};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{
    Encode, Error as CodecError, ReadExt,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_macros::select_loop;
use commonware_runtime::{ContextCell, Handle, IoBuf, IoBufs, Spawner, spawn_cell};
use commonware_utils::{
    Array,
    channel::{
        fallible::FallibleExt,
        mpsc::{self, error::TrySendError},
        oneshot,
    },
};
use std::{collections::HashMap, fmt::Debug, num::NonZeroUsize, time::SystemTime};
use thiserror::Error;
use tracing::debug;

/// Errors that can occur when interacting with a [SubReceiver] or [MuxHandle].
#[derive(Error, Debug)]
pub enum Error {
    #[error("subchannel already registered: {0}")]
    AlreadyRegistered(Channel),
    #[error("muxer is closed")]
    Closed,
    #[error("recv failed")]
    RecvFailed,
}

/// Parse a muxed message into its subchannel and payload.
pub fn parse(mut buf: IoBuf) -> Result<(Channel, IoBuf), CodecError> {
    let subchannel: Channel = UInt::read(&mut buf)?.into();
    Ok((subchannel, buf))
}

/// Control messages for the [Muxer].
enum Control<N: Array> {
    Register {
        subchannel: Channel,
        sender: oneshot::Sender<Result<mpsc::Receiver<Message<N>>, Error>>,
    },
    Deregister {
        subchannel: Channel,
    },
}

/// Routing table mapping each [Channel] to the [mpsc::Sender] for [`Message<N>`].
type Routes<N> = HashMap<Channel, mpsc::Sender<Message<N>>>;

/// A backup channel response with the [Channel] that wasn't registered and the [Message] received.
type BackupResponse<N> = (Channel, Message<N>);

/// A multiplexer of p2p channels into subchannels.
pub struct Muxer<E: Spawner, S: Sender, R: Receiver> {
    context: ContextCell<E>,
    sender: S,
    receiver: R,
    control_rx: mpsc::UnboundedReceiver<Control<R::Name>>,
    routes: Routes<R::Name>,
    backup: Option<mpsc::Sender<BackupResponse<R::Name>>>,
}

impl<E: Spawner, S: Sender, R: Receiver<Name = S::Name>> Muxer<E, S, R> {
    /// Create a multiplexed wrapper around a [Sender] and [Receiver] pair, and return a ([Muxer],
    /// [MuxHandle]) pair that can be used to register routes dynamically.
    pub fn new(context: E, sender: S, receiver: R) -> (Self, MuxHandle<S>) {
        Self::builder(context, sender, receiver).build()
    }

    /// Creates a [MuxerBuilder] that can be used to configure and build a [Muxer].
    pub fn builder(context: E, sender: S, receiver: R) -> MuxerBuilder<E, S, R> {
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let capacity = receiver.capacity();
        let mux = Self {
            context: ContextCell::new(context),
            sender,
            receiver,
            control_rx,
            routes: HashMap::new(),
            backup: None,
        };

        let mux_handle = MuxHandle {
            sender: mux.sender.clone(),
            control_tx,
            capacity,
        };

        MuxerBuilder { mux, mux_handle }
    }

    /// Start the demuxer using the given spawner.
    pub fn start(mut self) -> Handle<Result<(), R::Error>> {
        spawn_cell!(self.context, self.run())
    }

    /// Drive demultiplexing of messages into per-subchannel receivers.
    ///
    /// Callers should run this in a background task for as long as the underlying `Receiver` is
    /// expected to receive traffic.
    pub async fn run(mut self) -> Result<(), R::Error> {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping muxer");
            },
            // Prefer control messages because network messages will
            // already block when full (providing backpressure).
            Some(control) = self.control_rx.recv() else {
                // If the control channel is closed, we can shut down since there must
                // be no more registrations, and all receivers must have been dropped.
                return Ok(());
            } => match control {
                Control::Register { subchannel, sender } => {
                    // Reply explicitly so a dropped sender signals shutdown.
                    if self.routes.contains_key(&subchannel) {
                        let _ = sender.send(Err(Error::AlreadyRegistered(subchannel)));
                        continue;
                    }

                    // Otherwise, create a new subchannel and send the receiver to the caller.
                    let (tx, rx) = mpsc::channel(self.receiver.capacity().get());
                    self.routes.insert(subchannel, tx);
                    let _ = sender.send(Ok(rx));
                }
                Control::Deregister { subchannel } => {
                    // A frame can retire the closed route before this request arrives.
                    // A live receiver belongs to a newer registration.
                    if self
                        .routes
                        .get(&subchannel)
                        .is_some_and(mpsc::Sender::is_closed)
                    {
                        self.routes.remove(&subchannel);
                    }
                }
            },
            // Process network messages.
            message = self.receiver.recv() => {
                // Decode the message.
                let (name, bytes) = message?;
                let (subchannel, bytes) = match parse(bytes) {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        debug!(?name, "invalid message: missing subchannel");
                        continue;
                    }
                };

                // Get the route for the subchannel.
                let Some(sender) = self.routes.get_mut(&subchannel) else {
                    // Attempt to use the backup channel if available.
                    if let Some(backup) = &mut self.backup
                        && let Err(e) = backup.try_send((subchannel, (name, bytes)))
                    {
                        debug!(?subchannel, ?e, "failed to send message to backup channel");
                    }

                    // Drops the message if the subchannel is not found or the backup
                    // channel was not used.
                    continue;
                };

                // Send the message to the subchannel using non-blocking try_send
                // to avoid head-of-line blocking when one subchannel is slow.
                if let Err(e) = sender.try_send((name, bytes)) {
                    // Check if the channel is disconnected (receiver dropped)
                    if matches!(e, TrySendError::Closed(_)) {
                        // Remove the route for the subchannel.
                        self.routes.remove(&subchannel);
                        debug!(?subchannel, "subchannel receiver dropped, removing route");
                    } else {
                        // Channel is full, drop the message
                        debug!(?subchannel, "subchannel full, dropping message");
                    }
                }
            },
        }

        Ok(())
    }
}

/// A clonable handle that allows registering routes at any time, even after the [Muxer] is running.
#[derive(Clone)]
pub struct MuxHandle<S: Sender> {
    sender: S,
    control_tx: mpsc::UnboundedSender<Control<S::Name>>,
    capacity: NonZeroUsize,
}

impl<S: Sender> MuxHandle<S> {
    /// Open a `subchannel`. Returns a ([SubSender], [SubReceiver]) pair that can be used to send
    /// and receive messages for that subchannel.
    ///
    /// Returns [Error::AlreadyRegistered] if `subchannel` is already registered
    /// or [Error::Closed] if the muxer stops before replying.
    pub async fn register(
        &mut self,
        subchannel: Channel,
    ) -> Result<(SubSender<S>, SubReceiver<S::Name>), Error> {
        let (tx, rx) = oneshot::channel();
        self.control_tx
            .send(Control::Register {
                subchannel,
                sender: tx,
            })
            .map_err(|_| Error::Closed)?;
        let receiver = rx.await.map_err(|_| Error::Closed)??;

        Ok((
            SubSender {
                subchannel,
                inner: GlobalSender::new(self.sender.clone()),
            },
            SubReceiver {
                receiver,
                control_tx: self.control_tx.clone(),
                subchannel,
                capacity: self.capacity,
            },
        ))
    }
}

/// Sender that routes messages to the `subchannel`.
#[derive(Clone, Debug)]
pub struct SubSender<S: Sender> {
    inner: GlobalSender<S>,
    subchannel: Channel,
}

impl<S: Sender> LimitedSender for SubSender<S> {
    type Name = S::Name;
    type Checked<'a> = CheckedSubSender<'a, S>;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        self.inner
            .check(recipients)
            .map(|checked| checked.with_subchannel(self.subchannel))
    }
}

/// Receiver that yields messages for a specific subchannel.
pub struct SubReceiver<N: Array> {
    receiver: mpsc::Receiver<Message<N>>,
    control_tx: mpsc::UnboundedSender<Control<N>>,
    subchannel: Channel,
    capacity: NonZeroUsize,
}

impl<N: Array> Receiver for SubReceiver<N> {
    type Error = Error;
    type Name = N;

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        self.receiver.recv().await.ok_or(Error::RecvFailed)
    }

    fn capacity(&self) -> NonZeroUsize {
        self.capacity
    }
}

impl<N: Array> Debug for SubReceiver<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SubReceiver({})", self.subchannel)
    }
}

impl<N: Array> Drop for SubReceiver<N> {
    fn drop(&mut self) {
        // The muxer can process the request before Rust drops the receiver field.
        self.receiver.close();
        self.control_tx.send_lossy(Control::Deregister {
            subchannel: self.subchannel,
        });
    }
}

/// Sends on an explicit subchannel. Use [MuxHandle::register] for a generic [Sender].
///
/// ```compile_fail
/// use commonware_p2p::{Sender, utils::mux::GlobalSender};
/// fn unbound<S: Sender>(sender: GlobalSender<S>) -> impl Sender {
///     sender
/// }
/// ```
#[derive(Clone, Debug)]
pub struct GlobalSender<S: Sender> {
    inner: S,
}

impl<S: Sender> GlobalSender<S> {
    /// Create a new [GlobalSender] wrapping the given [Sender].
    pub const fn new(inner: S) -> Self {
        Self { inner }
    }

    /// Send a message over the given `subchannel`.
    pub fn send(
        &mut self,
        subchannel: Channel,
        recipients: Recipients<S::Name>,
        payload: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Unreliable<Feedback> {
        self.check(recipients).map_or_else(
            |_| Unreliable::Rejected,
            |checked| checked.with_subchannel(subchannel).send(payload, priority),
        )
    }

    /// Spend the recipients' quota once. Select a subchannel before sending.
    pub fn check(
        &mut self,
        recipients: Recipients<S::Name>,
    ) -> Result<CheckedGlobalSender<'_, S>, SystemTime> {
        self.inner
            .check(recipients)
            .map(|inner| CheckedGlobalSender { inner })
    }
}

/// Recipients checked by a [GlobalSender] before choosing a subchannel.
pub struct CheckedGlobalSender<'a, S: Sender> {
    inner: S::Checked<'a>,
}

impl<'a, S: Sender> CheckedGlobalSender<'a, S> {
    /// Returns the recipients retained by the check.
    pub fn recipients(&self) -> Vec<S::Name> {
        self.inner.recipients()
    }

    /// Bind the subchannel without charging the recipients again.
    pub fn with_subchannel(self, subchannel: Channel) -> CheckedSubSender<'a, S> {
        CheckedSubSender {
            subchannel,
            inner: self.inner,
        }
    }
}

/// A checked send bound to one subchannel.
pub struct CheckedSubSender<'a, S: Sender> {
    subchannel: Channel,
    inner: S::Checked<'a>,
}

impl<S: Sender> CheckedSender for CheckedSubSender<'_, S> {
    type Name = S::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let subchannel = UInt(self.subchannel);
        let mut message = message.into();
        message.prepend(subchannel.encode().into());
        self.inner.send(message, priority)
    }
}

/// Returns `payload` plus the largest subchannel prefix, so it covers a payload of that size on any
/// [`Muxer`] subchannel.
pub const fn prefixed(payload: usize) -> usize {
    payload + MAX_U64_VARINT_SIZE
}

/// A generic builder interface.
pub trait Builder {
    /// The output type produced by the builder.
    type Output;

    /// Builds the output type, consuming `self`.
    fn build(self) -> Self::Output;
}

/// A builder that constructs a [Muxer].
pub struct MuxerBuilder<E: Spawner, S: Sender, R: Receiver> {
    mux: Muxer<E, S, R>,
    mux_handle: MuxHandle<S>,
}

impl<E: Spawner, S: Sender, R: Receiver> Builder for MuxerBuilder<E, S, R> {
    type Output = (Muxer<E, S, R>, MuxHandle<S>);

    fn build(self) -> Self::Output {
        (self.mux, self.mux_handle)
    }
}

impl<E: Spawner, S: Sender, R: Receiver> MuxerBuilder<E, S, R> {
    /// Registers a backup channel with the muxer.
    pub fn with_backup(mut self) -> MuxerBuilderWithBackup<E, S, R> {
        let (tx, rx) = mpsc::channel(self.mux.receiver.capacity().get());
        self.mux.backup = Some(tx);

        MuxerBuilderWithBackup {
            mux: self.mux,
            mux_handle: self.mux_handle,
            backup_rx: rx,
        }
    }

    /// Registers a global sender with the muxer.
    pub fn with_global_sender(self) -> MuxerBuilderWithGlobalSender<E, S, R> {
        let global_sender = GlobalSender::new(self.mux.sender.clone());

        MuxerBuilderWithGlobalSender {
            mux: self.mux,
            mux_handle: self.mux_handle,
            global_sender,
        }
    }
}

/// A builder that constructs a [Muxer] with a backup channel.
pub struct MuxerBuilderWithBackup<E: Spawner, S: Sender, R: Receiver> {
    mux: Muxer<E, S, R>,
    mux_handle: MuxHandle<S>,
    backup_rx: mpsc::Receiver<BackupResponse<R::Name>>,
}

impl<E: Spawner, S: Sender, R: Receiver> MuxerBuilderWithBackup<E, S, R> {
    /// Registers a global sender with the muxer.
    pub fn with_global_sender(self) -> MuxerBuilderAllOpts<E, S, R> {
        let global_sender = GlobalSender::new(self.mux.sender.clone());

        MuxerBuilderAllOpts {
            mux: self.mux,
            mux_handle: self.mux_handle,
            backup_rx: self.backup_rx,
            global_sender,
        }
    }
}

impl<E: Spawner, S: Sender, R: Receiver> Builder for MuxerBuilderWithBackup<E, S, R> {
    type Output = (
        Muxer<E, S, R>,
        MuxHandle<S>,
        mpsc::Receiver<BackupResponse<R::Name>>,
    );

    fn build(self) -> Self::Output {
        (self.mux, self.mux_handle, self.backup_rx)
    }
}

/// A builder that constructs a [Muxer] with a [GlobalSender].
pub struct MuxerBuilderWithGlobalSender<E: Spawner, S: Sender, R: Receiver> {
    mux: Muxer<E, S, R>,
    mux_handle: MuxHandle<S>,
    global_sender: GlobalSender<S>,
}

impl<E: Spawner, S: Sender, R: Receiver> MuxerBuilderWithGlobalSender<E, S, R> {
    /// Registers a backup channel with the muxer.
    pub fn with_backup(mut self) -> MuxerBuilderAllOpts<E, S, R> {
        let (tx, rx) = mpsc::channel(self.mux.receiver.capacity().get());
        self.mux.backup = Some(tx);

        MuxerBuilderAllOpts {
            mux: self.mux,
            mux_handle: self.mux_handle,
            backup_rx: rx,
            global_sender: self.global_sender,
        }
    }
}

impl<E: Spawner, S: Sender, R: Receiver> Builder for MuxerBuilderWithGlobalSender<E, S, R> {
    type Output = (Muxer<E, S, R>, MuxHandle<S>, GlobalSender<S>);

    fn build(self) -> Self::Output {
        (self.mux, self.mux_handle, self.global_sender)
    }
}

/// A builder that constructs a [Muxer] with a [GlobalSender] and backup channel.
pub struct MuxerBuilderAllOpts<E: Spawner, S: Sender, R: Receiver> {
    mux: Muxer<E, S, R>,
    mux_handle: MuxHandle<S>,
    backup_rx: mpsc::Receiver<BackupResponse<R::Name>>,
    global_sender: GlobalSender<S>,
}

impl<E: Spawner, S: Sender, R: Receiver> Builder for MuxerBuilderAllOpts<E, S, R> {
    type Output = (
        Muxer<E, S, R>,
        MuxHandle<S>,
        mpsc::Receiver<BackupResponse<R::Name>>,
        GlobalSender<S>,
    );

    fn build(self) -> Self::Output {
        (
            self.mux,
            self.mux_handle,
            self.backup_rx,
            self.global_sender,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Manager as _, Provider as _, Recipients,
        simulated::{self, Link, Network, Oracle},
        utils::mocks::{InertSender, inert_channel},
    };
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::{select, test_traced};
    use commonware_runtime::{
        Clock as _, IoBuf, Quota, Runner, Supervisor as _, deterministic, poll_once,
    };
    use commonware_utils::{NZU32, NZUsize, Widen, ordered::Set, probability};
    use rstest::rstest;
    use std::time::{Duration, SystemTime};

    const LINK: Link = Link {
        latency: Duration::from_millis(0),
        jitter: Duration::from_millis(0),
        success_rate: probability!(1.0),
    };

    /// Messages each burst sends per subchannel, and the mock receiver's capacity.
    const CAPACITY: usize = 5usize;

    /// Per-peer rate. Every test sends fewer messages than this burst from one peer.
    const TEST_QUOTA: Quota = Quota::per_second(NZU32!(32));

    /// Largest payload the simulated network carries.
    const MAX_SIZE: u32 = 1024 * 1024;

    // Build each frame inside the receive poll, after the muxer has polled its control queue.
    type Frame = Box<dyn FnOnce() -> Message<PublicKey> + Send>;

    /// A receiver with an unbounded input queue and a fixed reported capacity.
    #[derive(Debug)]
    struct MockReceiver(mpsc::UnboundedReceiver<Frame>);

    impl Receiver for MockReceiver {
        type Error = Error;
        type Name = PublicKey;

        async fn recv(&mut self) -> Result<Message<PublicKey>, Error> {
            let frame = self.0.recv().await.ok_or(Error::RecvFailed)?;
            Ok(frame())
        }

        fn capacity(&self) -> NonZeroUsize {
            NZUsize!(CAPACITY)
        }
    }

    fn start_mock_mux(
        context: deterministic::Context,
    ) -> (
        mpsc::UnboundedSender<Frame>,
        MuxHandle<InertSender<PublicKey>>,
    ) {
        let (tx, receiver) = mpsc::unbounded_channel();
        let (sender, _) = inert_channel([pk(0)]);
        let (mux, handle) = Muxer::new(context, sender, MockReceiver(receiver));
        mux.start();
        (tx, handle)
    }

    /// Start the network and return the oracle.
    fn start_network(context: deterministic::Context) -> Oracle<PublicKey, deterministic::Context> {
        let (network, oracle) = Network::new(
            context.child("network"),
            simulated::Config {
                max_size: MAX_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();
        oracle
    }

    /// Create a public key from a seed.
    fn pk(seed: u64) -> PublicKey {
        PrivateKey::from_seed(seed).public_key()
    }

    /// Link two peers bidirectionally.
    async fn link_bidirectional(
        oracle: &mut Oracle<PublicKey, deterministic::Context>,
        a: PublicKey,
        b: PublicKey,
    ) {
        let mut manager = oracle.manager();
        let peers = manager.peer_set(0).await.unwrap_or_default();
        manager.track(
            0,
            Set::from_iter_dedup(peers.primary.iter().cloned().chain([a.clone(), b.clone()])),
        );
        oracle.add_link(a.clone(), b.clone(), LINK).await.unwrap();
        oracle.add_link(b, a, LINK).await.unwrap();
    }

    /// Create a peer and register it with the oracle.
    async fn create_peer(
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKey, deterministic::Context>,
        seed: u64,
    ) -> (PublicKey, MuxHandle<impl Sender<Name = PublicKey> + use<>>) {
        let pubkey = pk(seed);
        let (sender, receiver) = oracle
            .control(pubkey.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let (mux, handle) = Muxer::new(context.child("mux"), sender, receiver);
        mux.start();
        (pubkey, handle)
    }

    /// Create a peer and register it with the oracle.
    async fn create_peer_with_backup_and_global_sender(
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKey, deterministic::Context>,
        seed: u64,
    ) -> (
        PublicKey,
        MuxHandle<impl Sender<Name = PublicKey> + use<>>,
        mpsc::Receiver<BackupResponse<PublicKey>>,
        GlobalSender<simulated::Sender<PublicKey, deterministic::Context>>,
    ) {
        let pubkey = pk(seed);
        let (sender, receiver) = oracle
            .control(pubkey.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let (mux, handle, backup, global_sender) =
            Muxer::builder(context.child("mux"), sender, receiver)
                .with_backup()
                .with_global_sender()
                .build();
        mux.start();
        (pubkey, handle, backup, global_sender)
    }

    /// Send a burst of messages to a list of senders.
    fn send_burst<S: Sender>(txs: &mut [SubSender<S>], count: usize) {
        for i in 0..count {
            let payload = IoBuf::from(vec![i as u8]);
            for tx in txs.iter_mut() {
                tx.send(Recipients::All, payload.clone(), false);
            }
        }
    }

    /// Wait for `n` messages to be received on the receiver.
    async fn expect_n_messages(rx: &mut SubReceiver<PublicKey>, n: usize) {
        let mut count = 0;
        loop {
            select! {
                res = rx.recv() => {
                    res.expect("should have received message");
                    count += 1;
                },
            }

            if count >= n {
                break;
            }
        }
        assert_eq!(n, count);
    }

    /// Wait for `n` messages to be received on the receiver + backup receiver.
    async fn expect_n_messages_with_backup(
        rx: &mut SubReceiver<PublicKey>,
        backup_rx: &mut mpsc::Receiver<BackupResponse<PublicKey>>,
        n: usize,
        n_backup: usize,
    ) {
        let mut count_std = 0;
        let mut count_backup = 0;
        loop {
            select! {
                res = rx.recv() => {
                    res.expect("should have received message");
                    count_std += 1;
                },
                res = backup_rx.recv() => {
                    res.expect("should have received message");
                    count_backup += 1;
                },
            }

            if count_std >= n && count_backup >= n_backup {
                break;
            }
        }
        assert_eq!(n, count_std);
        assert_eq!(n_backup, count_backup);
    }

    #[derive(Clone)]
    struct RateLimitedSender;

    struct UnusedCheckedSender;

    impl CheckedSender for UnusedCheckedSender {
        type Name = PublicKey;

        fn recipients(&self) -> Vec<Self::Name> {
            unreachable!("rate-limited sender should not produce a checked sender");
        }

        fn send(self, _: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
            unreachable!("rate-limited sender should not send");
        }
    }

    impl LimitedSender for RateLimitedSender {
        type Name = PublicKey;
        type Checked<'a> = UnusedCheckedSender;

        fn check(&mut self, _: Recipients<Self::Name>) -> Result<Self::Checked<'_>, SystemTime> {
            Err(SystemTime::UNIX_EPOCH)
        }
    }

    #[test]
    fn test_global_sender_rate_limited_send_rejected() {
        let mut sender = GlobalSender::new(RateLimitedSender);
        let feedback = sender.send(0, Recipients::One(pk(0)), b"rate-limited", false);
        assert_eq!(feedback, Unreliable::Rejected);
        assert!(!feedback.accepted());
    }

    #[test]
    fn test_prefixed() {
        assert_eq!(prefixed(0), 10);
        assert_eq!(prefixed(1024), 1034);
        assert_eq!(prefixed(usize::MAX - 10), usize::MAX);
    }

    #[test]
    fn test_sub_sender_accepts_limit_less_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Subchannel `u64::MAX` takes the longest prefix.
            let (_, mut rx) = handle1.register(u64::MAX).await.unwrap();
            let (mut tx, _) = handle2.register(u64::MAX).await.unwrap();

            // A payload of the network limit less that prefix arrives intact.
            let size = Widen::<usize>::widen(MAX_SIZE) - MAX_U64_VARINT_SIZE;
            let payload = IoBuf::from(vec![0; size]);
            let _ = tx.send(Recipients::One(pk1), payload.clone(), false);
            let (from, bytes) = rx.recv().await.unwrap();
            assert_eq!(from, pk2);
            assert_eq!(bytes, payload);
        });
    }

    #[test]
    #[should_panic(expected = "message too large")]
    fn test_sub_sender_panics_above_limit_less_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, _) = create_peer(&context, &mut oracle, 0).await;
            let (_, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            let (mut tx, _) = handle2.register(u64::MAX).await.unwrap();

            // One byte above the network limit less the longest subchannel prefix exceeds the
            // limit once prefixed.
            let size = Widen::<usize>::widen(MAX_SIZE) - MAX_U64_VARINT_SIZE + 1;
            let payload = vec![0; size];
            let _ = tx.send(Recipients::One(pk1), payload, false);
        });
    }

    /// A subchannel routes both direct sends and sends to a filtered set of peers.
    #[test]
    fn test_basic_routing() {
        // Connect two peers on the same subchannel.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (_, mut sub_rx1) = handle1.register(7).await.unwrap();
            let (mut sub_tx2, _) = handle2.register(7).await.unwrap();

            // A direct send reaches the registered receiver.
            let payload = IoBuf::from(b"hello");
            let _ = sub_tx2.send(Recipients::One(pk1.clone()), payload.clone(), false);
            let (from, bytes) = sub_rx1.recv().await.unwrap();
            assert_eq!(from, pk2);
            assert_eq!(bytes, payload);

            // The subchannel forwards the exclusion to the underlying sender.
            let excluded = sub_tx2.check(Recipients::AllBut(pk1.clone())).unwrap();
            assert!(excluded.recipients().is_empty());
            assert!(excluded.send(b"excluded", false).accepted());
            let checked = sub_tx2.check(Recipients::AllBut(pk(2))).unwrap();
            assert_eq!(checked.recipients(), vec![pk1]);
            assert!(checked.send(payload.clone(), false).accepted());
            assert_eq!(sub_rx1.recv().await.unwrap(), (pk2, payload));
        });
    }

    #[test]
    fn test_multiple_routes() {
        // Can register multiple subchannels and send messages to each.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (_, mut rx_a) = handle1.register(10).await.unwrap();
            let (_, mut rx_b) = handle1.register(20).await.unwrap();

            let (mut tx2_a, _) = handle2.register(10).await.unwrap();
            let (mut tx2_b, _) = handle2.register(20).await.unwrap();

            let payload_a = IoBuf::from(b"A");
            let payload_b = IoBuf::from(b"B");
            let _ = tx2_a.send(Recipients::One(pk1.clone()), payload_a.clone(), false);
            let _ = tx2_b.send(Recipients::One(pk1.clone()), payload_b.clone(), false);

            let (from_a, bytes_a) = rx_a.recv().await.unwrap();
            assert_eq!(from_a, pk2);
            assert_eq!(bytes_a, payload_a);

            let (from_b, bytes_b) = rx_b.recv().await.unwrap();
            assert_eq!(from_b, pk2);
            assert_eq!(bytes_b, payload_b);
        });
    }

    /// Each subchannel holds the wrapped receiver's capacity and drops messages beyond it without
    /// blocking the other subchannel.
    #[test_traced]
    fn test_mailbox_capacity_drops_when_full() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Subchannels report the capacity of the receiver the muxer wraps.
            let (tx, mut handle) = start_mock_mux(context.child("mux"));
            let (_, mut rx1) = handle.register(99).await.unwrap();
            let (_, mut rx2) = handle.register(100).await.unwrap();
            assert_eq!(rx1.capacity(), NZUsize!(CAPACITY));
            assert_eq!(rx2.capacity(), NZUsize!(CAPACITY));

            // Queue twice the capacity for each subchannel before reading either one.
            for i in 0..CAPACITY * 2 {
                for subchannel in [99u64, 100] {
                    let mut frame = UInt(subchannel).encode().to_vec();
                    frame.push(i as u8);
                    tx.send(Box::new(move || (pk(1), IoBuf::from(frame))))
                        .unwrap();
                }
            }

            // Each subchannel retains exactly its capacity.
            for rx in [&mut rx1, &mut rx2] {
                expect_n_messages(rx, CAPACITY).await;
                select! {
                    _ = rx.recv() => panic!("subchannel must hold at most its capacity"),
                    _ = context.sleep(Duration::from_millis(10)) => {},
                }
            }
        });
    }

    #[test]
    fn test_drop_subchannel_receiver_deregisters_route() {
        // Dropping a subchannel receiver deregisters the route, and subsequent
        // messages to that subchannel are dropped.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Register the subchannels.
            let (tx1, _) = handle1.register(99).await.unwrap();
            let (tx2, _) = handle1.register(100).await.unwrap();
            let (_, rx1) = handle2.register(99).await.unwrap();
            let (_, mut rx2) = handle2.register(100).await.unwrap();

            // Drop rx1 before any messages are sent, so its route is deregistered.
            drop(rx1);

            // Send messages to both subchannels. Messages to subchannel 99 will be dropped
            // since its receiver was dropped.
            send_burst(&mut [tx1, tx2], CAPACITY);

            // rx2 should receive all CAPACITY messages sent to subchannel 100.
            expect_n_messages(&mut rx2, CAPACITY).await;
        });
    }

    #[test]
    fn test_drop_messages_for_unregistered_subchannel() {
        // Messages are dropped if the subchannel they are for is not registered.
        // The unregistered subchannel does not affect the registered one.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Register the subchannels.
            let (tx1, _) = handle1.register(1).await.unwrap();
            let (tx2, _) = handle1.register(2).await.unwrap();
            // Do not register the first subchannel on the second peer.
            let (_, mut rx2) = handle2.register(2).await.unwrap();

            // Send CAPACITY messages to each subchannel.
            // Messages to subchannel 1 are dropped (unregistered).
            // Messages to subchannel 2 fill the buffer.
            send_burst(&mut [tx1, tx2], CAPACITY);

            // Receive messages from subchannel 2.
            expect_n_messages(&mut rx2, CAPACITY).await;
        });
    }

    #[test]
    fn test_backup_for_unregistered_subchannel() {
        // Messages are forwarded to the backup channel if the subchannel they are for
        // is not registered.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2, mut backup2, _) =
                create_peer_with_backup_and_global_sender(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Register the subchannels.
            let (tx1, _) = handle1.register(1).await.unwrap();
            let (tx2, _) = handle1.register(2).await.unwrap();
            // Do not register the first subchannel on the second peer.
            let (_, mut rx2) = handle2.register(2).await.unwrap();

            // Send CAPACITY messages to each subchannel.
            // Subchannel 1 messages go to backup, subchannel 2 messages go to rx2.
            send_burst(&mut [tx1, tx2], CAPACITY);

            // Both channels should receive CAPACITY messages each.
            expect_n_messages_with_backup(&mut rx2, &mut backup2, CAPACITY, CAPACITY).await;
        });
    }

    /// A reply to a backup message uses the request's subchannel in both send paths.
    #[rstest]
    // The caller supplies the subchannel with the message.
    #[case::direct(false)]
    // The caller checks quota before binding the subchannel.
    #[case::checked(true)]
    fn test_backup_for_unregistered_subchannel_response(#[case] check_first: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, _handle2, mut backup2, mut global_sender2) =
                create_peer_with_backup_and_global_sender(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Register the subchannels.
            let (mut tx1, mut rx1) = handle1.register(1).await.unwrap();
            // Do not register any subchannels on the second peer.

            // Send a message from pk1 to pk2.
            tx1.send(Recipients::One(pk2.clone()), b"REQUEST", false);

            // Get the message from pk2's backup channel and respond.
            let (subchannel, (from, _)) = backup2.recv().await.unwrap();
            assert_eq!(subchannel, 1);
            assert_eq!(from, pk1);
            let recipients = Recipients::One(from);
            let sent = if check_first {
                let checked = global_sender2.check(recipients).unwrap();
                assert_eq!(checked.recipients(), vec![pk1]);
                checked.with_subchannel(subchannel).send(b"TEST", true)
            } else {
                global_sender2.send(subchannel, recipients, b"TEST", true)
            };
            assert!(sent.accepted());

            // Receive the response with pk1's receiver.
            let (from, bytes) = rx1.recv().await.unwrap();
            assert_eq!(from, pk2);
            assert_eq!(bytes, b"TEST");
        });
    }

    #[test]
    fn test_message_dropped_for_closed_subchannel() {
        // Messages are dropped if the subchannel they are for is registered, but has been closed.
        //
        // NOTE: This case should be exceedingly rare in practice due to `SubReceiver` deregistering
        // the subchannel on drop, but is included for completeness.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2) = create_peer(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Register the subchannels.
            let (mut tx1, _) = handle1.register(1).await.unwrap();
            let (mut tx2, _) = handle1.register(2).await.unwrap();
            let (_, rx1) = handle2.register(1).await.unwrap();
            let (_, mut rx2) = handle2.register(2).await.unwrap();

            // Explicitly close the first subchannel.
            drop(rx1);

            // Send to the closed subchannel, then verify it does not block
            // messages to another subchannel.
            tx1.send(Recipients::One(pk2.clone()), b"closed", false);
            tx2.send(Recipients::One(pk2.clone()), b"open", false);

            // Subchannel 2 should still receive messages.
            expect_n_messages(&mut rx2, 1).await;
        });
    }

    #[test]
    fn test_dropped_backup_channel_doesnt_block() {
        // Dropping the backup receiver doesn't block message processing.
        // Messages to unregistered subchannels are simply dropped.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;
            let (pk2, mut handle2, backup2, _) =
                create_peer_with_backup_and_global_sender(&context, &mut oracle, 1).await;
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            // Explicitly drop the backup receiver.
            drop(backup2);

            // Register the subchannels.
            let (tx1, _) = handle1.register(1).await.unwrap();
            let (tx2, _) = handle1.register(2).await.unwrap();
            // Do not register the first subchannel on the second peer.
            let (_, mut rx2) = handle2.register(2).await.unwrap();

            // Send CAPACITY messages to each subchannel.
            // Subchannel 1 messages are dropped (backup is closed).
            // Subchannel 2 messages go to rx2.
            send_burst(&mut [tx1, tx2], CAPACITY);

            // rx2 should receive all CAPACITY messages.
            expect_n_messages(&mut rx2, CAPACITY).await;
        });
    }

    #[test]
    fn registration_reports_closed_when_the_muxer_drops_the_request() {
        deterministic::Runner::default().start(|context| async move {
            let (sender, receiver) = inert_channel([pk(0)]);
            let (muxer, mut handle) = Muxer::new(context, sender, receiver);

            // Queue the request while the muxer is alive, then stop it before it replies.
            let mut registration = std::pin::pin!(handle.register(7));
            assert!(futures::poll!(&mut registration).is_pending());
            drop(muxer);
            assert!(matches!(registration.await, Err(Error::Closed)));
        });
    }

    #[test]
    fn stale_deregistration_preserves_the_replacement_receiver() {
        deterministic::Runner::default().start(|context| async move {
            let (tx, mut handle) = start_mock_mux(context);
            let (_, first) = handle.register(7).await.unwrap();

            // The frame finds the old receiver closed before the muxer handles either request.
            //
            //   control queue    register second -> deregister first
            //   in-flight frame  remove first
            let mut other = handle.clone();
            let (queued, pending) = oneshot::channel();
            tx.send(Box::new(move || {
                let mut second = Box::pin(async move { other.register(7).await });
                assert!(poll_once(&mut second).is_none());
                drop(first);
                assert!(queued.send(second).is_ok());
                (pk(1), IoBuf::from(&[7, 1]))
            }))
            .unwrap();

            // The accepted registration owns the next frame and excludes another receiver.
            let (_, mut second) = pending.await.unwrap().await.unwrap();
            tx.send(Box::new(|| (pk(1), IoBuf::from(&[7, 2])))).unwrap();
            assert_eq!(second.recv().await.unwrap(), (pk(1), IoBuf::from(&[2])));
            assert!(matches!(
                handle.register(7).await,
                Err(Error::AlreadyRegistered(7))
            ));
        });
    }

    #[test]
    fn test_duplicate_registration() {
        // Returns an error if the subchannel is already registered.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (_pk1, mut handle1) = create_peer(&context, &mut oracle, 0).await;

            // Register the subchannel.
            let (_, _rx) = handle1.register(7).await.unwrap();

            // Registering again should return an error.
            assert!(matches!(
                handle1.register(7).await,
                Err(Error::AlreadyRegistered(7))
            ));
        });
    }

    #[test]
    fn test_register_after_deregister() {
        // Can register a channel after it has been deregistered.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let (_, mut handle) = create_peer(&context, &mut oracle, 0).await;
            let (_, rx) = handle.register(7).await.unwrap();
            drop(rx);

            // Registering again should not return an error.
            handle.register(7).await.unwrap();
        });
    }
}
