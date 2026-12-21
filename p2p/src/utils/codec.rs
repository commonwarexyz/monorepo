//! Codec wrapper for [Sender] and [Receiver].

use crate::{Blocker, CheckedSender, Receiver, Recipients, Sender};
use commonware_actor::{Feedback, Unreliable, mailbox};
use commonware_codec::{Codec, Decode, Encode, Error};
use commonware_macros::select_loop;
use commonware_parallel::Strategy;
use commonware_runtime::{
    ContextCell, Handle, Metrics, Spawner,
    iobuf::EncodeExt,
    spawn_cell,
    telemetry::metrics::{
        MetricsExt as _,
        status::{self, Status},
    },
};
use commonware_utils::{Array, futures::Pool};
use std::{collections::VecDeque, time::SystemTime};

/// Wrap a [Sender] and [Receiver] with some [Codec].
pub const fn wrap<S: Sender, R: Receiver, V: Codec>(
    config: V::Cfg,
    sender: S,
    receiver: R,
) -> (WrappedSender<S, V>, WrappedReceiver<R, V>) {
    (
        WrappedSender::new(sender),
        WrappedReceiver::new(config, receiver),
    )
}

/// Tuple representing a message received from a given peer.
pub type WrappedMessage<N, V> = (N, Result<V, Error>);

/// Wrapper around a [Sender] that encodes messages using [Encode].
pub struct WrappedSender<S: Sender, V: Encode> {
    sender: S,
    _phantom_v: std::marker::PhantomData<V>,
}

impl<S: Sender, V: Encode> Clone for WrappedSender<S, V> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            _phantom_v: std::marker::PhantomData,
        }
    }
}

impl<S: Sender, V: Encode> WrappedSender<S, V> {
    /// Create a new [WrappedSender] with the given [Sender].
    pub const fn new(sender: S) -> Self {
        Self {
            sender,
            _phantom_v: std::marker::PhantomData,
        }
    }

    /// Send a message to a set of recipients.
    pub fn send(
        &mut self,
        recipients: Recipients<S::Name>,
        message: V,
        priority: bool,
    ) -> Vec<S::Name> {
        self.send_ref(recipients, &message, priority)
    }

    /// Send a borrowed message to a set of recipients.
    pub fn send_ref(
        &mut self,
        recipients: Recipients<S::Name>,
        message: &V,
        priority: bool,
    ) -> Vec<S::Name> {
        let encoded = message.encode_iobufs();
        self.sender.send(recipients, encoded, priority)
    }

    /// Check if a message can be sent to a set of recipients, returning a [CheckedWrappedSender]
    /// or the time at which the send can be retried.
    pub fn check(
        &mut self,
        recipients: Recipients<S::Name>,
    ) -> Result<CheckedWrappedSender<'_, S, V>, SystemTime> {
        self.sender
            .check(recipients)
            .map(|checked| CheckedWrappedSender {
                sender: checked,
                _phantom_v: std::marker::PhantomData,
            })
    }
}

/// Checked sender that wraps a [`crate::LimitedSender::Checked`] and encodes messages using [Encode].
#[derive(Debug)]
pub struct CheckedWrappedSender<'a, S: Sender, V: Encode> {
    sender: S::Checked<'a>,
    _phantom_v: std::marker::PhantomData<V>,
}

impl<'a, S: Sender, V: Encode> CheckedWrappedSender<'a, S, V> {
    pub fn recipients(&self) -> Vec<S::Name> {
        self.sender.recipients()
    }

    pub fn send(self, message: V, priority: bool) -> Unreliable<Feedback> {
        self.send_ref(&message, priority)
    }

    pub fn send_ref(self, message: &V, priority: bool) -> Unreliable<Feedback> {
        let encoded = message.encode_iobufs();
        self.sender.send(encoded, priority)
    }
}

/// Wrapper around a [Receiver] that decodes messages using [Decode].
pub struct WrappedReceiver<R: Receiver, V: Decode> {
    config: V::Cfg,
    receiver: R,
}

impl<R: Receiver, V: Decode> WrappedReceiver<R, V> {
    /// Create a new [WrappedReceiver] with the given [Receiver].
    pub const fn new(config: V::Cfg, receiver: R) -> Self {
        Self { config, receiver }
    }

    /// Receive a message from an arbitrary recipient.
    pub async fn recv(&mut self) -> Result<WrappedMessage<R::Name, V>, R::Error> {
        let (name, bytes) = self.receiver.recv().await?;
        let decoded = match V::decode_cfg(bytes, &self.config) {
            Ok(decoded) => decoded,
            Err(e) => {
                return Ok((name, Err(e)));
            }
        };
        Ok((name, Ok(decoded)))
    }
}

/// A decoded message with the peer that sent it.
struct Decoded<N: Array, V>(N, V);

impl<N: Array, V> mailbox::UnreliablePolicy for Decoded<N, V> {
    type Overflow = VecDeque<Self>;

    fn handle(_overflow: &mut Self::Overflow, _message: Self) -> bool {
        false
    }
}

/// Receiver half for successfully decoded messages from a [`WrappedBackgroundReceiver`].
pub struct BackgroundReceiver<N: Array, V> {
    receiver: mailbox::UnreliableReceiver<Decoded<N, V>>,
}

impl<N: Array, V> BackgroundReceiver<N, V> {
    /// Receive the next successfully decoded message.
    pub async fn recv(&mut self) -> Option<(N, V)> {
        self.receiver
            .recv()
            .await
            .map(|Decoded(peer, value)| (peer, value))
    }
}

/// A background receiver that receives raw bytes from a [`Receiver`] and spawns concurrent
/// decode tasks using [`Decode`].
///
/// Decode work is submitted to the provided [`Strategy`], so callers can offload expensive
/// decodes from the receive loop by choosing a parallel strategy. Each message is submitted as
/// soon as it is read, so the receive loop never waits on earlier decodes. The strategy's workers
/// bound how many decodes run at once.
///
/// Successfully decoded messages are forwarded through a mailbox that holds as many messages as
/// the wrapped [`Receiver`] reports through [`Receiver::capacity`]. If the consumer falls behind
/// and the mailbox fills, the receiver drops further decoded messages, since they would likely be
/// stale by the time the consumer reached them.
pub struct WrappedBackgroundReceiver<E, N, B, R, V, T, O = V, F = fn(V, &T) -> O>
where
    E: Spawner,
    N: Array,
    B: Blocker<Name = N>,
    R: Receiver<Name = N>,
    V: Decode + Send,
    T: Strategy,
    O: Send,
{
    context: ContextCell<E>,
    receiver: R,
    codec_config: V::Cfg,
    blocker: B,
    sender: mailbox::UnreliableSender<Decoded<N, O>>,
    strategy: T,
    decode: status::Counter,
    transform: F,
}

impl<E, N, B, R, V, T> WrappedBackgroundReceiver<E, N, B, R, V, T>
where
    E: Spawner + Metrics,
    N: Array,
    B: Blocker<Name = N>,
    R: Receiver<Name = N>,
    V: Decode + Send + 'static,
    T: Strategy,
{
    /// Create a new [`WrappedBackgroundReceiver`].
    pub fn new(
        context: E,
        receiver: R,
        codec_config: V::Cfg,
        blocker: B,
        strategy: T,
    ) -> (Self, BackgroundReceiver<N, V>) {
        Self::with_transform(context, receiver, codec_config, blocker, strategy, |v, _| v)
    }
}

impl<E, N, B, R, V, T, O, F> WrappedBackgroundReceiver<E, N, B, R, V, T, O, F>
where
    E: Spawner + Metrics,
    N: Array,
    B: Blocker<Name = N>,
    R: Receiver<Name = N>,
    V: Decode + Send + 'static,
    T: Strategy,
    O: Send + 'static,
    F: Fn(V, &T) -> O + Clone + Send + 'static,
{
    /// Create a new [`WrappedBackgroundReceiver`] that transforms each decoded message on the
    /// same strategy job after [`Decode::decode_cfg`] succeeds.
    pub fn with_transform(
        context: E,
        receiver: R,
        codec_config: V::Cfg,
        blocker: B,
        strategy: T,
        transform: F,
    ) -> (Self, BackgroundReceiver<N, O>) {
        let (tx, rx) = mailbox::new_unreliable(context.child("mailbox"), receiver.capacity());
        (
            Self {
                decode: context.family("decode", "Inbound decode outcomes"),
                context: ContextCell::new(context),
                receiver,
                codec_config,
                blocker,
                sender: tx,
                strategy,
                transform,
            },
            BackgroundReceiver { receiver: rx },
        )
    }

    /// Start the background receiver.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    /// Run the background receiver's event loop.
    ///
    /// Each incoming message is decoded through the provided strategy. A multi-worker strategy
    /// decodes on pool workers while the loop keeps draining the network buffer, and a strategy
    /// that runs jobs inline decodes on the receive loop.
    async fn run(mut self) {
        let mut decode_pool = Pool::default();
        let mut receiver_closed = false;

        select_loop! {
            self.context,
            on_start => {
                // Once the network receiver closes, forward the pending decodes and stop.
                if receiver_closed {
                    while !decode_pool.is_empty() {
                        let result = decode_pool.next_completed().await;
                        self.handle_decode_result(result);
                    }
                    break;
                }
            },
            on_stopped => {},
            // Process decode completions as they arrive
            result = decode_pool.next_completed() => {
                self.handle_decode_result(result);
            },
            // Receive raw bytes and submit decode work to the strategy.
            Ok((peer, bytes)) = self.receiver.recv() else {
                receiver_closed = true;
                continue;
            } => {
                let config = self.codec_config.clone();
                let transform = self.transform.clone();
                let handle = self.strategy.spawn(bytes.len(), move |strategy| {
                    let result = V::decode_cfg(bytes, &config)
                        .map(|value| transform(value, &strategy));
                    (peer, result)
                });
                decode_pool.push(handle);
            },
        }
    }

    fn handle_decode_result(&mut self, result: (N, Result<O, commonware_codec::Error>)) {
        let (peer, decode_result) = result;
        match decode_result {
            Ok(value) => {
                self.decode
                    .inc(if self.sender.enqueue(Decoded(peer, value)).accepted() {
                        Status::Success
                    } else {
                        Status::Dropped
                    });
            }
            Err(err) => {
                self.decode.inc(Status::Invalid);
                crate::block!(self.blocker, peer, ?err, "received invalid message");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Manager as _, Recipients,
        simulated::{self, Link, Network, Oracle},
        utils::mocks::NoopBlocker,
    };
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::test_traced;
    use commonware_parallel::{Sequential, mocks};
    use commonware_runtime::{Clock as _, IoBuf, Quota, Runner, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, NZUsize, Widen, channel::mpsc, ordered::Set, probability};
    use std::{
        io,
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    const LINK: Link = Link {
        latency: Duration::from_millis(0),
        jitter: Duration::from_millis(0),
        success_rate: probability!(1.0),
    };

    const TEST_QUOTA: Quota = Quota::per_second(NZU32!(64));

    #[test_traced]
    fn test_receivers_share_payload_buffer() {
        deterministic::Runner::default().start(|context| async move {
            let payload = IoBuf::from(vec![42; 256 * 1024]);
            let raw = IoBuf::from(payload.encode());
            let expected = raw.as_ref()[raw.len() - payload.len()..].as_ptr() as usize;
            for background in [false, true] {
                let (tx, receiver) = mpsc::unbounded_channel();
                tx.send((pk(0), raw.clone())).unwrap();
                drop(tx);
                let config = (..=payload.len()).into();
                let receiver = MockReceiver {
                    receiver,
                    capacity: NZUsize!(1),
                };
                let decoded = if background {
                    let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, IoBuf, _>::new(
                        context.child("bg"),
                        receiver,
                        config,
                        NoopBlocker::default(),
                        Sequential,
                    );
                    let handle = bg.start();
                    let (_, decoded) = rx.recv().await.unwrap();
                    handle.await.unwrap();
                    decoded
                } else {
                    WrappedReceiver::<_, IoBuf>::new(config, receiver)
                        .recv()
                        .await
                        .unwrap()
                        .1
                        .unwrap()
                };
                assert_eq!(decoded.as_ref(), payload.as_ref());
                assert_eq!(
                    decoded.as_ref().as_ptr() as usize,
                    expected,
                    "background={background}"
                );
            }
        });
    }

    fn start_network(context: deterministic::Context) -> Oracle<PublicKey, deterministic::Context> {
        let (network, oracle) = Network::new(
            context.child("network"),
            simulated::Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();
        oracle
    }

    fn pk(seed: u64) -> PublicKey {
        PrivateKey::from_seed(seed).public_key()
    }

    fn track_peers<I>(oracle: &Oracle<PublicKey, deterministic::Context>, index: u64, peers: I)
    where
        I: IntoIterator<Item = PublicKey>,
    {
        oracle.manager().track(index, Set::from_iter_dedup(peers));
    }

    async fn link_bidirectional(
        oracle: &mut Oracle<PublicKey, deterministic::Context>,
        a: PublicKey,
        b: PublicKey,
    ) {
        oracle.add_link(a.clone(), b.clone(), LINK).await.unwrap();
        oracle.add_link(b, a, LINK).await.unwrap();
    }

    #[derive(Debug)]
    struct MockReceiver<N: Array> {
        receiver: mpsc::UnboundedReceiver<crate::Message<N>>,
        capacity: NonZeroUsize,
    }

    impl<N: Array> crate::Receiver for MockReceiver<N> {
        type Error = io::Error;
        type Name = N;

        async fn recv(&mut self) -> Result<crate::Message<Self::Name>, Self::Error> {
            self.receiver
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn capacity(&self) -> NonZeroUsize {
            self.capacity
        }
    }

    #[derive(Debug)]
    struct CountingReceiver<N: Array> {
        receiver: mpsc::UnboundedReceiver<crate::Message<N>>,
        received: Arc<AtomicUsize>,
        capacity: NonZeroUsize,
    }

    impl<N: Array> crate::Receiver for CountingReceiver<N> {
        type Error = io::Error;
        type Name = N;

        async fn recv(&mut self) -> Result<crate::Message<Self::Name>, Self::Error> {
            self.received.fetch_add(1, Ordering::SeqCst);
            self.receiver
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn capacity(&self) -> NonZeroUsize {
            self.capacity
        }
    }

    #[test_traced]
    fn test_valid_messages_forwarded() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let pk1 = pk(0);
            let pk2 = pk(1);
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            track_peers(&oracle, 0, [pk1.clone(), pk2.clone()]);
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();

            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                receiver2,
                (),
                control2.clone(),
                Sequential,
            );
            let _handle = bg.start();

            let msg: u32 = 42;
            let _ = sender1.send(Recipients::One(pk2.clone()), msg.encode(), true);

            let (from, value) = rx.recv().await.unwrap();
            assert_eq!(from, pk1);
            assert_eq!(value, 42u32);
        });
    }

    #[test_traced]
    fn test_invalid_codec_blocks_peer() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let pk1 = pk(0);
            let pk2 = pk(1);
            let pk3 = pk(2);
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            track_peers(&oracle, 0, [pk1.clone(), pk2.clone(), pk3.clone()]);
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();

            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                receiver2,
                (),
                control2.clone(),
                Sequential,
            );
            let _handle = bg.start();

            // Send a truncated payload (1 byte, but u32 needs 4).
            let invalid = IoBuf::from(vec![0xFFu8]);
            let _ = sender1.send(Recipients::One(pk2.clone()), invalid, true);

            // Then send a valid message from a different peer to confirm
            // the receiver is still running.
            let control3 = oracle.control(pk3.clone());
            link_bidirectional(&mut oracle, pk3.clone(), pk2.clone()).await;
            let (mut sender3, _) = control3.register(0, TEST_QUOTA).await.unwrap();

            let msg: u32 = 99;
            let _ = sender3.send(Recipients::One(pk2.clone()), msg.encode(), true);

            let (from, value) = rx.recv().await.unwrap();
            assert_eq!(from, pk3);
            assert_eq!(value, 99u32);

            // Verify pk1 was blocked.
            loop {
                let blocked = oracle.blocked().await.unwrap();
                if blocked.contains(&(pk2.clone(), pk1.clone())) {
                    break;
                }

                context.sleep(Duration::from_millis(1)).await;
            }
            let metrics = context.encode();
            assert!(
                metrics.contains("bg_decode_total{status=\"Invalid\"} 1\n"),
                "decode metric must count one invalid message: {metrics}"
            );
        });
    }

    #[test_traced]
    fn test_multiple_valid_messages() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let pk1 = pk(0);
            let pk2 = pk(1);
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            track_peers(&oracle, 0, [pk1.clone(), pk2.clone()]);
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();

            let count = 20;
            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                receiver2,
                (),
                control2.clone(),
                Sequential,
            );
            let _handle = bg.start();

            for i in 0..count {
                let msg: u32 = i;
                let _ = sender1.send(Recipients::One(pk2.clone()), msg.encode(), true);
            }

            let mut received = Vec::new();
            for _ in 0..count {
                let (from, value) = rx.recv().await.unwrap();
                assert_eq!(from, pk1);
                received.push(value);
            }
            received.sort();
            assert_eq!(received, (0..count).collect::<Vec<u32>>());
        });
    }

    #[test_traced]
    fn test_decode_with_strategy() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let pk1 = pk(0);
            let pk2 = pk(1);
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            track_peers(&oracle, 0, [pk1.clone(), pk2.clone()]);
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;

            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();

            // Keep the message count below the mailbox capacity so every decode can be checked.
            let count = 50u32;
            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                receiver2,
                (),
                control2.clone(),
                mocks::inline(NZUsize!(4)),
            );
            let _handle = bg.start();

            for i in 0..count {
                let _ = sender1.send(Recipients::One(pk2.clone()), i.encode(), true);
            }

            let mut received = Vec::new();
            for _ in 0..count {
                let (from, value) = rx.recv().await.unwrap();
                assert_eq!(from, pk1);
                received.push(value);
            }
            received.sort();
            assert_eq!(received, (0..count).collect::<Vec<u32>>());
        });
    }

    #[test_traced]
    fn test_invalid_among_valid_only_blocks_offender() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut oracle = start_network(context.child("network"));

            let pk1 = pk(0);
            let pk2 = pk(1);
            let pk3 = pk(2);
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let control3 = oracle.control(pk3.clone());
            track_peers(&oracle, 0, [pk1.clone(), pk2.clone(), pk3.clone()]);
            link_bidirectional(&mut oracle, pk1.clone(), pk2.clone()).await;
            link_bidirectional(&mut oracle, pk3.clone(), pk2.clone()).await;

            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            let (mut sender3, _) = control3.register(0, TEST_QUOTA).await.unwrap();

            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                receiver2,
                (),
                control2.clone(),
                Sequential,
            );
            let _handle = bg.start();

            // pk3 sends valid message.
            let _ = sender3.send(Recipients::One(pk2.clone()), 10u32.encode(), true);

            // pk1 sends invalid message.
            let _ = sender1.send(Recipients::One(pk2.clone()), IoBuf::from(vec![0xFF]), true);

            // pk3 sends another valid message.
            let _ = sender3.send(Recipients::One(pk2.clone()), 20u32.encode(), true);

            // Collect the two valid messages.
            let mut values = Vec::new();
            for _ in 0..2 {
                let (from, value) = rx.recv().await.unwrap();
                assert_eq!(from, pk3);
                values.push(value);
            }
            values.sort();
            assert_eq!(values, vec![10u32, 20]);

            // Only pk1 should be blocked.
            loop {
                let blocked = oracle.blocked().await.unwrap();
                assert!(!blocked.contains(&(pk2.clone(), pk3.clone())));
                if blocked.contains(&(pk2.clone(), pk1.clone())) {
                    break;
                }

                context.sleep(Duration::from_millis(1)).await;
            }
        });
    }

    /// The decoded mailbox retains exactly the wrapped receiver's capacity while the consumer
    /// is idle. Further decoded messages are dropped.
    #[test_traced]
    fn test_decoded_mailbox_holds_receiver_capacity() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Queue more messages than the decoded mailbox can hold.
            let sender = pk(0);
            let (tx, receiver) = mpsc::unbounded_channel();

            let capacity = 3u32;
            let overflow = 2u32;
            for i in 0..capacity + overflow {
                tx.send((sender.clone(), IoBuf::from(i.encode())))
                    .expect("mock receiver must be open");
            }
            drop(tx);

            // Finish decoding before consuming any messages.
            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                MockReceiver {
                    receiver,
                    capacity: NonZeroUsize::new(Widen::widen(capacity)).unwrap(),
                },
                (),
                NoopBlocker::default(),
                Sequential,
            );

            // Keep the metric registered after the receiver exits.
            let _decode = bg.decode.clone();
            let handle = bg.start();
            handle.await.expect("background receiver must complete");

            // Only the first `capacity` messages survive.
            for expected in 0..capacity {
                let (from, value) = rx.recv().await.unwrap();
                assert_eq!(from, sender);
                assert_eq!(value, expected);
            }
            assert!(rx.recv().await.is_none());
            let metrics = context.encode();
            assert!(
                metrics.contains(&format!(
                    "bg_decode_total{{status=\"Dropped\"}} {overflow}\n"
                )),
                "decode metric must count each message dropped by the full mailbox: {metrics}"
            );
            assert!(
                metrics.contains(&format!(
                    "bg_decode_total{{status=\"Success\"}} {capacity}\n"
                )),
                "decode metric must count each delivered message: {metrics}"
            );
        });
    }

    /// The receiver reads every message while none of their decodes complete.
    #[test_traced]
    fn test_pending_decodes_do_not_stall_raw_receives() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let sender = pk(0);
            let (tx, receiver) = mpsc::unbounded_channel();
            let received = Arc::new(AtomicUsize::new(0));

            let count = 10u32;
            for i in 0..count {
                tx.send((sender.clone(), IoBuf::from(i.encode())))
                    .expect("mock receiver should be open");
            }

            let (bg, _rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                CountingReceiver {
                    receiver,
                    received: received.clone(),
                    capacity: NZUsize!(16),
                },
                (),
                NoopBlocker::default(),
                mocks::pending(NZUsize!(2)),
            );
            let handle = bg.start();

            // The receiver reads all `count` messages while their decodes hang on the pool, then
            // calls `recv` once more.
            let reads = Widen::widen(count + 1);
            while received.load(Ordering::SeqCst) < reads {
                context.sleep(Duration::from_millis(1)).await;
            }

            drop(handle);
        });
    }

    #[test_traced]
    fn test_drain_decode_pool_after_receiver_closure() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let sender = pk(0);
            let (tx, receiver) = mpsc::unbounded_channel();
            let count = 64u32;

            for i in 0..count {
                tx.send((sender.clone(), IoBuf::from(i.encode())))
                    .expect("mock receiver should be open");
            }
            drop(tx);

            let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, u32, _>::new(
                context.child("bg"),
                MockReceiver {
                    receiver,
                    capacity: NZUsize!(64),
                },
                (),
                NoopBlocker::default(),
                Sequential,
            );
            let _handle = bg.start();

            let mut values = Vec::new();
            while let Some((from, value)) = rx.recv().await {
                assert_eq!(from, sender);
                values.push(value);
            }
            values.sort_unstable();

            assert_eq!(values, (0..count).collect::<Vec<u32>>());
        });
    }

    #[test_traced]
    fn test_recv_view() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let sender = pk(0);
            let value: Vec<IoBuf> = (0..8).map(|_| IoBuf::from(vec![1u8; 17])).collect();
            let frame = value.encode();
            let cfg = ((..).into(), (..).into());
            let range = frame.as_ptr_range();

            // Decoding the received frame by value hands out views of it
            let (tx, rx) = mpsc::unbounded_channel();
            tx.send((sender.clone(), IoBuf::from(frame.clone())))
                .expect("mock receiver should be open");
            let mut receiver = WrappedReceiver::<_, Vec<IoBuf>>::new(
                cfg,
                MockReceiver {
                    receiver: rx,
                    capacity: NZUsize!(1),
                },
            );
            let (from, decoded) = receiver.recv().await.unwrap();
            let decoded = decoded.unwrap();
            assert_eq!(from, sender);
            assert_eq!(decoded, value);
            assert!(decoded.iter().all(|b| range.contains(&b.as_ref().as_ptr())));

            // Decoding a slice of the frame copies every field
            let copied = Vec::<IoBuf>::decode_cfg(commonware_codec::Copying(&frame), &cfg).unwrap();
            assert_eq!(copied, value);
            assert!(copied.iter().all(|b| !range.contains(&b.as_ref().as_ptr())));
        });
    }

    #[test_traced]
    fn test_background_recv_view() {
        deterministic::Runner::default().start(|context| async move {
            let sender = pk(0);
            let value: Vec<IoBuf> = (0..8).map(|_| IoBuf::from(vec![1u8; 17])).collect();
            let encoded = value.encode();
            let frames = [
                ("external", IoBuf::from(encoded.clone())),
                ("native", IoBuf::copy_from_slice(&encoded)),
            ];
            drop(encoded);

            for (label, frame) in frames {
                let range = frame.as_ref().as_ptr_range();
                let (tx, receiver) = mpsc::unbounded_channel();
                tx.send((sender.clone(), frame.clone())).unwrap();
                drop(tx);
                let (bg, mut rx) = WrappedBackgroundReceiver::<_, _, _, _, Vec<IoBuf>, _>::new(
                    context.child(label),
                    MockReceiver {
                        receiver,
                        capacity: NZUsize!(1),
                    },
                    ((..).into(), (..).into()),
                    NoopBlocker::default(),
                    mocks::inline(NZUsize!(2)),
                );
                bg.start().await.unwrap();

                let (from, decoded) = rx.recv().await.unwrap();
                assert_eq!(from, sender);
                assert!(
                    decoded
                        .iter()
                        .all(|field| range.contains(&field.as_ref().as_ptr()))
                );
                drop(frame);
                assert_eq!(decoded, value);
                assert!(rx.recv().await.is_none());
            }
        });
    }

    #[test_traced]
    fn test_background_recv_transform_skips_trailing_bytes() {
        deterministic::Runner::default().start(|context| async move {
            // Queue a valid frame and the same frame with a trailing byte.
            let sender = pk(0);
            let valid = 42u32.encode();
            let mut trailing = valid.to_vec();
            trailing.push(0xff);

            let (tx, receiver) = mpsc::unbounded_channel();
            tx.send((sender.clone(), IoBuf::from(valid))).unwrap();
            tx.send((sender.clone(), IoBuf::from(trailing))).unwrap();
            drop(tx);

            // Count transform calls independently of delivered messages.
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_cb = calls.clone();
            let (bg, mut rx) = WrappedBackgroundReceiver::with_transform(
                context.child("transform"),
                MockReceiver {
                    receiver,
                    capacity: NZUsize!(4),
                },
                (),
                NoopBlocker::default(),
                Sequential,
                move |value: u32, _strategy: &Sequential| {
                    calls_cb.fetch_add(1, Ordering::Relaxed);
                    u64::from(value) * 2
                },
            );
            bg.start().await.unwrap();

            // Only the valid frame should reach the transform and the inbox.
            assert_eq!(rx.recv().await, Some((sender, 84u64)));
            assert!(rx.recv().await.is_none());
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        });
    }
}
