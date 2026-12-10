use super::{Config, Error, Mailbox};
use crate::authenticated::{
    channels::Channels,
    connection::{self, Inbox, NoControl, Outbox},
    data::EncodedData,
    lookup::{metrics, types},
    relay::{Receivers, Relay},
    throttle::Throttle,
};
use commonware_codec::Decode;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, Metrics, Quota, RateLimiter, Spawner, iobuf::EncodeExt,
    telemetry::metrics::CounterFamily,
};
use commonware_stream::{Receiver, Sender};
use commonware_utils::{Array, Widen, channel::oneshot, time::SYSTEM_TIME_PRECISION};
use rand_core::CryptoRng;
use std::time::Duration;
use tracing::debug;

pub struct Actor<E: Spawner + Clock + Metrics, N: Array> {
    context: E,

    ping_frequency: Duration,
    send_batch_size: usize,
    max_message_size: usize,

    killed: oneshot::Receiver<()>,
    receivers: Receivers<EncodedData>,

    sent_messages: CounterFamily<metrics::Message<N>>,
    received_messages: CounterFamily<metrics::Message<N>>,
    rate_limited: CounterFamily<metrics::Message<N>>,
    limiters: connection::Limiters<E, N>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, N: Array> Actor<E, N> {
    pub fn new(context: E, cfg: Config<E, N>) -> (Self, Mailbox, Relay<EncodedData>) {
        let (control_sender, killed) = Mailbox::new();
        let (relay, receivers) = Relay::new(context.child("relay"), cfg.mailbox_size);
        (
            Self {
                context,
                ping_frequency: cfg.ping_frequency,
                send_batch_size: cfg.send_batch_size.get(),
                max_message_size: Widen::<usize>::widen(cfg.max_message_size),
                killed,
                receivers,
                sent_messages: cfg.sent_messages,
                received_messages: cfg.received_messages,
                rate_limited: cfg.rate_limited,
                limiters: cfg.limiters,
            },
            control_sender,
            relay,
        )
    }

    /// Returns `true` if the peer has already been killed or its mailbox dropped.
    pub fn is_killed(&mut self) -> bool {
        !matches!(
            self.killed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        )
    }

    pub async fn run<S: Sender, R: Receiver>(
        mut self,
        peer: N,
        (mut conn_sender, mut conn_receiver): (S, R),
        channels: Channels<N>,
    ) -> Result<(), Error<S::Error, R::Error>> {
        // Abort before spawning I/O handlers if the peer was already killed or disconnected.
        connection::check_killed(&peer, &mut self.killed)?;

        // Create per-connection counters and attach to shared inbound rate limiters
        let sent_messages = &self.sent_messages;
        let (received, rate_limited) = (&self.received_messages, &self.rate_limited);
        let ping = sent_messages.get_or_create_owned(&metrics::Message::new_ping(&peer));
        let inbox = Inbox::new(
            peer.clone(),
            channels,
            &self.limiters,
            received,
            rate_limited,
        );

        // Use half the ping frequency for rate limiting to allow for timing
        // jitter at message boundaries.
        let half = (self.ping_frequency / 2).max(SYSTEM_TIME_PRECISION);
        let ping_rate = Quota::with_period(half).unwrap();
        let limiter =
            RateLimiter::direct_with_clock(ping_rate, self.context.child("ping_rate_limiter"));
        let label = metrics::Message::new_ping(&peer);
        let ping_throttle = Throttle::new(limiter, received, rate_limited, &label);
        let mut outbox = Outbox::new(
            &peer,
            NoControl,
            self.receivers,
            inbox.channels(),
            sent_messages,
            self.send_batch_size,
        );

        // Send/Receive messages from the peer
        let send_handler = self
            .context
            .child("sender")
            .spawn(move |context| async move {
                // Set the initial deadline (no need to send right away)
                let mut deadline = context.current() + self.ping_frequency;

                // Enter into the main loop
                select_loop! {
                    context,
                    on_stopped => {},
                    _ = context.sleep_until(deadline) => {
                        // Periodically send a ping to the peer, batching
                        // any already-queued messages into the same batch.
                        ping.inc();
                        outbox.append(types::Message::Ping.encode_iobufs());
                        outbox.fill();
                        conn_sender
                            .send_many(outbox.drain())
                            .await
                            .map_err(Error::SendFailed)?;
                        deadline = context.current() + self.ping_frequency;
                    },
                    // Await any outbound message (high or low), then drain
                    // already-queued messages into one `send_many` call.
                    msg = outbox.recv() => {
                        outbox.push(msg)?;
                        outbox.fill();
                        conn_sender
                            .send_many(outbox.drain())
                            .await
                            .map_err(Error::SendFailed)?;
                    },
                }

                Ok(())
            });
        let receive_handler = self.context.child("receiver").spawn({
            let peer = peer.clone();
            move |_| async move {
                loop {
                    // Receive a message from the peer
                    let msg = conn_receiver.recv().await.map_err(Error::ReceiveFailed)?;

                    // Parse the message, holding application data to the configured payload limit.
                    let msg = match types::Message::decode_cfg(msg, &self.max_message_size) {
                        Ok(msg) => msg,
                        Err(err) => {
                            debug!(?err, ?peer, "failed to decode message");
                            inbox.invalid();
                            return Err(Error::DecodeFailed(err));
                        }
                    };

                    match msg {
                        types::Message::Data(data) => inbox.deliver(data).await?,
                        types::Message::Ping => {
                            ping_throttle.receive(true).await;

                            // We ignore ping messages, they are only used to keep
                            // the connection alive
                        }
                    }
                }
            }
        });

        // Wait for one of the handlers to finish, kill, or shutdown
        connection::wait(
            &self.context,
            &peer,
            self.killed,
            send_handler,
            receive_handler,
        )
        .await
        .map_err(Error::UnexpectedFailure)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::{data::Data, router};
    use commonware_codec::Encode;
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{
        Error as RuntimeError, IoBuf, IoBufs, Runner, Spawner, Supervisor as _, deterministic,
        mocks, telemetry::metrics::MetricsExt as _,
    };
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader as _,
        cups::{self, Cups},
        sake::{self, Sake},
        utils::Timeout,
    };
    use commonware_utils::NZUsize;
    use futures::FutureExt;
    use std::{
        num::NonZeroU32,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    const STREAM_NAMESPACE: &[u8] = b"test_lookup_peer_actor";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    struct CountingSink<S> {
        inner: S,
        sends: Arc<AtomicUsize>,
    }

    impl<S> CountingSink<S> {
        fn new(inner: S, sends: Arc<AtomicUsize>) -> Self {
            Self { inner, sends }
        }
    }

    impl<S: commonware_runtime::Sink> commonware_runtime::Sink for CountingSink<S> {
        async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
            self.sends.fetch_add(1, Ordering::Relaxed);
            self.inner.send(bufs).await
        }
    }

    fn default_peer_config(
        context: deterministic::Context,
    ) -> Config<deterministic::Context, PublicKey> {
        Config {
            mailbox_size: NZUsize!(10),
            send_batch_size: NZUsize!(8),
            ping_frequency: Duration::from_secs(30),
            max_message_size: MAX_MESSAGE_SIZE,
            sent_messages: context.family("sent_messages", "test sent messages"),
            received_messages: context.family("received_messages", "test received messages"),
            rate_limited: context.family("rate_limited", "test rate limited messages"),
            limiters: connection::Limiters::new(context.child("limiters")),
        }
    }

    fn handshake<S: Signer>(signer: S) -> Timeout<SakeCups<S::PublicKey, ChaCha20Poly1305>> {
        let handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake::new(
                signer.public_key(),
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .with(signer, sake::X25519),
        );
        Timeout::new(handshake, Duration::from_secs(10))
    }

    fn create_channels(context: impl Metrics) -> Channels<PublicKey> {
        let (router_sender, _router_receiver) = commonware_actor::mailbox::new_unreliable::<
            router::Message<PublicKey>,
        >(
            context.child("router_mailbox"), NZUsize!(10)
        );
        let messenger = router::Messenger::unbound();
        messenger.bind(router::Mailbox::new(router_sender));
        Channels::new(messenger, MAX_MESSAGE_SIZE, NZUsize!(1))
    }

    #[test]
    fn test_invalid_channel_no_unbounded_metric_cardinality() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            // Establish an encrypted connection between local (attacker) and
            // remote (victim) peers via mock channels.
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            let local_handshake = handshake(signer.clone());
            let remote_handshake = handshake(remote_signer.clone());

            let local_pk_clone = local_pk.clone();
            let listener_handle = context.child("listener").spawn({
                move |ctx| async move {
                    remote_handshake
                        .listen(
                            ctx,
                            STREAM_NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_| async move {
                                vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519,
                                    sake::Version::V1,
                                    cups::Version::V1,
                                )]
                            },
                            remote_stream,
                            remote_sink,
                        )
                        .await
                        .map(|(pk, _, sender, receiver)| {
                            assert_eq!(pk, local_pk_clone);
                            (sender, receiver)
                        })
                }
            });

            let (mut local_sender, _local_receiver) = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    remote_pk.clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .expect("dial failed");

            let (remote_sender, remote_receiver) = listener_handle
                .await
                .expect("listen failed")
                .expect("listen result failed");

            // Clone the metric families so we can inspect them after the
            // actor finishes.
            let cfg = default_peer_config(context.child("config"));
            let (received_messages, rate_limited) =
                (cfg.received_messages.clone(), cfg.rate_limited.clone());
            let (peer_actor, _mailbox, _relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);

            // Only channel 0 is registered. Any other channel value is
            // attacker-controlled and must not produce a metric label.
            let mut channels = create_channels(context.child("channels"));
            let quota =
                commonware_runtime::Quota::per_second(std::num::NonZeroU32::new(100).unwrap());
            let (_sender, _receiver) = channels.register(0, quota, context.child("channel"));

            // A valid ping first, so its counters are pinned too.
            local_sender
                .send(types::Message::Ping.encode())
                .await
                .expect("send failed");

            // Simulate the attack: send a Data message with an arbitrary
            // unregistered channel value. Before the fix, this would create
            // a persistent "data_99999" time series in the metrics Family.
            let invalid_channel = 99999;
            let msg = types::Message::Data(Data {
                channel: invalid_channel,
                message: commonware_runtime::IoBuf::from(b"attack"),
            });
            local_sender.send(msg.encode()).await.expect("send failed");

            // The actor should reject the message and return InvalidChannel.
            let result = peer_actor
                .run(local_pk.clone(), (remote_sender, remote_receiver), channels)
                .await;
            assert!(
                matches!(
                    result,
                    Err(Error::Connection(connection::Error::InvalidChannel))
                ),
                "Expected InvalidChannel error, got: {result:?}"
            );

            // The ping is counted and not rate limited.
            let ping_metric = metrics::Message::new_ping(&local_pk);
            let ping_count = received_messages.get(&ping_metric).map(|c| c.get());
            assert_eq!(ping_count, Some(1));
            let ping_limited = rate_limited.get(&ping_metric).map(|c| c.get());
            assert_eq!(ping_limited, Some(0));

            // The registered channel has a series at zero from connection start.
            let registered_metric = metrics::Message::new_data(&local_pk, 0);
            let registered_count = received_messages.get(&registered_metric).map(|c| c.get());
            assert_eq!(registered_count, Some(0));

            // The attacker-controlled channel value must NOT have created a
            // metric series. If it did, repeated reconnections with fresh
            // channel values would cause unbounded memory growth.
            let attacker_metric = metrics::Message::new_data(&local_pk, invalid_channel);
            assert!(
                received_messages.get(&attacker_metric).is_none()
                    && rate_limited.get(&attacker_metric).is_none(),
                "metric was created for attacker-controlled channel, unbounded cardinality bug"
            );

            // The bounded "invalid" metric should have been incremented instead.
            let invalid_metric = metrics::Message::new_invalid(&local_pk);
            let invalid_count = received_messages.get(&invalid_metric).map(|c| c.get());
            assert_eq!(
                invalid_count,
                Some(1),
                "invalid channel metric should be incremented"
            );
        });
    }

    #[test]
    fn test_batches_outbound_sends_into_single_runtime_write() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();
            let sends = Arc::new(AtomicUsize::new(0));

            let local_handshake = handshake(signer.clone());
            let remote_handshake = handshake(remote_signer.clone());

            let local_pk_clone = local_pk.clone();
            let listener_handle = context.child("listener").spawn({
                let sends = sends.clone();
                move |ctx| async move {
                    remote_handshake
                        .listen(
                            ctx,
                            STREAM_NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_| async move {
                                vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519,
                                    sake::Version::V1,
                                    cups::Version::V1,
                                )]
                            },
                            remote_stream,
                            CountingSink::new(remote_sink, sends),
                        )
                        .await
                        .map(|(pk, _, sender, receiver)| {
                            assert_eq!(pk, local_pk_clone);
                            (sender, receiver)
                        })
                }
            });

            let (_local_sender, mut local_receiver) = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    remote_pk.clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .expect("dial failed");

            let (remote_sender, remote_receiver) = listener_handle
                .await
                .expect("listen failed")
                .expect("listen result failed");
            sends.store(0, Ordering::Relaxed);

            let cfg = Config {
                send_batch_size: NZUsize!(2),
                ..default_peer_config(context.child("config"))
            };
            let sent_messages = cfg.sent_messages.clone();
            let (peer_actor, peer_mailbox, relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);

            let mut channels = create_channels(context.child("channels"));
            let quota = commonware_runtime::Quota::per_second(NonZeroU32::new(100).unwrap());
            let (_sender, _receiver) = channels.register(0, quota, context.child("channel"));

            assert!(
                relay
                    .send(
                        EncodedData::new(0, IoBufs::from(IoBuf::from(b"first"))),
                        false,
                    )
                    .accepted(),
                "first send failed"
            );
            assert!(
                relay
                    .send(
                        EncodedData::new(0, IoBufs::from(IoBuf::from(b"second"))),
                        false,
                    )
                    .accepted(),
                "second send failed"
            );

            let peer = local_pk.clone();
            let peer_handle = context.child("task").spawn(move |_context| async move {
                peer_actor
                    .run(peer, (remote_sender, remote_receiver), channels)
                    .await
            });

            let first = local_receiver.recv().await.expect("recv failed");
            let first_len = first.len();
            let first = types::Message::decode_cfg(first, &first_len).expect("decode failed");
            let types::Message::Data(first) = first else {
                panic!("expected data message");
            };
            assert_eq!(first.message, IoBuf::from(b"first"));

            let second = local_receiver.recv().await.expect("recv failed");
            let second_len = second.len();
            let second = types::Message::decode_cfg(second, &second_len).expect("decode failed");
            let types::Message::Data(second) = second else {
                panic!("expected data message");
            };
            assert_eq!(second.message, IoBuf::from(b"second"));
            assert_eq!(sends.load(Ordering::Relaxed), 1);

            // Both messages are counted under the data label and none as a ping
            let data_metric = metrics::Message::new_data(&local_pk, 0);
            let data_count = sent_messages.get(&data_metric).map(|c| c.get());
            assert_eq!(data_count, Some(2));
            let ping_metric = metrics::Message::new_ping(&local_pk);
            let ping_count = sent_messages.get(&ping_metric).map(|c| c.get());
            assert_eq!(ping_count, Some(0));

            // A full batch leaves the remaining message for the next write
            let payloads = [b"data3", b"data4", b"data5"];
            for payload in payloads {
                let data = EncodedData::new(0, IoBufs::from(IoBuf::from(payload)));
                assert!(relay.send(data, false).accepted(), "send failed");
            }
            for payload in payloads {
                let frame = local_receiver.recv().await.expect("recv failed");
                let len = frame.len();
                let frame = types::Message::decode_cfg(frame, &len).expect("decode failed");
                let types::Message::Data(data) = frame else {
                    panic!("expected data message");
                };
                assert_eq!(data.message, IoBuf::from(payload));
            }
            assert_eq!(sends.load(Ordering::Relaxed), 3);

            // The next write is the periodic ping, counted under its own label
            let frame = local_receiver.recv().await.expect("recv failed");
            let len = frame.len();
            let frame = types::Message::decode_cfg(frame, &len).expect("decode failed");
            assert!(
                matches!(frame, types::Message::Ping),
                "expected ping message"
            );
            let ping_count = sent_messages.get(&ping_metric).map(|c| c.get());
            assert_eq!(ping_count, Some(1));

            peer_mailbox.kill();
            let result = peer_handle.await.expect("peer task failed");
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "unexpected result: {result:?}"
            );
        });
    }

    #[test]
    fn test_oversized_data_returns_error() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            // The stream admits frames far larger than the application payload limit.
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();
            let local_handshake = handshake(signer.clone());
            let remote_handshake = handshake(remote_signer.clone());
            let listener_handle = context.child("listener").spawn({
                move |ctx| async move {
                    remote_handshake
                        .listen(
                            ctx,
                            STREAM_NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_| async move {
                                vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519,
                                    sake::Version::V1,
                                    cups::Version::V1,
                                )]
                            },
                            remote_stream,
                            remote_sink,
                        )
                        .await
                        .map(|(_, _, sender, receiver)| (sender, receiver))
                }
            });
            let (mut local_sender, _local_receiver) = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    remote_pk.clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .expect("dial failed");
            let (remote_sender, remote_receiver) = listener_handle
                .await
                .expect("listen failed")
                .expect("listen result failed");

            let max_message_size = 1024;
            let mut cfg = default_peer_config(context.child("config"));
            cfg.max_message_size = max_message_size;
            let (peer_actor, _mailbox, _relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let (_sender, _receiver) = channels.register(
                0,
                Quota::per_second(NonZeroU32::new(100).unwrap()),
                context.child("channel"),
            );

            // Send one byte more than the payload limit on a registered channel.
            let msg = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(vec![0u8; Widen::<usize>::widen(max_message_size) + 1]),
            });
            local_sender.send(msg.encode()).await.expect("send failed");

            let result = peer_actor
                .run(local_pk, (remote_sender, remote_receiver), channels)
                .await;
            assert!(
                matches!(result, Err(Error::DecodeFailed(_))),
                "Expected DecodeFailed error, got: {result:?}"
            );
        });
    }

    #[test]
    fn test_kill_aborts_stalled_writer_and_stops_inbound() {
        struct StalledSender(Option<oneshot::Sender<()>>);

        impl Sender for StalledSender {
            type Error = std::convert::Infallible;

            async fn send(&mut self, _msg: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
                if let Some(entered) = self.0.take() {
                    let _ = entered.send(());
                }
                std::future::pending().await
            }
        }

        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();
            let local_handshake = handshake(signer.clone());
            let remote_handshake = handshake(remote_signer.clone());
            let listener_handle = context.child("listener").spawn(move |ctx| async move {
                remote_handshake
                    .listen(
                        ctx,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519,
                                sake::Version::V1,
                                cups::Version::V1,
                            )]
                        },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .map(|(_, _, _, receiver)| receiver)
            });
            let (mut local_sender, _local_receiver) = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    remote_pk,
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .expect("dial failed");
            let remote_receiver = listener_handle
                .await
                .expect("listen task failed")
                .expect("listen failed");

            let cfg = default_peer_config(context.child("config"));
            let (peer_actor, peer_mailbox, relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let (_tx, mut app_rx) = channels.register(
                0,
                Quota::per_second(NonZeroU32::new(100).unwrap()),
                context.child("channel"),
            );

            // Keep a clone of channels alive so app_rx remains open after peer abort.
            let _keep_open = channels.clone();
            let (entered_tx, entered_rx) = oneshot::channel();
            let peer_handle = context.child("peer").spawn(move |_| async move {
                peer_actor
                    .run(
                        local_pk,
                        (StalledSender(Some(entered_tx)), remote_receiver),
                        channels,
                    )
                    .await
            });

            // Stall the outbound writer in send_many.
            let data = EncodedData::new(0, IoBufs::from(IoBuf::from(b"out")));
            assert!(relay.send(data, false).accepted());
            entered_rx.await.expect("writer should enter send");

            // Before kill, the independent reader still delivers inbound data.
            let before = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"before"),
            });
            local_sender.send(before.encode()).await.unwrap();
            let (_, payload) = crate::Receiver::recv(&mut app_rx).await.unwrap();
            assert_eq!(payload, IoBuf::from(b"before"));

            // Kill aborts both halves immediately despite the stalled writer.
            peer_mailbox.kill();
            let result = peer_handle.await.expect("peer task failed");
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "expected Killed, got: {result:?}"
            );

            // Inbound frames sent after kill are never delivered.
            let after = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after"),
            });
            let _ = local_sender.send(after.encode()).await;
            context.sleep(Duration::from_millis(50)).await;
            assert!(
                crate::Receiver::recv(&mut app_rx).now_or_never().is_none(),
                "killed peer must not deliver further inbound data"
            );
        });
    }

    /// Checks that killing a peer before `run` returns `Error::Killed` immediately without
    /// spawning I/O handlers or delivering inbound frames.
    #[test]
    fn test_killed_before_run_aborts_without_io() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let local_pk = PrivateKey::from_seed(1).public_key();
            let remote_signer = PrivateKey::from_seed(2);
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            let local_handshake = handshake(PrivateKey::from_seed(1));
            let remote_handshake = handshake(remote_signer);
            let expected = local_pk.clone();
            let listener_handle = context.child("listener").spawn(move |ctx| async move {
                remote_handshake
                    .listen(
                        ctx,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519,
                                sake::Version::V1,
                                cups::Version::V1,
                            )]
                        },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .map(|(pk, _, sender, receiver)| {
                        assert_eq!(pk, expected);
                        (sender, receiver)
                    })
            });
            let (mut local_sender, _) = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    PrivateKey::from_seed(2).public_key(),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .unwrap();
            let (remote_sender, remote_receiver) = listener_handle.await.unwrap().unwrap();

            let cfg = default_peer_config(context.child("config"));
            let (peer_actor, peer_mailbox, _relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let quota = Quota::per_second(NonZeroU32::new(100).unwrap());
            let (_, mut app_rx) = channels.register(0, quota, context.child("channel"));

            let msg = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"blocked"),
            });
            local_sender.send(msg.encode()).await.unwrap();

            let _keep_channels = channels.clone();
            peer_mailbox.kill();
            let result = peer_actor
                .run(local_pk, (remote_sender, remote_receiver), channels)
                .await;
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "expected Killed, got: {result:?}"
            );
            assert!(crate::Receiver::recv(&mut app_rx).now_or_never().is_none());
        });
    }

    /// Checks that dropping all clones of a lookup peer's mailbox without calling `kill`
    /// terminates `run` with `Error::Disconnected`.
    #[test]
    fn test_drop_mailbox_without_kill_disconnects() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let local_pk = PrivateKey::from_seed(1).public_key();
            let remote_signer = PrivateKey::from_seed(2);
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            let local_handshake = handshake(PrivateKey::from_seed(1));
            let remote_handshake = handshake(remote_signer);
            let expected = local_pk.clone();
            let listener_handle = context.child("listener").spawn(move |ctx| async move {
                remote_handshake
                    .listen(
                        ctx,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519,
                                sake::Version::V1,
                                cups::Version::V1,
                            )]
                        },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .map(|(pk, _, sender, receiver)| {
                        assert_eq!(pk, expected);
                        (sender, receiver)
                    })
            });
            let _dialer = local_handshake
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    PrivateKey::from_seed(2).public_key(),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Version::V1,
                        cups::Version::V1,
                    ),
                    local_stream,
                    local_sink,
                )
                .await
                .unwrap();
            let (remote_sender, remote_receiver) = listener_handle.await.unwrap().unwrap();

            let cfg = default_peer_config(context.child("config"));
            let (peer_actor, peer_mailbox, _relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);
            let channels = create_channels(context.child("channels"));

            let peer_handle = context.child("peer").spawn(move |_| async move {
                peer_actor
                    .run(local_pk, (remote_sender, remote_receiver), channels)
                    .await
            });
            context.sleep(Duration::from_millis(10)).await;

            // Dropping the mailbox without calling kill ends the peer with Disconnected.
            drop(peer_mailbox);
            let result = peer_handle.await.expect("peer task failed");
            assert!(
                matches!(
                    result,
                    Err(Error::Connection(connection::Error::Disconnected))
                ),
                "expected Disconnected, got: {result:?}"
            );
        });
    }
}
