use super::{Config, Error, Mailbox};
use crate::authenticated::{
    channels::Channels,
    connection::{self, Frame, Inbox, Outbox},
    data::EncodedData,
    lookup::{metrics, types},
    relay::{Receivers, Relay},
    throttle::{Counters, Throttle},
};
use commonware_codec::Decode;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, Metrics, Quota, RateLimiter, Spawner, telemetry::metrics::CounterFamily,
};
use commonware_stream::{Receiver, Sender};
use commonware_utils::{Array, Widen, channel::oneshot, time::SYSTEM_TIME_PRECISION};
use rand_core::CryptoRng;
use std::{future, time::Duration};
use tracing::debug;

/// Lookup schedules its own pings and receives no tracker replies.
struct NoGossip;

impl connection::Control for NoGossip {
    fn recv(&mut self) -> impl Future<Output = Option<Frame>> + Send {
        future::pending()
    }

    fn try_recv(&mut self) -> Option<Frame> {
        None
    }
}

pub struct Actor<E: Spawner + Clock + Metrics, N: Array> {
    context: E,

    ping_frequency: Duration,
    send_batch_size: usize,
    max_message_size: usize,

    kill: oneshot::Receiver<()>,
    receivers: Receivers<EncodedData>,

    sent_messages: CounterFamily<metrics::Message<N>>,
    received_messages: CounterFamily<metrics::Message<N>>,
    rate_limited: CounterFamily<metrics::Message<N>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, N: Array> Actor<E, N> {
    pub fn new(context: E, cfg: Config<N>) -> (Self, Mailbox, Relay<EncodedData>) {
        let (mailbox, kill) = Mailbox::new();
        let (relay, receivers) = Relay::new(context.child("relay"), cfg.mailbox_size);
        (
            Self {
                context,
                ping_frequency: cfg.ping_frequency,
                send_batch_size: cfg.send_batch_size.get(),
                max_message_size: Widen::<usize>::widen(cfg.max_message_size),
                kill,
                receivers,
                sent_messages: cfg.sent_messages,
                received_messages: cfg.received_messages,
                rate_limited: cfg.rate_limited,
            },
            mailbox,
            relay,
        )
    }

    pub async fn run<S: Sender, R: Receiver>(
        self,
        peer: N,
        (mut conn_sender, mut conn_receiver): (S, R),
        channels: Channels<N>,
    ) -> Result<(), Error<S::Error, R::Error>> {
        // Create per-connection counters and rate limiters
        let sent_messages = &self.sent_messages;
        let (received, rate_limited) = (&self.received_messages, &self.rate_limited);
        let ping = sent_messages.get_or_create_owned(&metrics::Message::new_ping(&peer));
        let mut inbox = Inbox::new(
            &self.context,
            peer.clone(),
            channels,
            received,
            rate_limited,
        );

        // Use half the ping frequency for rate limiting to allow for timing
        // jitter at message boundaries.
        let half = (self.ping_frequency / 2).max(SYSTEM_TIME_PRECISION);
        let ping_rate = Quota::with_period(half).unwrap();
        let limiter = RateLimiter::new(ping_rate, self.context.child("ping_rate_limiter"));
        let mut ping_throttle = Throttle::new(limiter);
        let ping_counters =
            Counters::new(received, rate_limited, &metrics::Message::new_ping(&peer));
        let mut outbox = Outbox::new(
            peer.clone(),
            self.kill,
            NoGossip,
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
                        outbox.append(types::Message::Ping, ping.clone());
                        outbox.fill()?;
                        outbox.flush(&mut conn_sender, Error::SendFailed).await?;
                        deadline = context.current() + self.ping_frequency;
                    },

                    // Fill the remaining slots once the first message is ready.
                    ready = outbox.ready() => {
                        ready?;
                        outbox.fill()?;
                        outbox.flush(&mut conn_sender, Error::SendFailed).await?;
                    },
                }

                Ok(())
            });
        let receive_handler = self.context.child("receiver").spawn(move |_| async move {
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
                        // Pings keep the connection alive. The throttle drops excess pings.
                        if ping_throttle.admit(&ping_counters).await {
                            ping_counters.received.inc();
                        }
                    }
                }
            }
        });

        // Wait for one of the handlers to finish or shutdown
        connection::wait(&self.context, send_handler, receive_handler)
            .await
            .map_err(Error::UnexpectedFailure)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Receiver as AppReceiver,
        authenticated::{
            data::Data,
            router,
            stream::test_upgrader,
            utils::{ChannelReceiver, GatedSender},
        },
    };
    use commonware_codec::Encode;
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Error as RuntimeError, IoBuf, IoBufs, Runner, Spawner, Supervisor as _, deterministic,
        mocks, reschedule, telemetry::metrics::MetricsExt as _,
    };
    use commonware_stream::{SakeCups, SakeCupsSuite, Upgrader as _, cups, sake, utils::Timeout};
    use commonware_utils::{NZDuration, NZU32, NZUsize, channel::mpsc};
    use rstest::rstest;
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

    fn default_peer_config(context: impl Metrics) -> Config<PublicKey> {
        Config {
            mailbox_size: NZUsize!(10),
            send_batch_size: NZUsize!(8),
            ping_frequency: Duration::from_secs(30),
            max_message_size: MAX_MESSAGE_SIZE,
            sent_messages: context.family("sent_messages", "test sent messages"),
            received_messages: context.family("received_messages", "test received messages"),
            rate_limited: context.family("rate_limited", "test rate limited messages"),
        }
    }

    fn handshake<S: Signer>(signer: S) -> Timeout<SakeCups<S::PublicKey, ChaCha20Poly1305>> {
        let handshake = test_upgrader(signer, Duration::from_secs(10), Duration::from_secs(10));
        Timeout::new(handshake, NZDuration!(Duration::from_secs(10)))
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
                                    sake::Legacy::V1,
                                    cups::Version::V1,
                                )]
                                .into()
                            },
                            remote_stream,
                            remote_sink,
                        )
                        .await
                        .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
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
                        sake::Legacy::V1,
                        cups::Version::V1,
                    ),
                    None,
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, sender, receiver)| (sender, receiver))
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
                                    sake::Legacy::V1,
                                    cups::Version::V1,
                                )]
                                .into()
                            },
                            remote_stream,
                            CountingSink::new(remote_sink, sends),
                        )
                        .await
                        .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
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
                        sake::Legacy::V1,
                        cups::Version::V1,
                    ),
                    None,
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, sender, receiver)| (sender, receiver))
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
                                    sake::Legacy::V1,
                                    cups::Version::V1,
                                )]
                                .into()
                            },
                            remote_stream,
                            remote_sink,
                        )
                        .await
                        .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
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
                        sake::Legacy::V1,
                        cups::Version::V1,
                    ),
                    None,
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, sender, receiver)| (sender, receiver))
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

    /// Checks that a ping over quota is dropped without delaying the data behind it, and that the
    /// receive loop yields after each drop.
    #[test]
    fn test_ping_over_quota_does_not_delay_data() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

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
                                    sake::Legacy::V1,
                                    cups::Version::V1,
                                )]
                                .into()
                            },
                            remote_stream,
                            remote_sink,
                        )
                        .await
                        .map(|(_, _, _, sender, receiver)| (sender, receiver))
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
                        sake::Legacy::V1,
                        cups::Version::V1,
                    ),
                    None,
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, sender, receiver)| (sender, receiver))
                .expect("dial failed");
            let (remote_sender, remote_receiver) = listener_handle
                .await
                .expect("listen failed")
                .expect("listen result failed");

            let cfg = default_peer_config(context.child("config"));
            let received = cfg.received_messages.clone();
            let rate_limited = cfg.rate_limited.clone();
            let (peer_actor, _mailbox, _relay) =
                Actor::<deterministic::Context, PublicKey>::new(context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut receiver) =
                channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));

            // The first ping takes the only cell of the period. The next three are over quota.
            for _ in 0..4 {
                local_sender
                    .send(types::Message::Ping.encode())
                    .await
                    .expect("send failed");
            }
            let msg = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            });
            local_sender.send(msg.encode()).await.expect("send failed");

            // Start the actor when the stream holds every frame, so that it can read them all
            // without a wait.
            let peer = local_pk.clone();
            let _handle = context
                .child("peer")
                .spawn(move |_| peer_actor.run(peer, (remote_sender, remote_receiver), channels));

            let ping = metrics::Message::new_ping(&local_pk);
            let dropped = || rate_limited.get(&ping).map_or(0, |count| count.get());
            let observe = async {
                // The mock can read the whole burst without waiting. The runner polls each ready
                // entry once per pass, so two drops can occur between checks if the receiver
                // runs last in one pass and first in the next. Without a yield after each drop,
                // all three occur in one poll.
                while dropped() == 0 {
                    reschedule().await;
                }
                assert!(dropped() < 3);
                receiver.recv().await
            };

            // The data does not wait 15 seconds for the next cell.
            select! {
                result = observe => {
                    result.unwrap();
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("the data was not delivered at once");
                },
            }
            assert_eq!(received.get(&ping).map(|c| c.get()), Some(4));
            assert_eq!(dropped(), 3);
        });
    }

    #[rstest]
    #[case::write_stalled(false, 8)]
    #[case::write_ready(true, 1)]
    fn test_kill_aborts_stalled_sender(#[case] write_ready: bool, #[case] batch_size: usize) {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let peer = PrivateKey::from_seed(1).public_key();
            let mut cfg = default_peer_config(context.child("config"));
            let period = Duration::from_millis(50);
            cfg.ping_frequency = period;
            cfg.send_batch_size = batch_size.try_into().unwrap();
            let sent = cfg.sent_messages.clone();
            let peer_context = context.child("peer");
            let (peer_actor, peer_mailbox, relay) =
                Actor::<deterministic::Context, PublicKey>::new(peer_context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut app_rx) = channels.register(
                0,
                Quota::per_second(NonZeroU32::new(100).unwrap()),
                context.child("channel"),
            );

            let (sender, mut batches, release) = GatedSender::new();
            let completed = sender.completed.clone();
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let peer_handle = peer_context.spawn({
                let peer = peer.clone();
                move |_| peer_actor.run(peer, (sender, ChannelReceiver(inbound_rx)), channels)
            });

            // Hold the data write inside send_many.
            assert!(
                relay
                    .send(
                        EncodedData::new(0, IoBuf::from(b"outbound".as_slice()).into()),
                        false
                    )
                    .accepted()
            );
            assert_eq!(batches.recv().await.unwrap().len(), 1);

            // Confirm receive_handler is still delivering while send_handler is stalled.
            let frame = types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"before-kill".as_slice()),
            });
            inbound_tx.send(frame.encode().into()).unwrap();
            let (from, payload) = AppReceiver::recv(&mut app_rx).await.unwrap();
            assert_eq!(from, peer);
            assert_eq!(payload.as_ref(), b"before-kill");

            // Let the ping fall due while the writer is still blocked.
            context.sleep(period).await;
            peer_mailbox.kill();
            if write_ready {
                release.send(()).unwrap();
            }

            // A kill must end the peer even when the writer stays blocked.
            let result = peer_handle.await.expect("peer task failed");
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "expected Killed error, got: {result:?}"
            );
            assert!(
                context.current() < start + Duration::from_secs(1),
                "killed peer took too long to terminate"
            );

            // Kill wins the tie. The pending write was submitted once and never resumed.
            assert_eq!(completed.get(), 0);

            // The sender must exit without starting a second batch for the overdue ping.
            assert_eq!(batches.recv().await, None);
            assert_eq!(
                sent.get(&metrics::Message::new_data(&peer, 0))
                    .unwrap()
                    .get(),
                1
            );
            assert_eq!(
                sent.get(&metrics::Message::new_ping(&peer)).unwrap().get(),
                0
            );

            // Give the cancelled receive task a turn to drop its input.
            reschedule().await;
            assert!(
                inbound_tx.is_closed(),
                "the receive task still owns the input after the sender exited"
            );
        });
    }
}
