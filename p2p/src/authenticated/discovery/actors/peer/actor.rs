use super::{Config, Error, Mailbox, Message};
use crate::authenticated::{
    Suite,
    channels::Channels,
    connection::{self, Frame, Inbox, Outbox},
    data::EncodedData,
    discovery::{
        Upgrader,
        actors::tracker,
        metrics,
        types::{self, InfoVerifier},
    },
    relay::{Receivers, Relay},
    throttle::{Counters, Throttle},
};
use commonware_actor::mailbox;
use commonware_codec::Decode;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, Metrics, Quota, RateLimiter, Spawner,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_stream::{Receiver, Sender};
use commonware_utils::{Array, NZU32, Widen, time::SYSTEM_TIME_PRECISION};
use rand_core::CryptoRng;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tracing::debug;

/// Maps each tracker reply to its wire payload and per-peer counter.
struct Gossip<N: Array> {
    receiver: mailbox::UnreliableReceiver<Message<N>>,
    bit_vec: Counter,
    peers: Counter,
    named_peers: Counter,
}

impl<N: Array> Gossip<N> {
    fn frame(&self, msg: Message<N>) -> Frame {
        let (payload, counter): (types::Payload<N>, _) = match msg {
            Message::BitVec(bits) => (types::Payload::BitVec(bits), &self.bit_vec),
            Message::Peers(peers) => (types::Payload::Peers(peers), &self.peers),
            Message::NamedPeers(peers) => (types::Payload::NamedPeers(peers), &self.named_peers),
        };
        Frame::control(payload, counter.clone())
    }
}

impl<N: Array> connection::Control for Gossip<N> {
    async fn recv(&mut self) -> Option<Frame> {
        let msg = self.receiver.recv().await?;
        Some(self.frame(msg))
    }

    fn try_recv(&mut self) -> Option<Frame> {
        let msg = self.receiver.try_recv().ok()?;
        Some(self.frame(msg))
    }
}

pub struct Actor<E: Spawner + Clock + Metrics, U: Upgrader> {
    context: E,

    gossip_bit_vec_frequency: Duration,
    send_batch_size: usize,
    info_verifier: InfoVerifier<U>,

    max_message_size: usize,
    max_bit_vec: u64,
    max_peers: usize,

    control: super::Receiver<U::Name>,
    receivers: Receivers<EncodedData>,

    sent_messages: CounterFamily<metrics::Message<U::Name>>,
    received_messages: CounterFamily<metrics::Message<U::Name>>,
    rate_limited: CounterFamily<metrics::Message<U::Name>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, U: Upgrader> Actor<E, U>
where
    U::Suite: Suite,
{
    #[allow(clippy::type_complexity)]
    pub fn new(context: E, cfg: Config<U>) -> (Self, Mailbox<U::Name>, Relay<EncodedData>) {
        let (control_sender, control_receiver) =
            Mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let (relay, receivers) = Relay::new(context.child("relay"), cfg.mailbox_size);
        (
            Self {
                context,
                gossip_bit_vec_frequency: cfg.gossip_bit_vec_frequency,
                send_batch_size: cfg.send_batch_size.get(),
                info_verifier: cfg.info_verifier,
                max_message_size: Widen::<usize>::widen(cfg.max_message_size),
                max_bit_vec: cfg.max_peer_set_size,
                max_peers: cfg.peer_gossip_max_count,
                control: control_receiver,
                receivers,
                sent_messages: cfg.sent_messages,
                received_messages: cfg.received_messages,
                rate_limited: cfg.rate_limited,
            },
            control_sender,
            relay,
        )
    }

    /// Runs the connection with `peer` that reservation `id` holds, authenticated under `suite`.
    /// Gossip requests carry `id` so the tracker answers on this connection.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S: Sender, R: Receiver>(
        self,
        peer: U::Name,
        suite: U::Suite,
        id: u64,
        greeting: types::Signed<U::Name>,
        (mut conn_sender, mut conn_receiver): (S, R),
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        channels: Channels<U::Name>,
    ) -> Result<(), Error<S::Error, R::Error>> {
        // Create per-connection counters and rate limiters
        let sent_messages = &self.sent_messages;
        let (received, rate_limited) = (&self.received_messages, &self.rate_limited);
        let sent_greeting =
            sent_messages.get_or_create_owned(&metrics::Message::new_greeting(&peer));
        let gossip = Gossip {
            receiver: self.control.replies,
            bit_vec: sent_messages.get_or_create_owned(&metrics::Message::new_bit_vec(&peer)),
            peers: sent_messages.get_or_create_owned(&metrics::Message::new_peers(&peer)),
            named_peers: sent_messages
                .get_or_create_owned(&metrics::Message::new_named_peers(&peer)),
        };
        let mut inbox = Inbox::new(
            &self.context,
            peer.clone(),
            channels,
            received,
            rate_limited,
        );
        let received_greeting =
            received.get_or_create_owned(&metrics::Message::new_greeting(&peer));
        let mut outbox = Outbox::new(
            peer.clone(),
            self.control.kill,
            gossip,
            self.receivers,
            inbox.channels(),
            sent_messages,
            self.send_batch_size,
        );

        // Admit one message per half the gossip frequency to allow for timing jitter at message
        // boundaries. A burst of two admits two messages that a delay at the sender or on the
        // network puts close together.
        let half = (self.gossip_bit_vec_frequency / 2).max(SYSTEM_TIME_PRECISION);
        let rate = Quota::with_period(half).unwrap().allow_burst(NZU32!(2));
        let limiter = RateLimiter::new(rate, self.context.child("bit_vec_rate_limiter"));
        let mut bit_vec_throttle = Throttle::new(limiter);
        let limiter = RateLimiter::new(rate, self.context.child("peers_rate_limiter"));
        let mut peers_throttle = Throttle::new(limiter);
        let counters = |label| Counters::new(received, rate_limited, &label);
        let bit_vec_counters = counters(metrics::Message::new_bit_vec(&peer));
        let peers_counters = counters(metrics::Message::new_peers(&peer));
        let named_peers_counters = counters(metrics::Message::new_named_peers(&peer));

        // A bootstrapper's greeting can guide refreshes after its key retires.
        // Share its time only with the sender on this connection.
        let peer_start = Arc::new(OnceLock::new());

        // Send/Receive messages from the peer
        let send_handler = self.context.child("sender").spawn({
            let peer = peer.clone();
            let peer_start = peer_start.clone();
            let tracker = tracker.clone();
            move |context| async move {
                // Send the greeting before queued messages while the receiver runs concurrently.
                let greeting = match greeting {
                    types::Signed::Keyed(info) => types::Payload::Greeting(info),
                    types::Signed::Named(info) => types::Payload::NamedGreeting(info),
                };
                outbox.append(greeting, sent_greeting);
                outbox.flush(&mut conn_sender, Error::SendFailed).await?;

                // Set the initial deadline to now to start gossiping immediately
                let mut deadline = context.current();

                // Enter into the main loop
                select_loop! {
                    context,
                    on_stopped => {},
                    _ = context.sleep_until(deadline) => {
                        // Get latest bitset from tracker (also used as ping)
                        tracker.construct(peer.clone(), id, peer_start.get().copied());

                        // Reset ticker
                        deadline = context.current() + self.gossip_bit_vec_frequency;
                    },

                    // Fill the remaining slots once the first message is ready.
                    ready = outbox.ready() => {
                        ready?;
                        outbox.fill()?;
                        outbox.flush(&mut conn_sender, Error::SendFailed).await?;
                    },
                }

                Ok(())
            }
        });
        let receive_handler = self
            .context
            .child("receiver")
            .spawn(move |context| async move {
                let cfg = types::PayloadConfig {
                    max_bit_vec: self.max_bit_vec,
                    max_peers: self.max_peers,
                    max_data_length: self.max_message_size,
                    max_signature_size: self.info_verifier.max_signature_size(),
                    keyed: self.info_verifier.keyed_signature_size(),
                };

                // Taking this handle on the first greeting keeps the per-frame
                // greeting check local to the receiver.
                let mut pending_greeting = Some(peer_start);
                loop {
                    // Receive a message from the peer.
                    let msg = conn_receiver.recv().await.map_err(Error::ReceiveFailed)?;

                    // After the greeting, check the quota of a gossip message on its tag, so a
                    // message over quota is dropped before its body is decoded. Peers and
                    // NamedPeers share one quota.
                    if pending_greeting.is_none()
                        && let Some(kind) = types::gossip_kind(&msg, &cfg)
                    {
                        let (throttle, counters) = match kind {
                            types::GossipKind::BitVec => (&mut bit_vec_throttle, &bit_vec_counters),
                            types::GossipKind::Peers => (&mut peers_throttle, &peers_counters),
                            types::GossipKind::NamedPeers => {
                                (&mut peers_throttle, &named_peers_counters)
                            }
                        };
                        if !throttle.admit(counters).await {
                            continue;
                        }
                    }

                    // Decode the message.
                    let msg = match types::Payload::decode_cfg(msg, &cfg) {
                        Ok(msg) => msg,
                        Err(err) => {
                            debug!(?err, ?peer, "failed to decode message");
                            inbox.invalid();
                            return Err(Error::DecodeFailed(err));
                        }
                    };

                    match msg {
                        types::Payload::Greeting(info) => {
                            received_greeting.inc();
                            let Some(peer_start) = pending_greeting.take() else {
                                debug!(?peer, "received duplicate greeting");
                                return Err(Error::DuplicateGreeting);
                            };

                            // Verify the greeting is from the expected peer
                            if info.name != peer {
                                debug!(?peer, greeting_name = ?info.name, "greeting peer name mismatch");
                                return Err(Error::GreetingMismatch);
                            }

                            // Verify the greeting info is valid
                            self.info_verifier
                                .validate_keyed_greeting(&context, &info, &suite)
                                .map_err(Error::Types)?;

                            // Publish the verified start time and send the record to the tracker.
                            peer_start.get_or_init(|| info.timestamp);
                            tracker.keyed(vec![info]);
                        }
                        types::Payload::NamedGreeting(info) => {
                            received_greeting.inc();
                            let Some(peer_start) = pending_greeting.take() else {
                                debug!(?peer, "received duplicate greeting");
                                return Err(Error::DuplicateGreeting);
                            };

                            // Verify the greeting is from the expected peer
                            if info.name != peer {
                                debug!(?peer, greeting_name = ?info.name, "greeting peer name mismatch");
                                return Err(Error::GreetingMismatch);
                            }

                            // Verify the greeting info is valid
                            self.info_verifier
                                .validate_named_greeting(&context, &info, &suite)
                                .map_err(Error::Types)?;

                            // Publish the verified start time and send the record to the tracker.
                            peer_start.get_or_init(|| info.timestamp);
                            tracker.peers(vec![(types::Signed::Named(info), suite.clone())]);
                        }
                        _ if pending_greeting.is_some() => {
                            debug!(?peer, "expected greeting as first message");
                            return Err(Error::MissingGreeting);
                        }
                        types::Payload::Data(data) => inbox.deliver(data).await?,
                        // The loop checks the quota of the gossip messages below before the decode
                        types::Payload::BitVec(bit_vec) => {
                            bit_vec_counters.received.inc();

                            // Gather useful peers
                            tracker.bit_vec(peer.clone(), id, bit_vec);
                        }
                        types::Payload::Peers(peers) => {
                            peers_counters.received.inc();

                            // Verify each info under the key its name is
                            self.info_verifier
                                .validate_peers(&context, &peers)
                                .map_err(Error::Types)?;

                            // Send peers to tracker
                            tracker.keyed(peers);
                        }
                        types::Payload::NamedPeers(peers) => {
                            named_peers_counters.received.inc();

                            // Verify each record under the suite the set of the message
                            // registers for its peer
                            let named = self
                                .info_verifier
                                .validate_named_peers(&context, peers)
                                .map_err(Error::Types)?;

                            if !named.is_empty() {
                                tracker.peers(named);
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
        Receiver as _,
        authenticated::{
            data::Data,
            discovery::actors::tracker,
            router,
            stream::test_upgrader,
            utils::{ChannelReceiver, GatedSender},
        },
    };
    use commonware_codec::{Decode, Encode, FixedSize};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer,
        ed25519::{PrivateKey, PublicKey, Signature as Ed25519Signature},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Handle, IoBuf, Runner, Spawner, Supervisor as _, deterministic, mocks, reschedule,
        telemetry::metrics::MetricsExt as _,
    };
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader as StreamUpgrader,
        cups::{self, Cups},
        sake::{self, Identity, Sake},
        utils::Timeout,
    };
    use commonware_utils::{
        NZDuration, NZU32, NZUsize, SystemTimeExt, bitmap::BitMap, channel::mpsc,
    };
    use rstest::rstest;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    const STREAM_NAMESPACE: &[u8] = b"test_peer_actor";
    const IP_NAMESPACE: &[u8] = b"test_peer_actor_IP";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    /// Handshake of a peer named by its key.
    type TestUpgrader = SakeCups<PublicKey, ChaCha20Poly1305>;

    /// Suite of [TestUpgrader].
    type Suite = SakeCupsSuite;

    fn sign(signer: &PrivateKey, namespace: &[u8], message: &[u8]) -> Ed25519Signature {
        signer.sign(namespace, message)
    }

    /// Returns the suite of a peer named by its key.
    fn keyed_suite() -> Suite {
        SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519, sake::Legacy::V1, cups::Version::V1)
    }

    fn default_peer_config(
        context: impl Metrics,
        me: PrivateKey,
        peer_gossip_max_count: usize,
    ) -> Config<TestUpgrader> {
        Config {
            mailbox_size: NZUsize!(10),
            send_batch_size: NZUsize!(8),
            gossip_bit_vec_frequency: Duration::from_secs(30),
            max_message_size: MAX_MESSAGE_SIZE,
            max_peer_set_size: 128,
            peer_gossip_max_count,
            info_verifier: InfoVerifier::new(
                upgrader(me),
                peer_gossip_max_count,
                Duration::from_secs(60),
                IP_NAMESPACE.to_vec(),
            ),
            sent_messages: context.family("sent_messages", "test sent messages"),
            received_messages: context.family("received_messages", "test received messages"),
            rate_limited: context.family("rate_limited", "test rate limited messages"),
        }
    }

    fn upgrader<S: Signer>(signer: S) -> SakeCups<S::PublicKey, ChaCha20Poly1305> {
        test_upgrader(signer, Duration::from_secs(10), Duration::from_secs(10))
    }

    fn handshake<S: Signer>(signer: S) -> Timeout<SakeCups<S::PublicKey, ChaCha20Poly1305>> {
        Timeout::new(upgrader(signer), NZDuration!(Duration::from_secs(10)))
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
    fn greeting_and_queued_data_progress_with_backpressure() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Complete authentication over buffers smaller than a signed greeting.
            let signers = [PrivateKey::from_seed(1), PrivateKey::from_seed(2)];
            let public_keys = signers.each_ref().map(Signer::public_key);
            let (local_sink, remote_stream) = mocks::Channel::init_with_buffer_size(64);
            let (remote_sink, local_stream) = mocks::Channel::init_with_buffer_size(64);
            let remote_handshake = handshake(signers[1].clone());
            let listener = context.child("listener").spawn(move |context| async move {
                remote_handshake
                    .listen(
                        context,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move { vec![keyed_suite()].into() },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
                    .unwrap()
            });
            let local_connection = handshake(signers[0].clone())
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    public_keys[1].clone(),
                    keyed_suite(),
                    None,
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, sender, receiver)| (sender, receiver))
                .unwrap();
            let (authenticated, _, remote_sender, remote_receiver) = listener.await.unwrap();
            assert_eq!(authenticated, public_keys[0]);

            // Queue application data before startup so greeting ordering is exercised too.
            let messages: [&[u8]; 2] = [b"from dialer", b"from listener"];
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(10),
                );
            let tracker = tracker::Mailbox::new(tracker_mailbox);
            let mut peer_mailboxes = Vec::new();
            let mut families = Vec::new();
            let mut receivers = Vec::new();
            let mut tasks = Vec::new();
            for (index, (signer, connection)) in signers
                .into_iter()
                .zip([local_connection, (remote_sender, remote_receiver)])
                .enumerate()
            {
                let context = context.child(["dial_peer", "listen_peer"][index]);
                let cfg = default_peer_config(context.child("config"), signer.clone(), 10);
                families.push((cfg.sent_messages.clone(), cfg.received_messages.clone()));
                let (actor, mailbox, relay) = Actor::new(context.child("actor"), cfg);

                // Queue gossip ahead of the data so every message type crosses the
                // connection. BitVec is sent twice so its count differs from Peers.
                for _ in 0..2 {
                    mailbox.bit_vec(types::BitVec {
                        index: 0,
                        bits: BitMap::ones(10),
                    });
                }
                mailbox.peers(Vec::new());
                let greeting = types::Signed::Keyed(types::Info::sign(
                    signer.public_key(),
                    IP_NAMESPACE,
                    SocketAddr::from(([127, 0, 0, 1], 8080 + index as u16)),
                    context.current().epoch_millis(),
                    |namespace, message| sign(&signer, namespace, message),
                ));
                let mut channels = create_channels(context.child("channels"));
                let (_, receiver) =
                    channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));
                let message = EncodedData::new(0, IoBuf::from(messages[index]).into());
                assert!(relay.send(message, false).accepted());
                peer_mailboxes.push((mailbox, relay));
                receivers.push(receiver);
                let peer = public_keys[1 - index].clone();
                let tracker = tracker.clone();
                tasks.push(context.spawn(move |_| {
                    actor.run(
                        peer,
                        keyed_suite(),
                        0,
                        greeting,
                        connection,
                        tracker,
                        channels,
                    )
                }));
            }

            // Each receiver accepts data only after validating its peer's greeting.
            for (index, receiver) in receivers.iter_mut().enumerate() {
                let (peer, message) = receiver.recv().await.unwrap();
                assert_eq!(peer, public_keys[1 - index]);
                assert_eq!(message, messages[1 - index]);
            }

            // Each message is counted under its own label in both directions.
            for (index, (sent, received)) in families.iter().enumerate() {
                let peer = &public_keys[1 - index];
                for (label, count) in [
                    (metrics::Message::new_greeting(peer), 1),
                    (metrics::Message::new_bit_vec(peer), 2),
                    (metrics::Message::new_peers(peer), 1),
                    (metrics::Message::new_data(peer, 0), 1),
                ] {
                    assert_eq!(sent.get(&label).map(|c| c.get()), Some(count), "{label:?}");
                    assert_eq!(
                        received.get(&label).map(|c| c.get()),
                        Some(count),
                        "{label:?}"
                    );
                }
            }
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                assert!(task.await.is_err());
            }
        });
    }

    #[test]
    fn test_missing_greeting_returns_error() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            // Set up mock channels for the connection
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            // Establish encrypted connection via handshake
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
                            |_| async move { vec![keyed_suite()].into() },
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
                    keyed_suite(),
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

            // Create peer actor (from remote's perspective, local is the peer)
            let (peer_actor, _mailbox, _messenger) =
                Actor::<deterministic::Context, TestUpgrader>::new(
                    context.child("peer"),
                    default_peer_config(context.child("config"), remote_signer.clone(), 10),
                );

            // Create greeting info for the peer actor to send
            let greeting = types::Signed::Keyed(types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch().as_millis() as u64,
                |namespace, message| sign(&signer, namespace, message),
            ));

            // Create tracker mailbox
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create empty channels
            let channels = create_channels(context.child("channels"));

            // Send a non-greeting message first (BitVec)
            let bit_vec = types::Payload::<PublicKey>::BitVec(types::BitVec {
                index: 0,
                bits: BitMap::ones(10),
            });
            local_sender
                .send(bit_vec.encode())
                .await
                .expect("send failed");

            // Run peer actor and expect MissingGreeting error
            let result = peer_actor
                .run(
                    local_pk,
                    keyed_suite(),
                    0,
                    greeting,
                    (remote_sender, remote_receiver),
                    tracker::Mailbox::new(tracker_mailbox),
                    channels,
                )
                .await;

            assert!(
                matches!(result, Err(Error::MissingGreeting)),
                "Expected MissingGreeting error, got: {result:?}"
            );
        });
    }

    #[test]
    fn test_duplicate_greeting_returns_error() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();

            // Set up mock channels for the connection
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            // Establish encrypted connection via handshake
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
                            |_| async move { vec![keyed_suite()].into() },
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
                    keyed_suite(),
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

            // Create peer actor (from remote's perspective, local is the peer). A gossip limit
            // of zero must still admit the greeting, so only the second one is rejected.
            let (peer_actor, _mailbox, _messenger) =
                Actor::<deterministic::Context, TestUpgrader>::new(
                    context.child("peer"),
                    default_peer_config(context.child("config"), remote_signer.clone(), 0),
                );

            // Create greeting info for the peer actor to send
            let greeting = types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch().as_millis() as u64,
                |namespace, message| sign(&signer, namespace, message),
            );

            // Create tracker mailbox
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create empty channels
            let channels = create_channels(context.child("channels"));

            // Send first greeting (valid)
            let first_greeting = types::Payload::<PublicKey>::Greeting(greeting.clone());
            local_sender
                .send(first_greeting.encode())
                .await
                .expect("send failed");

            // Send second greeting (should cause error)
            let second_greeting = types::Payload::<PublicKey>::Greeting(greeting.clone());
            local_sender
                .send(second_greeting.encode())
                .await
                .expect("send failed");

            // Run peer actor and expect DuplicateGreeting error
            let result = peer_actor
                .run(
                    local_pk,
                    keyed_suite(),
                    0,
                    types::Signed::Keyed(greeting),
                    (remote_sender, remote_receiver),
                    tracker::Mailbox::new(tracker_mailbox),
                    channels,
                )
                .await;

            assert!(
                matches!(result, Err(Error::DuplicateGreeting)),
                "Expected DuplicateGreeting error, got: {result:?}"
            );
        });
    }

    /// Checks that a greeting that names another key, or whose signature does not verify, ends
    /// the connection with its error.
    #[rstest]
    #[case::name_mismatch(true)]
    #[case::invalid_signature(false)]
    fn test_invalid_greeting_returns_error(#[case] mismatch: bool) {
        let executor = deterministic::Runner::default();
        executor.start(move |context| async move {
            let signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let wrong_signer = PrivateKey::from_seed(3);
            let local_pk = signer.public_key();
            let remote_pk = remote_signer.public_key();
            let wrong_pk = wrong_signer.public_key();

            // Set up mock channels for the connection
            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();

            // Establish encrypted connection via handshake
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
                            |_| async move { vec![keyed_suite()].into() },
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
                    keyed_suite(),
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

            // Create peer actor (from remote's perspective, local is the peer)
            let (peer_actor, _mailbox, _messenger) =
                Actor::<deterministic::Context, TestUpgrader>::new(
                    context.child("peer"),
                    default_peer_config(context.child("config"), remote_signer.clone(), 10),
                );

            // Create greeting info for the peer actor to send
            let greeting = types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch().as_millis() as u64,
                |namespace, message| sign(&signer, namespace, message),
            );

            // Create tracker mailbox
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create empty channels
            let channels = create_channels(context.child("channels"));

            // Send a greeting that claims to be wrong_pk instead of local_pk, or one whose
            // timestamp changed after it was signed.
            let mut wrong_greeting = types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch().as_millis() as u64,
                |namespace, message| sign(&signer, namespace, message),
            );
            if mismatch {
                wrong_greeting.name = wrong_pk;
            } else {
                wrong_greeting.timestamp += 1;
            }
            let greeting_payload = types::Payload::<PublicKey>::Greeting(wrong_greeting);
            local_sender
                .send(greeting_payload.encode())
                .await
                .expect("send failed");

            // Run peer actor and expect the error of the failed check
            let result = peer_actor
                .run(
                    local_pk,
                    keyed_suite(),
                    0,
                    types::Signed::Keyed(greeting),
                    (remote_sender, remote_receiver),
                    tracker::Mailbox::new(tracker_mailbox),
                    channels,
                )
                .await;

            if mismatch {
                assert!(
                    matches!(result, Err(Error::GreetingMismatch)),
                    "Expected GreetingMismatch error, got: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                    "Expected InvalidSignature error, got: {result:?}"
                );
            }
        });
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
                            |_| async move { vec![keyed_suite()].into() },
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
                    keyed_suite(),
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
            let cfg = default_peer_config(context.child("config"), remote_signer.clone(), 10);
            let (received_messages, rate_limited) =
                (cfg.received_messages.clone(), cfg.rate_limited.clone());
            let (peer_actor, _mailbox, _messenger) =
                Actor::<deterministic::Context, TestUpgrader>::new(context.child("actor"), cfg);

            // Greeting the actor will send upon connecting to the peer.
            let greeting = types::Signed::Keyed(types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch().as_millis() as u64,
                |namespace, message| sign(&signer, namespace, message),
            ));

            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Only channel 0 is registered. Any other channel value is
            // attacker-controlled and must not produce a metric label.
            let mut channels = create_channels(context.child("channels"));
            let quota =
                commonware_runtime::Quota::per_second(std::num::NonZeroU32::new(100).unwrap());
            let (_sender, _receiver) = channels.register(0, quota, context.child("channel"));

            // Simulate the attack: the discovery protocol requires a valid
            // greeting before Data messages are accepted, so we send one
            // first, then follow with a Data message on an unregistered
            // channel. Before the fix, this would create a persistent
            // "data_99999" time series in the metrics Family.
            let local_pk_clone = local_pk.clone();
            context.child("task").spawn(move |_ctx| async move {
                // Valid greeting so the actor accepts subsequent messages.
                let greeting_payload = types::Payload::<PublicKey>::Greeting(types::Info::sign(
                    signer.public_key(),
                    IP_NAMESPACE,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                    0,
                    |namespace, message| sign(&signer, namespace, message),
                ));
                local_sender
                    .send(greeting_payload.encode())
                    .await
                    .expect("send greeting failed");

                // Data on an arbitrary unregistered channel.
                let data = types::Payload::<PublicKey>::Data(Data {
                    channel: 99999,
                    message: IoBuf::from(b"attack"),
                });
                local_sender.send(data.encode()).await.expect("send failed");
            });

            // The actor should reject the message and return InvalidChannel.
            let result = peer_actor
                .run(
                    local_pk_clone.clone(),
                    keyed_suite(),
                    0,
                    greeting,
                    (remote_sender, remote_receiver),
                    tracker::Mailbox::new(tracker_mailbox),
                    channels,
                )
                .await;
            assert!(
                matches!(
                    result,
                    Err(Error::Connection(connection::Error::InvalidChannel))
                ),
                "Expected InvalidChannel error, got: {result:?}"
            );

            // The registered channel has a series at zero from connection start.
            let registered_metric = metrics::Message::new_data(&local_pk_clone, 0);
            let registered_count = received_messages.get(&registered_metric).map(|c| c.get());
            assert_eq!(registered_count, Some(0));

            // The attacker-controlled channel value must NOT have created a
            // metric series. If it did, repeated reconnections with fresh
            // channel values would cause unbounded memory growth.
            let attacker_metric = metrics::Message::new_data(&local_pk_clone, 99999);
            assert!(
                received_messages.get(&attacker_metric).is_none()
                    && rate_limited.get(&attacker_metric).is_none(),
                "metric was created for attacker-controlled channel, unbounded cardinality bug"
            );

            // The bounded "invalid" metric should have been incremented instead.
            let invalid_metric = metrics::Message::new_invalid(&local_pk_clone);
            let invalid_count = received_messages.get(&invalid_metric).map(|c| c.get());
            assert_eq!(invalid_count, Some(1));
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
                            |_| async move { vec![keyed_suite()].into() },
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
                    keyed_suite(),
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
            let mut cfg = default_peer_config(context.child("config"), remote_signer.clone(), 10);
            cfg.max_message_size = max_message_size;
            let (peer_actor, _mailbox, _messenger) =
                Actor::<deterministic::Context, TestUpgrader>::new(context.child("actor"), cfg);
            let greeting = types::Signed::Keyed(types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch_millis(),
                |namespace, message| sign(&signer, namespace, message),
            ));
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );
            let mut channels = create_channels(context.child("channels"));
            let (_sender, _receiver) =
                channels.register(0, Quota::per_second(NZU32!(100)), context.child("channel"));

            // After a valid greeting, send one byte more than the payload limit on a
            // registered channel.
            context.child("task").spawn(move |_| async move {
                let greeting = types::Payload::<PublicKey>::Greeting(types::Info::sign(
                    signer.public_key(),
                    IP_NAMESPACE,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                    0,
                    |namespace, message| sign(&signer, namespace, message),
                ));
                local_sender
                    .send(greeting.encode())
                    .await
                    .expect("send greeting failed");
                let data = types::Payload::<PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(vec![0u8; Widen::<usize>::widen(max_message_size) + 1]),
                });
                local_sender.send(data.encode()).await.expect("send failed");
            });

            let result = peer_actor
                .run(
                    local_pk,
                    keyed_suite(),
                    0,
                    greeting,
                    (remote_sender, remote_receiver),
                    tracker::Mailbox::new(tracker_mailbox),
                    channels,
                )
                .await;
            assert!(
                matches!(result, Err(Error::DecodeFailed(_))),
                "Expected DecodeFailed error, got: {result:?}"
            );
        });
    }

    /// Halves of a connection of [TestUpgrader] over mock channels.
    type Connection = (
        <TestUpgrader as StreamUpgrader>::Sender<mocks::Stream, mocks::Sink>,
        <TestUpgrader as StreamUpgrader>::Receiver<mocks::Stream, mocks::Sink>,
    );

    /// A running peer actor: its control mailbox and data relay, its shared named-suites map,
    /// the tracker's end of its tracker mailbox, and the task that runs its connection.
    type Running = (
        (Mailbox<PublicKey>, Relay<EncodedData>),
        types::KnownSuites<PublicKey, Suite>,
        mailbox::Receiver<tracker::Message<PublicKey, Suite>>,
        Handle<Result<(), Error<cups::Error, cups::Error>>>,
    );

    /// Connects a remote peer named `name` that holds `signer` (dialing under `dial_suite`) to
    /// the local holder of `local`, which accepts the remote under `listen_suite`. Returns the
    /// remote's halves of the connection and the local ones.
    async fn connect(
        context: &deterministic::Context,
        name: PublicKey,
        signer: PrivateKey,
        local: PrivateKey,
        dial_suite: Suite,
        listen_suite: Suite,
    ) -> (Connection, Connection) {
        let (remote_sink, local_stream) = mocks::Channel::init();
        let (local_sink, remote_stream) = mocks::Channel::init();
        let local_pk = local.public_key();
        let listener = context.child("listener").spawn(move |context| async move {
            handshake(local)
                .listen(
                    context,
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |_| async move { vec![listen_suite].into() },
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
                .map(|(_, _, sender, receiver)| (sender, receiver))
        });
        let remote = Sake::new(
            Identity::new(name).with(signer, sake::X25519),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );
        let remote = Timeout::new(
            Cups::<_, ChaCha20Poly1305>::new(remote),
            NZDuration!(Duration::from_secs(10)),
        );
        let remote = remote
            .dial(
                context.child("dialer"),
                STREAM_NAMESPACE,
                MAX_MESSAGE_SIZE,
                local_pk,
                dial_suite,
                None,
                remote_stream,
                remote_sink,
            )
            .await
            .map(|(_, sender, receiver)| (sender, receiver))
            .expect("dial failed");
        let local = listener
            .await
            .expect("listener task failed")
            .expect("listen failed");
        (remote, local)
    }

    /// Runs the peer actor of the holder of `local` on `connection` with the peer `peer`,
    /// authenticated under `suite`.
    fn start(
        context: &deterministic::Context,
        local: PrivateKey,
        peer: PublicKey,
        suite: Suite,
        connection: Connection,
    ) -> Running {
        let cfg = default_peer_config(context.child("config"), local.clone(), 10);
        let channels = create_channels(context.child("channels"));
        start_with(context, cfg, channels, &local, peer, suite, connection)
    }

    /// Runs the peer actor configured by `cfg` with `channels` for the holder of `local` on
    /// `connection` with the peer `peer`, authenticated under `suite`.
    fn start_with(
        context: &deterministic::Context,
        cfg: Config<TestUpgrader>,
        channels: Channels<PublicKey>,
        local: &PrivateKey,
        peer: PublicKey,
        suite: Suite,
        connection: Connection,
    ) -> Running {
        let ingress = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        let timestamp = context.current().epoch_millis();
        let greeting = suite.handshake().scheme().map_or_else(
            || {
                types::Signed::Keyed(types::Info::sign(
                    local.public_key(),
                    IP_NAMESPACE,
                    ingress,
                    timestamp,
                    |namespace, message| sign(local, namespace, message),
                ))
            },
            |scheme| {
                types::Signed::Named(types::NamedInfo::sign(
                    local.public_key(),
                    IP_NAMESPACE,
                    ingress,
                    timestamp,
                    scheme,
                    |namespace, message| sign(local, namespace, message),
                ))
            },
        );
        let known = cfg.info_verifier.known();
        let (actor, mailbox, relay) =
            Actor::<deterministic::Context, TestUpgrader>::new(context.child("peer"), cfg);
        let (tracker_mailbox, tracker_receiver) =
            mailbox::new(context.child("tracker_mailbox"), NZUsize!(1024));
        let handle = context.child("run").spawn(move |_| {
            actor.run(
                peer,
                suite,
                0,
                greeting,
                connection,
                tracker::Mailbox::new(tracker_mailbox),
                channels,
            )
        });
        ((mailbox, relay), known, tracker_receiver, handle)
    }

    /// Returns a legacy keyed record of the holder of `signer` under `name`, signed now.
    fn record(
        context: &deterministic::Context,
        name: PublicKey,
        signer: &PrivateKey,
    ) -> types::Info<PublicKey> {
        types::Info::sign(
            name,
            IP_NAMESPACE,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090),
            context.current().epoch_millis(),
            |namespace, message| sign(signer, namespace, message),
        )
    }

    /// Returns a named record of the holder of `signer` under `name` and `scheme`, signed now.
    fn named_record(
        context: &deterministic::Context,
        name: PublicKey,
        signer: &PrivateKey,
        scheme: u8,
    ) -> types::NamedInfo<PublicKey> {
        types::NamedInfo::sign(
            name,
            IP_NAMESPACE,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090),
            context.current().epoch_millis(),
            scheme,
            |namespace, message| sign(signer, namespace, message),
        )
    }

    /// Sends `payload` on the remote's half of a connection.
    async fn send(remote: &mut Connection, payload: types::Payload<PublicKey>) {
        remote.0.send(payload.encode()).await.expect("send failed");
    }

    /// Receives on the remote's half of a connection until `count` bit vectors have arrived.
    async fn bit_vecs(remote: &mut Connection, count: usize) {
        let cfg = types::PayloadConfig {
            max_bit_vec: 128,
            max_peers: 10,
            max_data_length: MAX_MESSAGE_SIZE as usize,
            max_signature_size: Ed25519Signature::SIZE,
            keyed: Some(Ed25519Signature::SIZE),
        };
        let mut received = 0;
        while received < count {
            let message = remote.1.recv().await.expect("receive failed");
            if let types::Payload::<PublicKey>::BitVec(_) =
                types::Payload::decode_cfg(message, &cfg).unwrap()
            {
                received += 1;
            }
        }
    }

    /// Records the actor hands the tracker: verified under the keys their names are, or each with
    /// the suite it verified under.
    #[derive(Debug)]
    enum Filed {
        Keyed(Vec<types::Info<PublicKey>>),
        Suited(Vec<(types::Signed<PublicKey>, Suite)>),
    }

    /// Returns the next records the actor hands the tracker.
    async fn filed(tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite>>) -> Filed {
        loop {
            match tracker.recv().await.unwrap() {
                tracker::Message::Keyed { peers } => return Filed::Keyed(peers),
                tracker::Message::Peers { peers } => return Filed::Suited(peers),
                _ => {}
            }
        }
    }

    /// Returns the next records the actor hands the tracker, which must each come with the suite
    /// it verified under.
    async fn tracked(
        tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite>>,
    ) -> Vec<(types::Signed<PublicKey>, Suite)> {
        match filed(tracker).await {
            Filed::Suited(peers) => peers,
            filed => panic!("expected records with their suites, got {filed:?}"),
        }
    }

    /// Returns the next records the actor hands the tracker, which must be verified under the
    /// keys that identify them.
    async fn keyed(
        tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite>>,
    ) -> Vec<types::Info<PublicKey>> {
        match filed(tracker).await {
            Filed::Keyed(peers) => peers,
            filed => panic!("expected records verified under their keys, got {filed:?}"),
        }
    }

    /// Checks that `tracked` holds named `info` alone, under `suite`.
    fn assert_tracked_named(
        tracked: &[(types::Signed<PublicKey>, Suite)],
        info: &types::NamedInfo<PublicKey>,
        suite: &Suite,
    ) {
        let [(types::Signed::Named(tracked), tracked_suite)] = tracked else {
            panic!("expected one named record, got {tracked:?}");
        };
        assert_eq!(tracked, info);
        assert_eq!(tracked_suite, suite);
    }

    /// Checks that `keyed` holds `info` alone.
    fn assert_keyed(keyed: &[types::Info<PublicKey>], info: &types::Info<PublicKey>) {
        let [keyed] = keyed else {
            panic!("expected one record, got {}", keyed.len());
        };
        assert_eq!(keyed.name, info.name);
        assert_eq!(keyed.timestamp, info.timestamp);
        assert_eq!(keyed.signature, info.signature);
    }

    /// Connects a remote peer named by its key to a peer actor and greets it. Returns the
    /// remote's halves of the connection and the running actor.
    async fn greeted(context: &deterministic::Context) -> (Connection, Running) {
        let local = PrivateKey::from_seed(2);
        let cfg = default_peer_config(context.child("config"), local.clone(), 10);
        let channels = create_channels(context.child("channels"));
        greeted_with(context, cfg, channels, local).await
    }

    /// Connects the holder of `PrivateKey::from_seed(1)`, named by its key, to the peer actor of
    /// the holder of `local`, configured by `cfg` with `channels`, and greets it. Returns the
    /// remote's halves of the connection and the running actor.
    async fn greeted_with(
        context: &deterministic::Context,
        cfg: Config<TestUpgrader>,
        channels: Channels<PublicKey>,
        local: PrivateKey,
    ) -> (Connection, Running) {
        let remote_signer = PrivateKey::from_seed(1);
        let remote_pk = remote_signer.public_key();
        let (mut remote, connection) = connect(
            context,
            remote_pk.clone(),
            remote_signer.clone(),
            local.clone(),
            keyed_suite(),
            keyed_suite(),
        )
        .await;
        let mut running = start_with(
            context,
            cfg,
            channels,
            &local,
            remote_pk.clone(),
            keyed_suite(),
            connection,
        );
        let greeting = record(context, remote_pk, &remote_signer);
        send(&mut remote, types::Payload::Greeting(greeting.clone())).await;
        assert_keyed(&keyed(&mut running.2).await, &greeting);
        (remote, running)
    }

    /// Tracks a peer set at `index` that registers each name of `set` under its suite.
    fn track(
        known: &types::KnownSuites<PublicKey, Suite>,
        index: u64,
        set: Vec<(PublicKey, Suite)>,
    ) {
        known
            .write()
            .insert(index, Arc::new(set.into_iter().collect()));
    }

    /// Returns a bit vector for the peer set at `index`, which names one peer.
    fn bit_vec(index: u64) -> types::BitVec {
        types::BitVec {
            index,
            bits: BitMap::zeroes(1),
        }
    }

    /// Only the greeting supplies the startup time sent with gossip requests.
    #[rstest]
    #[case::keyed(false)]
    #[case::named(true)]
    fn test_gossip_uses_the_start_time_from_the_greeting(#[case] named: bool) {
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            // Let the first request go out before the remote sends its greeting.
            let signer = PrivateKey::from_seed(1);
            let name = signer.public_key();
            let local = PrivateKey::from_seed(2);
            let suite = |key| {
                if named {
                    SakeCupsSuite::named(key, sake::X25519, 1, cups::Version::V1)
                } else {
                    keyed_suite()
                }
            };
            let (mut remote, connection) = connect(
                &context,
                name.clone(),
                signer.clone(),
                local.clone(),
                suite(local.public_key()),
                suite(name.clone()),
            )
            .await;
            let (_actor, _, mut tracker, _handle) = start(
                &context,
                local,
                name.clone(),
                suite(name.clone()),
                connection,
            );
            assert!(matches!(
                tracker.recv().await,
                Some(tracker::Message::Construct {
                    peer_start: None,
                    ..
                })
            ));

            // The remote's greeting and a later gossip record name the same key.
            context.sleep(Duration::from_secs(1)).await;
            let start = context.current().epoch_millis();
            let greeting = if named {
                types::Payload::NamedGreeting(named_record(&context, name.clone(), &signer, 1))
            } else {
                types::Payload::Greeting(record(&context, name.clone(), &signer))
            };
            send(&mut remote, greeting).await;
            let _ = filed(&mut tracker).await;
            context.sleep(Duration::from_secs(1)).await;
            let later = record(&context, name, &signer);
            send(&mut remote, types::Payload::Peers(vec![later.clone()])).await;
            assert_keyed(&keyed(&mut tracker).await, &later);

            // The next request must still carry the greeting time.
            let Some(tracker::Message::Construct { peer_start, .. }) = tracker.recv().await else {
                panic!("expected a gossip request");
            };
            assert_eq!(peer_start, Some(start));
        });
    }

    /// Checks that a named connection accepts a `NamedGreeting` signed by the connection suite's
    /// key with matching scheme, and rejects a wrong key, wrong scheme, or legacy `Greeting`.
    #[rstest]
    #[case::suite_key(true, 0, false)]
    #[case::name_key(false, 0, false)]
    #[case::wrong_scheme(true, 1, false)]
    #[case::legacy_greeting(false, 0, true)]
    fn test_greeting_is_verified_under_the_connection_suite(
        #[case] suite_key: bool,
        #[case] scheme: u8,
        #[case] legacy: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // The remote peer is named by a key it does not authenticate with.
            let name_signer = PrivateKey::from_seed(100);
            let key = PrivateKey::from_seed(1);
            let local = PrivateKey::from_seed(2);
            let name = name_signer.public_key();
            let suite = SakeCupsSuite::named(key.public_key(), sake::X25519, 0, cups::Version::V1);
            let dial_suite =
                SakeCupsSuite::named(local.public_key(), sake::X25519, 0, cups::Version::V1);
            let (mut remote, connection) = connect(
                &context,
                name.clone(),
                key.clone(),
                local.clone(),
                dial_suite,
                suite.clone(),
            )
            .await;
            let (_actor, _known, mut tracker, handle) =
                start(&context, local, name.clone(), suite.clone(), connection);

            let signer = if suite_key { key } else { name_signer };
            if legacy {
                let greeting = record(&context, name, &signer);
                send(&mut remote, types::Payload::Greeting(greeting)).await;
            } else {
                let greeting = named_record(&context, name, &signer, scheme);
                send(&mut remote, types::Payload::NamedGreeting(greeting.clone())).await;
                if suite_key && scheme == 0 {
                    assert_tracked_named(&tracked(&mut tracker).await, &greeting, &suite);
                    return;
                }
            }
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                "Expected InvalidSignature error, got: {result:?}"
            );
        });
    }

    /// Checks that a `Peers` message is verified under the key each record names, before any bit
    /// vector is sent and for a peer that no peer set names. A valid record reaches the tracker.
    /// An invalid one ends the connection.
    #[rstest]
    #[case::valid(true)]
    #[case::invalid(false)]
    fn test_peers_are_verified_under_their_names(#[case] valid: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut remote, (_actor, _known, mut tracker, handle)) = greeted(&context).await;

            // A record of a third peer, signed by its key or by another.
            let third = PrivateKey::from_seed(3);
            let signer = if valid {
                third.clone()
            } else {
                PrivateKey::from_seed(4)
            };
            let info = record(&context, third.public_key(), &signer);
            send(&mut remote, types::Payload::Peers(vec![info.clone()])).await;
            if valid {
                assert_keyed(&keyed(&mut tracker).await, &info);
                return;
            }
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                "Expected InvalidSignature error, got: {result:?}"
            );
        });
    }

    /// Checks `NamedPeers` verification against the suites of the set it answers: a valid record
    /// of a peer that set names reaches the tracker, a bad signature closes the connection, a
    /// record signed with the same key for the entry of another set closes it, and a record of a
    /// peer the set does not name closes it with the valid records of the same message.
    #[rstest]
    #[case::valid(10, 1, false)]
    #[case::invalid_sig(11, 1, false)]
    #[case::wrong_entry(10, 2, false)]
    #[case::uncovered(10, 1, true)]
    fn test_named_peers_checked_against_tracked_suites(
        #[case] signer: u64,
        #[case] scheme: u8,
        #[case] include_uncovered: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut remote, (_actor, known, mut tracker, handle)) = greeted(&context).await;

            // Sets 1 and 2 register the peer under key 10, with scheme 1 and 2.
            let name = PrivateKey::from_seed(100).public_key();
            let key_a = PrivateKey::from_seed(10);
            let suite = |scheme| {
                SakeCupsSuite::named(key_a.public_key(), sake::X25519, scheme, cups::Version::V1)
            };
            let suite_a = suite(1);
            track(&known, 1, vec![(name.clone(), suite_a.clone())]);
            track(&known, 2, vec![(name.clone(), suite(2))]);

            // Send a message for set 1.
            let signer = PrivateKey::from_seed(signer);
            let info = named_record(&context, name, &signer, scheme);
            let mut batch = vec![info.clone()];
            if include_uncovered {
                // Set 1 does not name this peer, so it covers no record of it.
                let stranger = PrivateKey::from_seed(3);
                batch.push(named_record(&context, stranger.public_key(), &stranger, 1));
            }
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    index: 1,
                    named: batch,
                }),
            )
            .await;

            // Only a message whose every record set 1 covers is filed.
            let valid = signer.public_key() == key_a.public_key() && scheme == 1;
            if valid && !include_uncovered {
                assert_tracked_named(&tracked(&mut tracker).await, &info, &suite_a);
                return;
            }
            let result = handle.await.unwrap();
            if include_uncovered {
                assert!(
                    matches!(result, Err(Error::Types(types::Error::Uncovered))),
                    "Expected Uncovered error, got: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                    "Expected InvalidSignature error, got: {result:?}"
                );
            }
        });
    }

    /// Checks that a `NamedPeers` message for a set this node does not track is skipped as a
    /// whole without closing the connection, and that a later message for a tracked set is filed.
    #[test]
    fn test_named_peers_for_untracked_sets_are_ignored() {
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            let (mut remote, (_actor, known, mut tracker, _handle)) = greeted(&context).await;

            let name = PrivateKey::from_seed(100).public_key();
            let key = PrivateKey::from_seed(10);
            let suite = SakeCupsSuite::named(key.public_key(), sake::X25519, 2, cups::Version::V1);
            track(&known, 2, vec![(name.clone(), suite.clone())]);

            // A message for set 1, which this node does not track, files nothing. Records in it
            // that would fail every check do not close the connection.
            let info = named_record(&context, name.clone(), &key, 2);
            let mut forged = info.clone();
            forged.timestamp += 1;
            let stranger = PrivateKey::from_seed(3);
            let uncovered = named_record(&context, stranger.public_key(), &stranger, 2);
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    index: 1,
                    named: vec![forged, uncovered],
                }),
            )
            .await;

            // The valid record in a message for tracked set 2 is the first one filed.
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    index: 2,
                    named: vec![info.clone()],
                }),
            )
            .await;
            assert_tracked_named(&tracked(&mut tracker).await, &info, &suite);
        });
    }

    /// Checks that a `NamedPeers` message for a tracked set that names only this node is
    /// checked. A record of a peer that set does not name closes the connection.
    #[test]
    fn test_named_peers_for_a_set_naming_only_this_node_are_checked() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut remote, (_actor, known, _tracker, handle)) = greeted(&context).await;

            // Set 1 names only this node.
            let local = PrivateKey::from_seed(2).public_key();
            let suite = SakeCupsSuite::named(local.clone(), sake::X25519, 1, cups::Version::V1);
            track(&known, 1, vec![(local, suite)]);

            // The remote sends a validly signed record of a stranger for set 1.
            let stranger = PrivateKey::from_seed(3);
            let record = named_record(&context, stranger.public_key(), &stranger, 1);
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    index: 1,
                    named: vec![record],
                }),
            )
            .await;

            // The set does not cover the record, so the connection closes.
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Err(Error::Types(types::Error::Uncovered))),
                "Expected Uncovered error, got: {result:?}"
            );
        });
    }

    /// Checks that a `BitVec` message over quota is dropped without delaying the data behind it.
    #[test]
    fn test_bit_vec_over_quota_is_dropped() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let local = PrivateKey::from_seed(2);
            let cfg = default_peer_config(context.child("config"), local.clone(), 10);
            let received = cfg.received_messages.clone();
            let rate_limited = cfg.rate_limited.clone();
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut receiver) =
                channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));
            let (mut remote, (_actor, _known, mut tracker, _handle)) =
                greeted_with(&context, cfg, channels, local).await;

            // The burst of two admits the first two messages, so the third is over quota.
            for _ in 0..3 {
                send(&mut remote, types::Payload::BitVec(bit_vec(0))).await;
            }
            let data = Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            };
            send(&mut remote, types::Payload::Data(data)).await;

            // The data does not wait 15 seconds for the next cell.
            select! {
                result = receiver.recv() => {
                    result.unwrap();
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("the data was not delivered at once");
                },
            }

            // Only the two admitted messages reach the tracker.
            let mut bit_vecs = 0;
            while let Ok(message) = tracker.try_recv() {
                if matches!(message, tracker::Message::BitVec { .. }) {
                    bit_vecs += 1;
                }
            }
            assert_eq!(bit_vecs, 2);
            let label = metrics::Message::new_bit_vec(&PrivateKey::from_seed(1).public_key());
            assert_eq!(received.get(&label).map(|c| c.get()), Some(3));
            assert_eq!(rate_limited.get(&label).map(|c| c.get()), Some(1));
        });
    }

    /// Checks that the receiver admits bit vectors at 0, 12 and 16 seconds and drops the one at 24
    /// seconds. The quota allows a burst of two and refills one cell every 15 seconds.
    #[test]
    fn test_bit_vec_quota_admits_a_burst_of_two() {
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            let local = PrivateKey::from_seed(2);
            let cfg = default_peer_config(context.child("config"), local.clone(), 10);
            let received = cfg.received_messages.clone();
            let rate_limited = cfg.rate_limited.clone();
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut receiver) =
                channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));
            let (mut remote, (_actor, _known, mut tracker, _handle)) =
                greeted_with(&context, cfg, channels, local).await;

            // Half the gossip frequency of 30 seconds is 15 seconds.
            send(&mut remote, types::Payload::BitVec(bit_vec(0))).await;
            context.sleep(Duration::from_secs(12)).await;
            send(&mut remote, types::Payload::BitVec(bit_vec(1))).await;
            context.sleep(Duration::from_secs(4)).await;
            send(&mut remote, types::Payload::BitVec(bit_vec(2))).await;
            context.sleep(Duration::from_secs(8)).await;
            send(&mut remote, types::Payload::BitVec(bit_vec(3))).await;
            let data = Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            };
            send(&mut remote, types::Payload::Data(data)).await;
            receiver.recv().await.unwrap();

            // Only the first three messages reach the tracker.
            let mut indices = Vec::new();
            while let Ok(message) = tracker.try_recv() {
                if let tracker::Message::BitVec { bit_vec, .. } = message {
                    indices.push(bit_vec.index);
                }
            }
            assert_eq!(indices, [0, 1, 2]);
            let label = metrics::Message::new_bit_vec(&PrivateKey::from_seed(1).public_key());
            assert_eq!(received.get(&label).map(|c| c.get()), Some(4));
            assert_eq!(rate_limited.get(&label).map(|c| c.get()), Some(1));
        });
    }

    /// Checks that `Peers` and `NamedPeers` messages share one quota and are counted under their
    /// own labels, and that a message over quota is dropped before its records are verified.
    #[rstest]
    #[case::peers_first(false)]
    #[case::named_peers_first(true)]
    fn test_peers_over_quota_are_dropped(#[case] named_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let local = PrivateKey::from_seed(2);
            let cfg = default_peer_config(context.child("config"), local.clone(), 10);
            let received = cfg.received_messages.clone();
            let rate_limited = cfg.rate_limited.clone();
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut receiver) =
                channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));
            let (mut remote, (_actor, known, mut tracker, _handle)) =
                greeted_with(&context, cfg, channels, local).await;

            // Set 0 is not tracked. Set 1 registers a legacy suite, so a `NamedPeers` message for
            // set 1 closes the connection if it is verified.
            let third = PrivateKey::from_seed(3);
            track(&known, 1, vec![(third.public_key(), keyed_suite())]);
            let named_peers = |index| {
                types::Payload::NamedPeers(types::NamedPeers {
                    index,
                    named: Vec::new(),
                })
            };

            // The burst of two admits the first two messages in both orders. The record of the
            // `Peers` message reaches the tracker.
            let info = record(&context, third.public_key(), &third);
            let mut first = [types::Payload::Peers(vec![info.clone()]), named_peers(0)];
            if named_first {
                first.reverse();
            }
            for payload in first {
                send(&mut remote, payload).await;
            }

            // Two `NamedPeers` messages for set 1 and a `Peers` message with a bad signature are
            // over quota. Each of them closes the connection if it is verified.
            for _ in 0..2 {
                send(&mut remote, named_peers(1)).await;
            }
            let forged = record(&context, third.public_key(), &PrivateKey::from_seed(4));
            send(&mut remote, types::Payload::Peers(vec![forged])).await;
            let data = Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            };
            send(&mut remote, types::Payload::Data(data)).await;

            // The connection stays open and the data does not wait 15 seconds for the next cell.
            select! {
                result = receiver.recv() => {
                    result.unwrap();
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("the data was not delivered at once");
                },
            }

            // Only the record of the admitted `Peers` message reaches the tracker.
            assert_keyed(&keyed(&mut tracker).await, &info);
            while let Ok(message) = tracker.try_recv() {
                assert!(
                    !matches!(
                        message,
                        tracker::Message::Keyed { .. } | tracker::Message::Peers { .. }
                    ),
                    "unexpected records: {message:?}"
                );
            }
            let remote_pk = PrivateKey::from_seed(1).public_key();
            let label = metrics::Message::new_peers(&remote_pk);
            assert_eq!(received.get(&label).map(|c| c.get()), Some(2));
            assert_eq!(rate_limited.get(&label).map(|c| c.get()), Some(1));
            let label = metrics::Message::new_named_peers(&remote_pk);
            assert_eq!(received.get(&label).map(|c| c.get()), Some(3));
            assert_eq!(rate_limited.get(&label).map(|c| c.get()), Some(2));
        });
    }

    /// Checks how the receiver counts a malformed `NamedPeers` frame. Within quota, the receiver
    /// counts it as invalid and closes the connection. Over quota, it counts the frame as received
    /// and rate limited and drops it without decoding the body.
    #[rstest]
    #[case::within_quota(false)]
    #[case::over_quota(true)]
    fn test_malformed_named_peers(#[case] over_quota: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let local = PrivateKey::from_seed(2);
            let cfg = default_peer_config(context.child("config"), local.clone(), 10);
            let received = cfg.received_messages.clone();
            let rate_limited = cfg.rate_limited.clone();
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut receiver) =
                channels.register(0, Quota::per_second(NZU32!(1)), context.child("channel"));
            let (mut remote, (_actor, _known, _tracker, handle)) =
                greeted_with(&context, cfg, channels, local).await;

            // Set 0 is not tracked, so a valid message for it is skipped. The burst of two admits
            // two valid messages.
            let named_peers = types::Payload::NamedPeers(types::NamedPeers {
                index: 0,
                named: Vec::new(),
            });
            let admitted = if over_quota { 2 } else { 0 };
            for _ in 0..admitted {
                send(&mut remote, named_peers.clone()).await;
            }

            // The tag of the frame is valid and its body is missing.
            let malformed = named_peers.encode().slice(..1);
            remote.0.send(malformed).await.expect("send failed");
            let remote_pk = PrivateKey::from_seed(1).public_key();
            let label = metrics::Message::new_named_peers(&remote_pk);
            let invalid = metrics::Message::new_invalid(&remote_pk);
            if !over_quota {
                let result = handle.await.unwrap();
                assert!(
                    matches!(result, Err(Error::DecodeFailed(_))),
                    "Expected DecodeFailed error, got: {result:?}"
                );
                assert_eq!(received.get(&label).map(|c| c.get()), Some(0));
                assert_eq!(received.get(&invalid).map(|c| c.get()), Some(1));
                return;
            }

            // The connection stays open and delivers the data behind the frame.
            let data = Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            };
            send(&mut remote, types::Payload::Data(data)).await;
            select! {
                result = receiver.recv() => {
                    result.unwrap();
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("the data was not delivered at once");
                },
            }
            assert_eq!(received.get(&label).map(|c| c.get()), Some(3));
            assert_eq!(rate_limited.get(&label).map(|c| c.get()), Some(1));
            assert_eq!(received.get(&invalid).map(|c| c.get()), Some(0));
        });
    }

    /// Checks that a reply is accepted although the bit vector of another set was encoded before
    /// it arrived. The second set does not name the peer of the record, as when one validator
    /// replaces another between two peer sets.
    #[test]
    fn test_reply_after_the_next_bit_vec_is_accepted() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut remote, ((mailbox, _relay), _known, mut tracker, handle)) =
                greeted(&context).await;

            let leaving = PrivateKey::from_seed(10);
            mailbox.bit_vec(bit_vec(0));
            mailbox.bit_vec(bit_vec(1));
            bit_vecs(&mut remote, 2).await;

            // The remote answers the first with a valid record of the peer only that set names.
            let info = record(&context, leaving.public_key(), &leaving);
            send(&mut remote, types::Payload::Peers(vec![info.clone()])).await;
            select! {
                peers = keyed(&mut tracker) => {
                    assert_keyed(&peers, &info);
                },
                result = handle => {
                    panic!("the connection closed on an honest reply: {result:?}");
                },
            }
        });
    }

    #[rstest]
    #[case::kill(true)]
    #[case::disconnect(false)]
    fn test_tracker_closes_during_gossip_poll(#[case] kill: bool) {
        // Run the tracker between the initial termination check and the gossip read.
        struct Closing {
            mailbox: Option<Mailbox<PublicKey>>,
            gossip: mailbox::UnreliableReceiver<Message<PublicKey>>,
            kill: bool,
        }

        impl connection::Control for Closing {
            async fn recv(&mut self) -> Option<Frame> {
                let mailbox = self.mailbox.take().unwrap();
                if self.kill {
                    mailbox.kill();
                } else {
                    drop(mailbox);
                }
                assert!(self.gossip.recv().await.is_none());
                None
            }

            fn try_recv(&mut self) -> Option<Frame> {
                unreachable!()
            }
        }

        deterministic::Runner::default().start(|context| async move {
            // Leave the data queues open so their closure cannot end the connection.
            let (mailbox, receiver) = Mailbox::new(context.child("mailbox"), NZUsize!(1));
            let (_relay, data) = Relay::new(context.child("relay"), NZUsize!(1));
            let sent: CounterFamily<metrics::Message<PublicKey>> =
                context.family("sent", "Messages submitted to the stream");
            let control = Closing {
                mailbox: Some(mailbox),
                gossip: receiver.replies,
                kill,
            };
            let mut outbox = Outbox::new(
                PrivateKey::from_seed(1).public_key(),
                receiver.kill,
                control,
                data,
                std::iter::empty(),
                &sent,
                1,
            );

            // Both paths close gossip. Only the explicit request should report a kill.
            let result = outbox.ready().await;
            if kill {
                assert!(
                    matches!(result, Err(connection::Error::Killed(_))),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(connection::Error::Disconnected)),
                    "{result:?}"
                );
            }
        });
    }

    #[rstest]
    #[case::idle(false)]
    #[case::filling(true)]
    fn test_kill_precedes_queued_gossip(#[case] filling: bool) {
        deterministic::Runner::default().start(|context| async move {
            // Leave one free slot so consuming gossip first would fill the batch.
            let peer = PrivateKey::from_seed(1).public_key();
            let (mailbox, receiver) =
                Mailbox::<PublicKey>::new(context.child("mailbox"), NZUsize!(1));
            let (_relay, data) = Relay::new(context.child("relay"), NZUsize!(1));
            let sent: CounterFamily<metrics::Message<PublicKey>> =
                context.family("sent", "Messages submitted to the stream");
            let gossip = Gossip {
                receiver: receiver.replies,
                bit_vec: Counter::default(),
                peers: Counter::default(),
                named_peers: Counter::default(),
            };
            let size = if filling { 2 } else { 1 };
            let mut outbox = Outbox::new(
                peer,
                receiver.kill,
                gossip,
                data,
                std::iter::empty(),
                &sent,
                size,
            );
            if filling {
                mailbox.bit_vec(bit_vec(0));
                outbox.ready().await.unwrap();
            }

            // Kill and gossip are both ready on the next probe.
            mailbox.bit_vec(bit_vec(0));
            mailbox.bit_vec(bit_vec(1));
            mailbox.kill();
            let result = if filling {
                outbox.fill()
            } else {
                outbox.ready().await
            };
            assert!(
                matches!(result, Err(connection::Error::Killed(_))),
                "{result:?}"
            );
        });
    }

    #[rstest]
    #[case::before_greeting(0, 0)]
    #[case::during_greeting(1, 0)]
    #[case::during_send_many(2, 0)]
    #[case::during_send_many_with_gossip_overflow(2, 20)]
    fn test_kill_aborts_stalled_sender(
        #[case] batches_before_kill: usize,
        #[case] gossip_before_kill: usize,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let local = PrivateKey::from_seed(1);
            let remote = PrivateKey::from_seed(2);
            let remote_pk = remote.public_key();
            let mut cfg = default_peer_config(context.child("config"), local.clone(), 10);

            // The overflow case fills the gossip mailbox while the write is pending.
            cfg.mailbox_size = NZUsize!(16);
            cfg.send_batch_size = NZUsize!(2);
            let sent_messages = cfg.sent_messages.clone();
            let peer_context = context.child("peer");
            let (actor, mailbox, relay) = Actor::new(peer_context.child("actor"), cfg);
            let (tracker_tx, _tracker_rx) = mailbox::new::<tracker::Message<PublicKey, Suite>>(
                context.child("tracker_mailbox"),
                NZUsize!(10),
            );
            let tracker = tracker::Mailbox::new(tracker_tx);
            let mut channels = create_channels(context.child("channels"));
            let (_sender, mut app_rx) =
                channels.register(0, Quota::per_second(NZU32!(100)), context.child("channel"));

            let (sender, mut batches, release) = GatedSender::new();
            let completed = sender.completed.clone();
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let local_greeting = types::Signed::Keyed(record(&context, local.public_key(), &local));
            let handle = peer_context.spawn({
                let remote_pk = remote_pk.clone();
                move |_| {
                    actor.run(
                        remote_pk,
                        keyed_suite(),
                        0,
                        local_greeting,
                        (sender, ChannelReceiver(inbound_rx)),
                        tracker,
                        channels,
                    )
                }
            });

            // With no await before Kill, the peer sees it on its first poll.
            if batches_before_kill > 0 {
                assert_eq!(batches.recv().await.unwrap().len(), 1);
            }
            if batches_before_kill == 2 {
                release.send(()).unwrap();

                // Check that inbound traffic still reaches the application.
                let remote_greeting = record(&context, remote_pk.clone(), &remote);
                inbound_tx
                    .send(types::Payload::Greeting(remote_greeting).encode().into())
                    .unwrap();
                let data = types::Payload::<PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"before-kill".as_slice()),
                });
                inbound_tx.send(data.encode().into()).unwrap();
                let (from, payload) = app_rx.recv().await.unwrap();
                assert_eq!(from, remote_pk);
                assert_eq!(payload.as_ref(), b"before-kill");

                assert!(
                    relay
                        .send(
                            EncodedData::new(0, IoBuf::from(b"outbound".as_slice()).into()),
                            false
                        )
                        .accepted()
                );
                assert_eq!(batches.recv().await.unwrap().len(), 1);
            }

            // A kill must interrupt the write even when the gossip mailbox is full.
            for _ in 0..gossip_before_kill {
                mailbox.bit_vec(bit_vec(0));
            }
            mailbox.kill();
            if batches_before_kill == 0 {
                release.send(()).unwrap();
            }
            let result = handle.await.expect("peer task failed");
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "expected Killed error, got: {result:?}"
            );

            // A greeting skipped by Kill must never reach the stream or count as sent.
            assert_eq!(batches.recv().await, None);
            assert_eq!(completed.get(), u64::from(batches_before_kill == 2));
            let greeting = metrics::Message::new_greeting(&remote_pk);
            assert_eq!(
                sent_messages.get(&greeting).unwrap().get(),
                u64::from(batches_before_kill > 0)
            );
            if gossip_before_kill > 0 {
                // Queued gossip never reached the stream.
                let bv_metric = metrics::Message::new_bit_vec(&remote_pk);
                let sent_bvs = sent_messages.get(&bv_metric).map_or(0, |c| c.get());
                assert_eq!(
                    sent_bvs, 0,
                    "expected zero bit_vecs counted when killed before submitting the next batch"
                );
            }
            assert!(
                context.current() < start + Duration::from_secs(1),
                "killed peer took too long to terminate"
            );
            reschedule().await;
            assert!(
                inbound_tx.is_closed(),
                "the receive task still owns the input after the sender exited"
            );
        });
    }

    #[rstest]
    #[case::single(1)]
    #[case::batched(3)]
    fn test_trickle_control_replies_do_not_starve_data_or_timer(#[case] batch_size: usize) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let local = PrivateKey::from_seed(10);
            let remote = PrivateKey::from_seed(11);
            let remote_pk = remote.public_key();
            let mut cfg = default_peer_config(context.child("config"), local.clone(), 10);
            cfg.mailbox_size = NZUsize!(2);
            cfg.send_batch_size = NZUsize!(batch_size);
            cfg.gossip_bit_vec_frequency = Duration::from_millis(50);
            let sent = cfg.sent_messages.clone();
            let peer_context = context.child("peer");
            let (actor, mailbox, relay) = Actor::new(peer_context.child("actor"), cfg);
            let (tracker_tx, mut tracker_rx) = mailbox::new::<tracker::Message<PublicKey, Suite>>(
                context.child("tracker_mailbox"),
                NZUsize!(10),
            );
            let tracker = tracker::Mailbox::new(tracker_tx);
            let mut channels = create_channels(context.child("channels"));
            let _ = channels.register(0, Quota::per_second(NZU32!(100)), context.child("ch"));

            let (sender, mut started_rx, release_tx) = GatedSender::new();
            let (_inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let local_greeting = types::Signed::Keyed(record(&context, local.public_key(), &local));
            let handle = peer_context.spawn({
                let remote_pk = remote_pk.clone();
                move |_| {
                    actor.run(
                        remote_pk,
                        keyed_suite(),
                        0,
                        local_greeting,
                        (sender, ChannelReceiver(inbound_rx)),
                        tracker,
                        channels,
                    )
                }
            });

            // Hold the greeting long enough for the sender to observe a full mailbox.
            assert_eq!(started_rx.recv().await.unwrap().len(), 1);
            mailbox.bit_vec(bit_vec(0));
            mailbox.bit_vec(bit_vec(1));
            context.sleep(Duration::from_millis(10)).await;

            // A third reply must overflow even if a single write could fit all three.
            mailbox.bit_vec(bit_vec(2));
            let message = IoBuf::from(b"app-data".as_slice());
            assert!(
                relay
                    .send(EncodedData::new(0, message.clone().into()), true)
                    .accepted()
            );

            // The first two replies precede application data across any batch boundary.
            let reply =
                |index| IoBuf::from(types::Payload::<PublicKey>::BitVec(bit_vec(index)).encode());
            let app = IoBuf::from(
                types::Payload::<PublicKey>::Data(Data {
                    channel: 0,
                    message,
                })
                .encode(),
            );
            let expected = [reply(0), reply(1), app];
            for batch in expected.chunks(batch_size) {
                release_tx.send(()).unwrap();
                assert_eq!(started_rx.recv().await.unwrap(), batch);
            }
            let label = metrics::Message::new_bit_vec(&remote_pk);
            assert_eq!(sent.get(&label).unwrap().get(), 2);
            assert!(matches!(
                tracker_rx.recv().await,
                Some(tracker::Message::Construct { ref name, id: 0, .. }) if name == &remote_pk
            ));

            // Let the timer expire during a write. It must run before the next queued reply
            // can block the sender again.
            mailbox.bit_vec(bit_vec(3));
            context.sleep(Duration::from_millis(60)).await;
            assert_eq!(sent.get(&label).unwrap().get(), 2);
            release_tx.send(()).unwrap();
            assert_eq!(started_rx.recv().await.unwrap(), vec![reply(3)]);
            assert_eq!(sent.get(&label).unwrap().get(), 3);
            assert!(matches!(
                tracker_rx.recv().await,
                Some(tracker::Message::Construct { ref name, id: 0, .. }) if name == &remote_pk
            ));

            mailbox.kill();
            assert!(matches!(
                handle.await.unwrap(),
                Err(Error::Connection(connection::Error::Killed(_)))
            ));
        });
    }
}
