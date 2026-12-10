use super::{Config, Error, Mailbox, Message};
use crate::authenticated::{
    Suite,
    channels::Channels,
    connection::{self, Inbox, Outbox},
    data::EncodedData,
    discovery::{
        Upgrader,
        actors::tracker,
        metrics,
        types::{self, InfoVerifier},
    },
    relay::{Receivers, Relay},
    throttle::Throttle,
};
use commonware_actor::mailbox;
use commonware_codec::{Decode, EncodeSize, Write};
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, IoBufs, Metrics, Quota, RateLimiter, Spawner,
    iobuf::EncodeExt,
    telemetry::metrics::{CounterFamily, raw::Counter},
};
use commonware_stream::{Receiver, Sender};
use commonware_utils::{Array, Widen, channel::oneshot, time::SYSTEM_TIME_PRECISION};
use rand_core::CryptoRng;
use std::{future::Future, time::Duration};
use tracing::debug;

/// Gossip channel and its send counters for one connection.
struct Gossip<N: Array, G> {
    receiver: mailbox::UnreliableReceiver<Message<N, G>>,
    bit_vec: Counter,
    peers: Counter,
    named_peers: Counter,
}

impl<N: Array, G: Write + EncodeSize + Send + 'static> connection::Control for Gossip<N, G> {
    type Message = Message<N, G>;

    fn recv(&mut self) -> impl Future<Output = Option<Message<N, G>>> + Send {
        self.receiver.recv()
    }

    fn try_recv(&mut self) -> Option<Message<N, G>> {
        self.receiver.try_recv().ok()
    }

    fn encode(&self, msg: Message<N, G>) -> IoBufs {
        let (counter, payload) = match msg {
            Message::BitVec(bit_vec) => (&self.bit_vec, types::Payload::BitVec(bit_vec)),
            Message::Peers(peers) => (&self.peers, types::Payload::Peers(peers)),
            Message::NamedPeers(peers) => (&self.named_peers, types::Payload::NamedPeers(peers)),
        };
        counter.inc();
        payload.encode_iobufs()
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

    control: mailbox::UnreliableReceiver<Message<U::Name, U::Signature>>,
    killed: oneshot::Receiver<()>,
    receivers: Receivers<EncodedData>,

    sent_messages: CounterFamily<metrics::Message<U::Name>>,
    received_messages: CounterFamily<metrics::Message<U::Name>>,
    rate_limited: CounterFamily<metrics::Message<U::Name>>,
    limiters: connection::Limiters<E, U::Name>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, U: Upgrader> Actor<E, U>
where
    U::Suite: Suite,
{
    #[allow(clippy::type_complexity)]
    pub fn new(
        context: E,
        cfg: Config<E, U>,
    ) -> (Self, Mailbox<U::Name, U::Signature>, Relay<EncodedData>) {
        let (control_sender, control_receiver, killed) =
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

    /// Runs the connection with `peer` that reservation `id` holds, authenticated under `suite`.
    /// Gossip requests carry `id` so the tracker answers on this connection.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S: Sender, R: Receiver>(
        mut self,
        peer: U::Name,
        suite: U::Suite,
        id: u64,
        greeting: types::Signed<U::Name, U::Signature>,
        (mut conn_sender, mut conn_receiver): (S, R),
        tracker: tracker::Mailbox<U::Name, U::Suite, U::Signature>,
        channels: Channels<U::Name>,
    ) -> Result<(), Error<S::Error, R::Error>> {
        // Abort before spawning I/O handlers if the peer was already killed or disconnected.
        connection::check_killed(&peer, &mut self.killed)?;

        // Create per-connection counters and attach to shared inbound rate limiters
        let sent_messages = &self.sent_messages;
        let (received, rate_limited) = (&self.received_messages, &self.rate_limited);
        let sent_greeting =
            sent_messages.get_or_create_owned(&metrics::Message::new_greeting(&peer));
        let gossip = Gossip {
            receiver: self.control,
            bit_vec: sent_messages.get_or_create_owned(&metrics::Message::new_bit_vec(&peer)),
            peers: sent_messages.get_or_create_owned(&metrics::Message::new_peers(&peer)),
            named_peers: sent_messages
                .get_or_create_owned(&metrics::Message::new_named_peers(&peer)),
        };
        let inbox = Inbox::new(
            peer.clone(),
            channels,
            &self.limiters,
            received,
            rate_limited,
        );
        let received_greeting =
            received.get_or_create_owned(&metrics::Message::new_greeting(&peer));
        let mut outbox = Outbox::new(
            &peer,
            gossip,
            self.receivers,
            inbox.channels(),
            sent_messages,
            self.send_batch_size,
        );

        // Use half the gossip frequency for rate limiting to allow for timing
        // jitter at message boundaries.
        let half = (self.gossip_bit_vec_frequency / 2).max(SYSTEM_TIME_PRECISION);
        let rate = Quota::with_period(half).unwrap();
        let limiter =
            RateLimiter::direct_with_clock(rate, self.context.child("bit_vec_rate_limiter"));
        let label = metrics::Message::new_bit_vec(&peer);
        let bit_vec_throttle = Throttle::new(limiter, received, rate_limited, &label);
        let limiter =
            RateLimiter::direct_with_clock(rate, self.context.child("peers_rate_limiter"));
        let label = metrics::Message::new_peers(&peer);
        let peers_throttle = Throttle::new(limiter, received, rate_limited, &label);
        let received_named_peers =
            received.get_or_create_owned(&metrics::Message::new_named_peers(&peer));

        // Send/Receive messages from the peer
        let send_handler = self.context.child("sender").spawn({
            let peer = peer.clone();
            let tracker = tracker.clone();
            move |context| async move {
                // Send the greeting before queued messages while the receiver runs concurrently.
                sent_greeting.inc();
                let greeting = match greeting {
                    types::Signed::Keyed(info) => types::Payload::Greeting(info).encode_iobufs(),
                    types::Signed::Named(info) => {
                        types::Payload::<U::Name, U::Signature>::NamedGreeting(info).encode_iobufs()
                    }
                };
                conn_sender
                    .send(greeting)
                    .await
                    .map_err(Error::SendFailed)?;

                // Set the initial deadline to now to start gossiping immediately
                let mut deadline = context.current();

                // Enter into the main loop
                select_loop! {
                    context,
                    on_stopped => {},
                    _ = context.sleep_until(deadline) => {
                        // Get latest bitset from tracker (also used as ping)
                        tracker.construct(peer.clone(), id);

                        // Reset ticker
                        deadline = context.current() + self.gossip_bit_vec_frequency;
                    },
                    // Await any outbound message (control, high, or low), then
                    // drain already-queued messages into one `send_many` call.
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
            }
        });
        let receive_handler = self.context.child("receiver").spawn({
            let peer = peer.clone();
            move |context| async move {
                let cfg = types::PayloadConfig {
                    max_bit_vec: self.max_bit_vec,
                    max_peers: self.max_peers,
                    max_data_length: self.max_message_size,
                    max_signature_size: self.info_verifier.max_signature_size(),
                    keyed: self.info_verifier.keyed_signature_cfg(),
                };
                let mut greeting_received = false;
                let mut first_bit_vec_received = false;
                let mut first_peers_received = false;
                loop {
                    // Receive and decode a message from the peer.
                    let msg = conn_receiver.recv().await.map_err(Error::ReceiveFailed)?;
                    let msg = match types::Payload::decode_cfg(msg, &cfg) {
                        Ok(msg) => msg,
                        Err(err) => {
                            debug!(?err, ?peer, "failed to decode message");
                            inbox.invalid();
                            return Err(Error::DecodeFailed(err));
                        }
                    };

                    // Handle greeting messages first (they `continue` the loop).
                    match msg {
                        types::Payload::Greeting(info) => {
                            received_greeting.inc();
                            if greeting_received {
                                debug!(?peer, "received duplicate greeting");
                                return Err(Error::DuplicateGreeting);
                            }
                            greeting_received = true;

                            if info.public_key != peer {
                                debug!(?peer, greeting_pk = ?info.public_key, "greeting public key mismatch");
                                return Err(Error::GreetingMismatch);
                            }
                            self.info_verifier
                                .validate_keyed_greeting(&context, &info, &suite)
                                .map_err(Error::Types)?;

                            tracker.peers(vec![(types::Signed::Keyed(info), suite.clone())]);
                            continue;
                        }
                        types::Payload::NamedGreeting(info) => {
                            received_greeting.inc();
                            if greeting_received {
                                debug!(?peer, "received duplicate greeting");
                                return Err(Error::DuplicateGreeting);
                            }
                            greeting_received = true;

                            if info.public_key != peer {
                                debug!(?peer, greeting_pk = ?info.public_key, "greeting public key mismatch");
                                return Err(Error::GreetingMismatch);
                            }
                            let suites = self
                                .info_verifier
                                .validate_named_greeting(&context, &info, &suite)
                                .map_err(Error::Types)?;

                            tracker.peers(
                                suites
                                    .into_iter()
                                    .map(|suite| (types::Signed::Named(info.clone()), suite))
                                    .collect(),
                            );
                            continue;
                        }
                        _ if !greeting_received => {
                            debug!(?peer, "expected greeting as first message");
                            return Err(Error::MissingGreeting);
                        }
                        // We skip rate limiting for the first BitVec and first Peers or NamedPeers
                        // message because they are expected immediately after the greeting exchange
                        // (we send BitVec right after our greeting, and they may respond with Peers
                        // or NamedPeers).
                        types::Payload::Data(data) => inbox.deliver(data).await?,
                        types::Payload::BitVec(bit_vec) => {
                            // Rate limit every BitVec message after the first
                            bit_vec_throttle.receive(first_bit_vec_received).await;
                            first_bit_vec_received = true;

                            // Gather useful peers
                            tracker.bit_vec(peer.clone(), id, bit_vec);
                        }
                        types::Payload::Peers(peers) => {
                            // Rate limit every Peers or NamedPeers message after the first
                            peers_throttle.receive(first_peers_received).await;
                            first_peers_received = true;

                            // Verify each info under the key its name is
                            self.info_verifier
                                .validate_peers(&context, &peers)
                                .map_err(Error::Types)?;

                            // Send peers to tracker
                            tracker.keyed(peers);
                        }
                        types::Payload::NamedPeers(peers) => {
                            // Rate limit every Peers or NamedPeers message after the first
                            peers_throttle
                                .receive_as(&received_named_peers, first_peers_received)
                                .await;
                            first_peers_received = true;

                            // Verify keyed entries under their keys and named entries against
                            // currently tracked suites for each (name, scheme)
                            let (keyed, named) = self
                                .info_verifier
                                .validate_named_peers(&context, peers)
                                .map_err(Error::Types)?;

                            if !keyed.is_empty() {
                                tracker.keyed(keyed);
                            }
                            if !named.is_empty() {
                                tracker.peers(named);
                            }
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
    use crate::{
        Receiver as _,
        authenticated::{data::Data, discovery::actors::tracker, router},
    };
    use commonware_codec::{Decode, Encode, FixedSize};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer,
        ed25519::{PrivateKey, PublicKey, Signature as Ed25519Signature},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Handle, IoBuf, Runner, Spawner, Supervisor as _, deterministic, mocks,
        telemetry::metrics::MetricsExt as _,
    };
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader as StreamUpgrader,
        cups::{self, Cups},
        sake::{self, Sake, Signature},
        utils::Timeout,
    };
    use commonware_utils::{NZU32, NZUsize, SystemTimeExt, bitmap::BitMap, non_empty_vec};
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

    fn sign(signer: &PrivateKey, namespace: &[u8], message: &[u8]) -> Signature {
        Signature::decode_cfg(
            signer.sign(namespace, message).encode(),
            &Ed25519Signature::SIZE,
        )
        .unwrap()
    }

    fn default_peer_config(
        context: deterministic::Context,
        me: PrivateKey,
        peer_gossip_max_count: usize,
    ) -> Config<deterministic::Context, TestUpgrader> {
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
            limiters: connection::Limiters::new(context.child("limiters")),
        }
    }

    fn upgrader<S: Signer>(signer: S) -> SakeCups<S::PublicKey, ChaCha20Poly1305> {
        Cups::<_, ChaCha20Poly1305>::new(
            Sake::new(
                signer.public_key(),
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .with(signer, sake::X25519, sake::Version::V1),
            cups::Version::V1,
        )
    }

    fn handshake<S: Signer>(signer: S) -> Timeout<SakeCups<S::PublicKey, ChaCha20Poly1305>> {
        Timeout::new(upgrader(signer), Duration::from_secs(10))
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
                        |_| async move {
                            Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519
                            )])
                        },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .unwrap()
            });
            let local_connection = handshake(signers[0].clone())
                .dial(
                    context.child("dialer"),
                    STREAM_NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    public_keys[1].clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                    local_stream,
                    local_sink,
                )
                .await
                .unwrap();
            let (authenticated, _, remote_sender, remote_receiver) = listener.await.unwrap();
            assert_eq!(authenticated, public_keys[0]);

            // Queue application data before startup so greeting ordering is exercised too.
            let messages: [&[u8]; 2] = [b"from dialer", b"from listener"];
            let (tracker_mailbox, _tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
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
                        SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                            |_| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519
                                )])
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                    local_stream,
                    local_sink,
                )
                .await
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
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create empty channels
            let channels = create_channels(context.child("channels"));

            // Send a non-greeting message first (BitVec)
            let bit_vec = types::Payload::<PublicKey, Signature>::BitVec(types::BitVec {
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                            |_| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519
                                )])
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                    local_stream,
                    local_sink,
                )
                .await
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
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create empty channels
            let channels = create_channels(context.child("channels"));

            // Send first greeting (valid)
            let first_greeting = types::Payload::<PublicKey, Signature>::Greeting(greeting.clone());
            local_sender
                .send(first_greeting.encode())
                .await
                .expect("send failed");

            // Send second greeting (should cause error)
            let second_greeting =
                types::Payload::<PublicKey, Signature>::Greeting(greeting.clone());
            local_sender
                .send(second_greeting.encode())
                .await
                .expect("send failed");

            // Run peer actor and expect DuplicateGreeting error
            let result = peer_actor
                .run(
                    local_pk,
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
    #[case::public_key_mismatch(true)]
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
                            |_| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519
                                )])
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                    local_stream,
                    local_sink,
                )
                .await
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
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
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
                wrong_greeting.public_key = wrong_pk;
            } else {
                wrong_greeting.timestamp += 1;
            }
            let greeting_payload = types::Payload::<PublicKey, Signature>::Greeting(wrong_greeting);
            local_sender
                .send(greeting_payload.encode())
                .await
                .expect("send failed");

            // Run peer actor and expect the error of the failed check
            let result = peer_actor
                .run(
                    local_pk,
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                            |_| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519
                                )])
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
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
                let greeting_payload =
                    types::Payload::<PublicKey, Signature>::Greeting(types::Info::sign(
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
                let data = types::Payload::<PublicKey, Signature>::Data(Data {
                    channel: 99999,
                    message: IoBuf::from(b"attack"),
                });
                local_sender.send(data.encode()).await.expect("send failed");
            });

            // The actor should reject the message and return InvalidChannel.
            let result = peer_actor
                .run(
                    local_pk_clone.clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                            |_| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                    sake::X25519
                                )])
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
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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
                mailbox::new::<tracker::Message<PublicKey, Suite, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );
            let mut channels = create_channels(context.child("channels"));
            let (_sender, _receiver) =
                channels.register(0, Quota::per_second(NZU32!(100)), context.child("channel"));

            // After a valid greeting, send one byte more than the payload limit on a
            // registered channel.
            context.child("task").spawn(move |_| async move {
                let greeting = types::Payload::<PublicKey, Signature>::Greeting(types::Info::sign(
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
                let data = types::Payload::<PublicKey, Signature>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(vec![0u8; Widen::<usize>::widen(max_message_size) + 1]),
                });
                local_sender.send(data.encode()).await.expect("send failed");
            });

            let result = peer_actor
                .run(
                    local_pk,
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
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

    /// A running peer actor: its control mailbox and data relay, its shared keyed-suites map,
    /// the tracker's end of its tracker mailbox, and the task that runs its connection.
    type Running = (
        (Mailbox<PublicKey, Signature>, Relay<EncodedData>),
        types::KnownSuites<PublicKey, Suite>,
        mailbox::Receiver<tracker::Message<PublicKey, Suite, Signature>>,
        Handle<Result<(), Error<cups::Error, cups::Error>>>,
    );

    /// Connects a remote peer named `name` that holds `signer` to the local holder of `local`,
    /// named by its key, which accepts the remote under `suite`. Returns the remote's halves of
    /// the connection and the local ones.
    async fn connect(
        context: &deterministic::Context,
        name: PublicKey,
        signer: PrivateKey,
        local: PrivateKey,
        suite: Suite,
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
                    |_| async move { Some(non_empty_vec![suite]) },
                    local_stream,
                    local_sink,
                )
                .await
                .map(|(_, _, sender, receiver)| (sender, receiver))
        });
        let version = if name == signer.public_key() {
            sake::Version::V1
        } else {
            sake::Version::V2(0)
        };
        let remote = Sake::new(name, Duration::from_secs(10), Duration::from_secs(10)).with(
            signer,
            sake::X25519,
            version,
        );
        let remote = Timeout::new(
            Cups::<_, ChaCha20Poly1305>::new(remote, cups::Version::V1),
            Duration::from_secs(10),
        );
        let remote = remote
            .dial(
                context.child("dialer"),
                STREAM_NAMESPACE,
                MAX_MESSAGE_SIZE,
                local_pk,
                SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                remote_stream,
                remote_sink,
            )
            .await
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
        let greeting = types::Signed::Keyed(types::Info::sign(
            local.public_key(),
            IP_NAMESPACE,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            context.current().epoch_millis(),
            |namespace, message| sign(&local, namespace, message),
        ));
        let cfg = default_peer_config(context.child("config"), local, 10);
        let known = cfg.info_verifier.known();
        let (actor, mailbox, relay) =
            Actor::<deterministic::Context, TestUpgrader>::new(context.child("peer"), cfg);
        let (tracker_mailbox, tracker_receiver) =
            mailbox::new(context.child("tracker_mailbox"), NZUsize!(1024));
        let channels = create_channels(context.child("channels"));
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
    ) -> types::Info<PublicKey, Signature> {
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
    async fn send(remote: &mut Connection, payload: types::Payload<PublicKey, Signature>) {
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
            if let types::Payload::<PublicKey, Signature>::BitVec(_) =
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
        Keyed(Vec<types::Info<PublicKey, Signature>>),
        Suited(Vec<(types::Signed<PublicKey, Signature>, Suite)>),
    }

    /// Returns the next records the actor hands the tracker.
    async fn filed(
        tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite, Signature>>,
    ) -> Filed {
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
        tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite, Signature>>,
    ) -> Vec<(types::Signed<PublicKey, Signature>, Suite)> {
        match filed(tracker).await {
            Filed::Suited(peers) => peers,
            filed => panic!("expected records with their suites, got {filed:?}"),
        }
    }

    /// Returns the next records the actor hands the tracker, which must be verified under the
    /// keys their names are.
    async fn named(
        tracker: &mut mailbox::Receiver<tracker::Message<PublicKey, Suite, Signature>>,
    ) -> Vec<types::Info<PublicKey, Signature>> {
        match filed(tracker).await {
            Filed::Keyed(peers) => peers,
            filed => panic!("expected records verified under their names, got {filed:?}"),
        }
    }

    /// Checks that `tracked` holds legacy `info` alone, under `suite`.
    fn assert_tracked(
        tracked: &[(types::Signed<PublicKey, Signature>, Suite)],
        info: &types::Info<PublicKey, Signature>,
        suite: &Suite,
    ) {
        let [(types::Signed::Keyed(tracked), tracked_suite)] = tracked else {
            panic!("expected one keyed record, got {tracked:?}");
        };
        assert_eq!(tracked.public_key, info.public_key);
        assert_eq!(tracked.timestamp, info.timestamp);
        assert_eq!(tracked.signature, info.signature);
        assert_eq!(tracked_suite, suite);
    }

    /// Checks that `tracked` holds keyed `info` alone, under `suite`.
    fn assert_tracked_named(
        tracked: &[(types::Signed<PublicKey, Signature>, Suite)],
        info: &types::NamedInfo<PublicKey>,
        suite: &Suite,
    ) {
        let [(types::Signed::Named(tracked), tracked_suite)] = tracked else {
            panic!("expected one named record, got {tracked:?}");
        };
        assert_eq!(tracked, info);
        assert_eq!(tracked_suite, suite);
    }

    /// Checks that `named` holds `info` alone.
    fn assert_named(
        named: &[types::Info<PublicKey, Signature>],
        info: &types::Info<PublicKey, Signature>,
    ) {
        let [named] = named else {
            panic!("expected one record, got {}", named.len());
        };
        assert_eq!(named.public_key, info.public_key);
        assert_eq!(named.timestamp, info.timestamp);
        assert_eq!(named.signature, info.signature);
    }

    /// Connects a remote peer named by its key to a peer actor and greets it. Returns the
    /// remote's halves of the connection and the running actor.
    async fn greeted(context: &deterministic::Context) -> (Connection, Running) {
        let remote_signer = PrivateKey::from_seed(1);
        let local = PrivateKey::from_seed(2);
        let remote_pk = remote_signer.public_key();
        let (mut remote, connection) = connect(
            context,
            remote_pk.clone(),
            remote_signer.clone(),
            local.clone(),
            SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
        )
        .await;
        let mut running = start(
            context,
            local,
            remote_pk.clone(),
            SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
            connection,
        );
        let greeting = record(context, remote_pk, &remote_signer);
        send(&mut remote, types::Payload::Greeting(greeting.clone())).await;
        assert_tracked(
            &tracked(&mut running.2).await,
            &greeting,
            &SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
        );
        (remote, running)
    }

    /// Returns a bit vector for the peer set at `index`, which names one peer.
    fn bit_vec(index: u64) -> types::BitVec {
        types::BitVec {
            index,
            bits: BitMap::zeroes(1),
        }
    }

    /// Checks that a keyed connection accepts a `NamedGreeting` signed by the connection suite's
    /// key with matching scheme, and rejects a wrong key, wrong scheme, or legacy `Greeting`.
    #[rstest]
    #[case::suite_key(true, 0, false)]
    #[case::name_key(false, 0, false)]
    #[case::wrong_scheme(true, 1, false)]
    #[case::legacy_greeting(true, 0, true)]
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
            let suite = SakeCupsSuite::named(key.public_key(), sake::X25519, 0);
            let (mut remote, connection) = connect(
                &context,
                name.clone(),
                key.clone(),
                local.clone(),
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
                assert_named(&named(&mut tracker).await, &info);
                return;
            }
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                "Expected InvalidSignature error, got: {result:?}"
            );
        });
    }

    /// Checks `NamedPeers` verification against currently tracked named suites: a valid record for
    /// a tracked `(name, scheme)` reaches the tracker, a bad signature for a tracked
    /// `(name, scheme)` closes the connection, and an untracked `(name, scheme)` is skipped
    /// without dropping other valid records in the same message.
    #[rstest]
    #[case::valid(true, false)]
    #[case::invalid_sig(false, false)]
    #[case::untracked_skipped(true, true)]
    fn test_named_peers_checked_against_tracked_suites(
        #[case] valid_sig: bool,
        #[case] include_untracked: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (mut remote, (_actor, known, mut tracker, handle)) = greeted(&context).await;

            let name = PrivateKey::from_seed(100).public_key();
            let (key_a, key_b) = (PrivateKey::from_seed(10), PrivateKey::from_seed(11));
            let suite_a = SakeCupsSuite::named(key_a.public_key(), sake::X25519, 1);
            let suite_b = SakeCupsSuite::named(key_b.public_key(), sake::X25519, 2);
            known
                .write()
                .insert(name.clone(), vec![(1, suite_a.clone()), (2, suite_b)]);

            let signer = if valid_sig { &key_a } else { &key_b };
            let info = named_record(&context, name, signer, 1);
            let mut batch = vec![info.clone()];
            if include_untracked {
                // Unknown scheme (9) for a tracked name, plus an untracked peer: both are skipped.
                let stranger = PrivateKey::from_seed(3);
                batch.push(named_record(&context, stranger.public_key(), &stranger, 1));
                batch.push(named_record(
                    &context,
                    PrivateKey::from_seed(100).public_key(),
                    &key_b,
                    9,
                ));
            }
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    keyed: Vec::new(),
                    named: batch,
                }),
            )
            .await;

            if valid_sig {
                assert_tracked_named(&tracked(&mut tracker).await, &info, &suite_a);
                return;
            }
            let result = handle.await.unwrap();
            assert!(
                matches!(result, Err(Error::Types(types::Error::InvalidSignature))),
                "Expected InvalidSignature error, got: {result:?}"
            );
        });
    }

    /// Checks that a `NamedPeers` message carrying only records for untracked or evicted schemes
    /// is skipped without closing the connection, and a subsequent valid `NamedPeers` is filed.
    #[test]
    fn test_named_peers_for_untracked_schemes_are_ignored() {
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            let (mut remote, (_actor, known, mut tracker, _handle)) = greeted(&context).await;

            let name = PrivateKey::from_seed(100).public_key();
            let key = PrivateKey::from_seed(10);
            let suite = SakeCupsSuite::named(key.public_key(), sake::X25519, 2);
            known.write().insert(name.clone(), vec![(2, suite.clone())]);

            // Record for an evicted/unknown scheme 1 is skipped cleanly.
            let stale = named_record(&context, name.clone(), &key, 1);
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    keyed: Vec::new(),
                    named: vec![stale],
                }),
            )
            .await;

            // A message for tracked scheme 2 follows and is filed.
            let info = named_record(&context, name, &key, 2);
            send(
                &mut remote,
                types::Payload::NamedPeers(types::NamedPeers {
                    keyed: Vec::new(),
                    named: vec![info.clone()],
                }),
            )
            .await;
            assert_tracked_named(&tracked(&mut tracker).await, &info, &suite);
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
                peers = named(&mut tracker) => {
                    assert_named(&peers, &info);
                },
                result = handle => {
                    panic!("the connection closed on an honest reply: {result:?}");
                },
            }
        });
    }

    #[test]
    fn test_kill_aborts_stalled_writer_and_stops_inbound() {
        use futures::FutureExt as _;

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
            let local_signer = PrivateKey::from_seed(1);
            let remote_signer = PrivateKey::from_seed(2);
            let local_pk = local_signer.public_key();
            let remote_pk = remote_signer.public_key();

            let (local_sink, remote_stream) = mocks::Channel::init();
            let (remote_sink, local_stream) = mocks::Channel::init();
            let local_handshake = handshake(local_signer.clone());
            let remote_handshake = handshake(remote_signer.clone());
            let listener = context.child("listener").spawn(move |ctx| async move {
                remote_handshake
                    .listen(
                        ctx,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            Some(non_empty_vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519
                            )])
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
                    remote_pk.clone(),
                    SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                    local_stream,
                    local_sink,
                )
                .await
                .expect("dial failed");
            let remote_receiver = listener
                .await
                .expect("listen task failed")
                .expect("listen failed");

            let (tracker_tx, _tracker_rx) = mailbox::new::<
                tracker::Message<PublicKey, Suite, Signature>,
            >(context.child("tracker"), NZUsize!(10));
            let tracker = tracker::Mailbox::new(tracker_tx);
            let cfg = default_peer_config(context.child("config"), remote_signer.clone(), 10);
            let (peer_actor, peer_mailbox, _relay) = Actor::new(context.child("actor"), cfg);
            let mut channels = create_channels(context.child("channels"));
            let (_tx, mut app_rx) =
                channels.register(0, Quota::per_second(NZU32!(100)), context.child("channel"));

            // Keep a clone of channels alive so app_rx remains open after peer abort.
            let _keep_open = channels.clone();
            let my_greeting = record(&context, remote_pk, &remote_signer);
            let peer_greeting = record(&context, local_pk.clone(), &local_signer);
            let (entered_tx, entered_rx) = oneshot::channel();
            let peer_handle = context.child("peer").spawn(move |_| async move {
                peer_actor
                    .run(
                        local_pk,
                        SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                        0,
                        types::Signed::Keyed(my_greeting),
                        (StalledSender(Some(entered_tx)), remote_receiver),
                        tracker,
                        channels,
                    )
                    .await
            });

            // The outbound writer stalls while sending the greeting.
            entered_rx.await.expect("writer should enter send");

            // Before kill, the reader accepts the remote greeting and delivers inbound data.
            local_sender
                .send(types::Payload::<PublicKey, Signature>::Greeting(peer_greeting).encode())
                .await
                .unwrap();
            local_sender
                .send(
                    types::Payload::<PublicKey, Signature>::Data(Data {
                        channel: 0,
                        message: IoBuf::from(b"before"),
                    })
                    .encode(),
                )
                .await
                .unwrap();
            let (_, payload) = app_rx.recv().await.unwrap();
            assert_eq!(payload, IoBuf::from(b"before"));

            // Kill aborts both halves immediately despite the stalled writer.
            peer_mailbox.kill();
            let result = peer_handle.await.expect("peer task failed");
            assert!(
                matches!(result, Err(Error::Connection(connection::Error::Killed(_)))),
                "expected Killed, got: {result:?}"
            );

            // Inbound frames sent after kill are never delivered.
            let _ = local_sender
                .send(
                    types::Payload::<PublicKey, Signature>::Data(Data {
                        channel: 0,
                        message: IoBuf::from(b"after"),
                    })
                    .encode(),
                )
                .await;
            context.sleep(Duration::from_millis(50)).await;
            assert!(
                app_rx.recv().now_or_never().is_none(),
                "killed peer must not deliver further inbound data"
            );
        });
    }
}
