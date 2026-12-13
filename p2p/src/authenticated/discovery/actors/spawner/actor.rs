use super::{Config, ingress::Message};
use crate::authenticated::{
    Mailbox, Suite,
    discovery::{
        Upgrader,
        actors::{
            peer,
            tracker::{self, Metadata},
        },
        metrics,
        types::InfoVerifier,
    },
    router,
};
use commonware_actor::mailbox;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{CounterFamily, MetricsExt as _},
};
use commonware_stream::{Receiver, Sender};
use rand_core::CryptoRng;
use std::{num::NonZeroUsize, time::Duration};
use tracing::debug;

pub struct Actor<E: Spawner + Clock + CryptoRng + Metrics, O: Sender, I: Receiver, U: Upgrader> {
    context: ContextCell<E>,

    mailbox_size: NonZeroUsize,
    send_batch_size: NonZeroUsize,
    gossip_bit_vec_frequency: Duration,
    max_message_size: u32,
    max_peer_set_size: u64,
    peer_gossip_max_count: usize,
    info_verifier: InfoVerifier<U>,

    receiver: mailbox::UnreliableReceiver<Message<O, I, U::Name, U::Suite>>,

    sent_messages: CounterFamily<metrics::Message<U::Name>>,
    received_messages: CounterFamily<metrics::Message<U::Name>>,
    rate_limited: CounterFamily<metrics::Message<U::Name>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, O: Sender, I: Receiver, U: Upgrader>
    Actor<E, O, I, U>
where
    U::Suite: Suite,
{
    #[allow(clippy::type_complexity)]
    pub fn new(context: E, cfg: Config<U>) -> (Self, Mailbox<Message<O, I, U::Name, U::Suite>>) {
        let sent_messages = context.family("messages_sent", "messages sent");
        let received_messages = context.family("messages_received", "messages received");
        let rate_limited = context.family("messages_rate_limited", "messages rate limited");
        let (sender, receiver) = Mailbox::new(context.child("mailbox"), cfg.mailbox_size);

        (
            Self {
                context: ContextCell::new(context),
                mailbox_size: cfg.mailbox_size,
                send_batch_size: cfg.send_batch_size,
                gossip_bit_vec_frequency: cfg.gossip_bit_vec_frequency,
                max_message_size: cfg.max_message_size,
                max_peer_set_size: cfg.max_peer_set_size,
                peer_gossip_max_count: cfg.peer_gossip_max_count,
                info_verifier: cfg.info_verifier,
                receiver,
                sent_messages,
                received_messages,
                rate_limited,
            },
            sender,
        )
    }

    pub fn start(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        router: router::Mailbox<U::Name>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        router: router::Mailbox<U::Name>,
    ) {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping spawner");
            },
            Some(msg) = self.receiver.recv() else {
                debug!("mailbox closed, stopping spawner");
                break;
            } => {
                match msg {
                    Message::Spawn {
                        peer,
                        suite,
                        own,
                        connection,
                        reservation,
                    } => {
                        // Spawn peer
                        self.context.child("peer").spawn({
                            let sent_messages = self.sent_messages.clone();
                            let received_messages = self.received_messages.clone();
                            let rate_limited = self.rate_limited.clone();
                            let tracker = tracker.clone();
                            let router = router.clone();
                            let is_dialer = matches!(reservation.metadata(), Metadata::Dialer(..));
                            let info_verifier = self.info_verifier.clone();
                            move |context| async move {
                                // Create peer
                                debug!(?peer, "peer started");
                                let (peer_actor, peer_mailbox, messenger) = peer::Actor::new(
                                    context,
                                    peer::Config {
                                        sent_messages,
                                        received_messages,
                                        rate_limited,
                                        mailbox_size: self.mailbox_size,
                                        send_batch_size: self.send_batch_size,
                                        gossip_bit_vec_frequency: self.gossip_bit_vec_frequency,
                                        max_message_size: self.max_message_size,
                                        max_peer_set_size: self.max_peer_set_size,
                                        peer_gossip_max_count: self.peer_gossip_max_count,
                                        info_verifier,
                                    },
                                );

                                // Get greeting from tracker (returns None if the tracker refuses the connection)
                                let Some(greeting) = tracker
                                    .connect(peer.clone(), own, peer_mailbox, is_dialer)
                                    .await
                                else {
                                    debug!(?peer, "tracker refused connection");
                                    drop(reservation);
                                    return;
                                };

                                // Register peer with the router (may fail during shutdown). The
                                // registration holds the reservation from here on.
                                let connection_id = reservation.id();
                                let _registration =
                                    router.register(peer.clone(), connection_id, reservation);
                                let Some(channels) = router
                                    .ready(peer.clone(), connection_id, messenger)
                                    .await
                                else {
                                    debug!(?peer, "router shut down during peer setup");
                                    return;
                                };

                                // Let the tracker close the connection this one replaces, now
                                // that the router has installed this one
                                let _ = tracker.routed(peer.clone(), connection_id);

                                // Run peer (greeting is sent first before main loop)
                                let result = peer_actor
                                    .run(
                                        peer.clone(),
                                        suite,
                                        connection_id,
                                        greeting,
                                        connection,
                                        tracker,
                                        channels,
                                    )
                                    .await;

                                match result {
                                    Ok(()) => debug!(?peer, "peer shutdown gracefully"),
                                    Err(e) => debug!(error = ?e, ?peer, "peer shutdown"),
                                }
                            }
                        });
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::{
        channels::Channels, data::EncodedData, discovery::types, relay::Relay, router::Messenger,
    };
    use commonware_actor::{Feedback, Unreliable, mailbox};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer as _,
        ed25519::{PrivateKey, PublicKey, Signature as Ed25519Signature},
    };
    use commonware_macros::select;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::{
        Entry as _, SakeCups, SakeCupsSuite, Upgrader,
        cups::{self, Cups},
        sake::{self, Sake},
        utils::Timeout,
    };
    use commonware_utils::{NZDuration, NZUsize, SystemTimeExt, channel::oneshot, ordered::Set};
    use rstest::rstest;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    const STREAM_NAMESPACE: &[u8] = b"test_discovery_spawner_actor";
    const IP_NAMESPACE: &[u8] = b"test_discovery_spawner_actor_IP";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    /// Time a peer waits between two reservations.
    const COOLDOWN: Duration = Duration::from_millis(200);

    type TestUpgrader = SakeCups<PublicKey, ChaCha20Poly1305>;
    type Suite = SakeCupsSuite;
    type Sender = <TestUpgrader as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
    type Receiver = <TestUpgrader as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;
    type Connection = (Sender, Receiver);

    fn sign(signer: &PrivateKey, namespace: &[u8], message: &[u8]) -> Ed25519Signature {
        signer.sign(namespace, message)
    }

    fn upgrader(signer: PrivateKey) -> TestUpgrader {
        Cups::<_, ChaCha20Poly1305>::new(
            Sake::new(
                signer.public_key(),
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .with(signer, sake::X25519),
        )
    }

    fn handshake(signer: PrivateKey) -> Timeout<TestUpgrader> {
        Timeout::new(upgrader(signer), NZDuration!(Duration::from_secs(10)))
    }

    fn spawner_config(me: PrivateKey) -> Config<TestUpgrader> {
        Config {
            mailbox_size: NZUsize!(10),
            send_batch_size: NZUsize!(8),
            gossip_bit_vec_frequency: Duration::from_secs(30),
            max_message_size: MAX_MESSAGE_SIZE,
            max_peer_set_size: 128,
            peer_gossip_max_count: 10,
            info_verifier: InfoVerifier::new(
                upgrader(me),
                10,
                Duration::from_secs(60),
                IP_NAMESPACE.to_vec(),
            ),
        }
    }

    async fn connections(
        context: &deterministic::Context,
        peer_signer: PrivateKey,
        signer: PrivateKey,
        suite: Suite,
    ) -> (Connection, Connection) {
        let peer = peer_signer.public_key();
        let local = signer.public_key();
        let (peer_sink, local_stream) = mocks::Channel::init();
        let (local_sink, peer_stream) = mocks::Channel::init();

        let listener = context.child("listener").spawn({
            let expected = peer.clone();
            let suite = suite.clone();
            move |context| async move {
                handshake(signer)
                    .listen(
                        context,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move { vec![suite].into() },
                        local_stream,
                        local_sink,
                    )
                    .await
                    .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
                    .map(|(connected_peer, _, sender, receiver)| {
                        assert_eq!(connected_peer, expected);
                        (sender, receiver)
                    })
            }
        });

        let dialer = handshake(peer_signer)
            .dial(
                context.child("dialer"),
                STREAM_NAMESPACE,
                MAX_MESSAGE_SIZE,
                local.clone(),
                suite,
                None,
                peer_stream,
                peer_sink,
            )
            .await
            .map(|(_, sender, receiver)| (sender, receiver))
            .expect("dial failed");

        let listener = listener
            .await
            .expect("listener task failed")
            .expect("listen failed");

        (dialer, listener)
    }

    #[allow(clippy::type_complexity)]
    fn setup(
        context: deterministic::Context,
        local: PrivateKey,
    ) -> (
        Mailbox<Message<Sender, Receiver, PublicKey, Suite>>,
        mailbox::Receiver<tracker::Message<PublicKey, Suite>>,
        mailbox::UnreliableReceiver<router::Message<PublicKey>>,
        tracker::ingress::Releaser<PublicKey, Suite>,
        Handle<()>,
    ) {
        let (tracker_sender, tracker_receiver) = mailbox::new::<tracker::Message<PublicKey, Suite>>(
            context.child("tracker_mailbox"),
            NZUsize!(10),
        );
        let tracker_mailbox = tracker::Mailbox::new(tracker_sender.clone());
        let releaser = tracker::ingress::Releaser::new(tracker_sender);

        let (router_sender, router_receiver) = mailbox::new_unreliable::<router::Message<PublicKey>>(
            context.child("router_mailbox"),
            NZUsize!(10),
        );
        let router_mailbox = router::Mailbox::new(router_sender);

        let (spawner, spawner_mailbox) =
            Actor::<deterministic::Context, Sender, Receiver, TestUpgrader>::new(
                context.child("spawner"),
                spawner_config(local),
            );
        let handle = spawner.start(tracker_mailbox, router_mailbox);

        (
            spawner_mailbox,
            tracker_receiver,
            router_receiver,
            releaser,
            handle,
        )
    }

    #[test]
    fn tracker_rejection_sends_no_greeting() {
        deterministic::Runner::default().start(|context| async move {
            let peer_signer = PrivateKey::from_seed(1);
            let signer = PrivateKey::from_seed(2);
            let peer = peer_signer.public_key();
            let ((_, mut peer_receiver), spawner_connection) = connections(
                &context,
                peer_signer,
                signer.clone(),
                SakeCupsSuite::keyed::<PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
            )
            .await;
            let (mut spawner, mut tracker_receiver, _router_receiver, releaser, _handle) =
                setup(context.child("setup"), signer);
            let reservation =
                tracker::Reservation::new(Metadata::Listener(peer.clone()), 0, releaser);

            assert_eq!(
                spawner.spawn(
                    spawner_connection,
                    reservation,
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                ),
                Unreliable::new(Feedback::Ok)
            );

            let tracker::Message::Connect {
                name, responder, ..
            } = tracker_receiver
                .recv()
                .await
                .expect("connect should be sent")
            else {
                panic!("unexpected tracker message");
            };
            assert_eq!(name, peer);
            drop(responder);

            select! {
                result = peer_receiver.recv() => {
                    if let Ok(msg) = result {
                        panic!("unexpected greeting after tracker rejection: {msg:?}");
                    }
                },
                _ = context.sleep(Duration::from_millis(50)) => {},
            }
        });
    }

    #[test]
    fn router_rejection_sends_no_greeting() {
        deterministic::Runner::default().start(|context| async move {
            let peer_signer = PrivateKey::from_seed(1);
            let signer = PrivateKey::from_seed(2);
            let peer = peer_signer.public_key();
            let ((_, mut peer_receiver), spawner_connection) = connections(
                &context,
                peer_signer,
                signer.clone(),
                SakeCupsSuite::keyed::<PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
            )
            .await;
            let (mut spawner, mut tracker_receiver, mut router_receiver, releaser, _handle) =
                setup(context.child("setup"), signer.clone());
            let reservation =
                tracker::Reservation::new(Metadata::Listener(peer.clone()), 0, releaser);

            assert_eq!(
                spawner.spawn(
                    spawner_connection,
                    reservation,
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                ),
                Unreliable::new(Feedback::Ok)
            );

            let tracker::Message::Connect {
                name, responder, ..
            } = tracker_receiver
                .recv()
                .await
                .expect("connect should be sent")
            else {
                panic!("unexpected tracker message");
            };
            assert_eq!(name, peer);
            let greeting = types::Signed::Keyed(types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch_millis(),
                |namespace, message| sign(&signer, namespace, message),
            ));
            assert!(responder.send(greeting).is_ok());

            let router::Message::Ready {
                peer: ready_peer,
                channels,
                ..
            } = router_receiver.recv().await.expect("ready should be sent")
            else {
                panic!("unexpected router message");
            };
            assert_eq!(ready_peer, peer);
            drop(channels);

            select! {
                result = peer_receiver.recv() => {
                    if let Ok(msg) = result {
                        panic!("unexpected greeting after router rejection: {msg:?}");
                    }
                },
                _ = context.sleep(Duration::from_millis(50)) => {},
            }
        });
    }

    /// Checks that the task of a connection that ends early, here because the spawner stops, tells
    /// the router to release the connection, whether the router installed it or has not answered.
    #[rstest]
    #[case::installed(true)]
    #[case::awaiting_ready(false)]
    fn ended_task_releases_router_entry(#[case] installed: bool) {
        deterministic::Runner::default().start(|context| async move {
            let peer_signer = PrivateKey::from_seed(1);
            let signer = PrivateKey::from_seed(2);
            let peer = peer_signer.public_key();
            let (_remote, spawner_connection) = connections(
                &context,
                peer_signer,
                signer.clone(),
                SakeCupsSuite::keyed::<PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
            )
            .await;
            let (mut spawner, mut tracker_receiver, mut router_receiver, releaser, handle) =
                setup(context.child("setup"), signer.clone());
            let reservation =
                tracker::Reservation::new(Metadata::Listener(peer.clone()), 0, releaser);
            assert_eq!(
                spawner.spawn(
                    spawner_connection,
                    reservation,
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                    SakeCupsSuite::keyed::<PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1
                    ),
                ),
                Unreliable::new(Feedback::Ok)
            );

            // The tracker admits the connection, keeping its mailbox, and the router is told it is
            // ready.
            let Some(tracker::Message::Connect {
                peer: _mailbox,
                responder,
                ..
            }) = tracker_receiver.recv().await
            else {
                panic!("expected connect");
            };
            let greeting = types::Signed::Keyed(types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch_millis(),
                |namespace, message| sign(&signer, namespace, message),
            ));
            assert!(responder.send(greeting).is_ok());
            let Some(router::Message::Ready {
                id,
                relay,
                channels,
                ..
            }) = router_receiver.recv().await
            else {
                panic!("expected ready");
            };
            let _pending = if installed {
                let channels_value =
                    Channels::new(Messenger::unbound(), MAX_MESSAGE_SIZE, NZUsize!(1));
                assert!(
                    channels.send(channels_value).is_ok(),
                    "the task must receive the router's answer"
                );
                context.sleep(Duration::from_secs(1)).await;
                None
            } else {
                Some(channels)
            };

            // Nothing is released while the task runs. Stopping the spawner ends the task, which
            // tells the router to release the connection.
            assert!(
                router_receiver.try_recv().is_err(),
                "connection {id} must not be released before its task ends"
            );
            handle.abort();
            let message = select! {
                message = router_receiver.recv() => message,
                _ = context.sleep(Duration::from_secs(60)) => {
                    panic!("connection {id} must be released")
                },
            };
            let Some(router::Message::Release {
                peer: released,
                id: released_id,
            }) = message
            else {
                panic!("expected the router to be told connection {id} is released");
            };
            assert_eq!((released, released_id), (peer, id));
            drop(relay);
        });
    }

    /// A tracker that knows one peer and a spawner bound to it. The test reads the router mailbox
    /// of the spawner and answers in place of the router.
    struct Harness {
        context: deterministic::Context,
        local: PrivateKey,
        peer: PrivateKey,
        tracker: tracker::Mailbox<PublicKey, Suite>,
        oracle: tracker::Oracle<PublicKey, Suite>,
        spawner: Mailbox<Message<Sender, Receiver, PublicKey, Suite>>,
        router: mailbox::UnreliableReceiver<router::Message<PublicKey>>,
        /// Relays of the connections the router was told are ready, and the far end of each
        /// connection. A connection closes once either is dropped.
        relays: Vec<Relay<EncodedData>>,
        remotes: Vec<Connection>,
    }

    impl Harness {
        fn new(context: &deterministic::Context) -> Self {
            let local = PrivateKey::from_seed(0);
            let (actor, tracker, oracle) = tracker::Actor::new(
                context.child("tracker"),
                tracker::Config {
                    myself: types::Myself {
                        name: local.public_key(),
                        ingress: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into(),
                        timestamp: context.current().epoch_millis(),
                        namespace: IP_NAMESPACE.to_vec(),
                        keys: Arc::new(upgrader(local.clone())),
                    },
                    known: Default::default(),
                    bootstrappers: Vec::new(),
                    allow_private_ips: true,
                    allow_dns: true,
                    mailbox_size: NZUsize!(16),
                    max_peers_per_set: 16,
                    tracked_peer_sets: NZUsize!(2),
                    peer_connection_cooldown: COOLDOWN,
                    handshake_interval: Duration::ZERO,
                    peer_gossip_max_count: 5,
                    dial_fail_limit: 1,
                    block_duration: Duration::from_secs(100),
                },
                |_, _| true,
            );
            actor.start();
            let (router_sender, router) =
                mailbox::new_unreliable(context.child("router"), NZUsize!(16));
            let (spawner, mailbox) =
                Actor::new(context.child("spawner"), spawner_config(local.clone()));
            spawner.start(tracker.clone(), router::Mailbox::new(router_sender));
            Self {
                context: context.child("connections"),
                local,
                peer: PrivateKey::from_seed(1),
                tracker,
                oracle,
                spawner: mailbox,
                router,
                relays: Vec::new(),
                remotes: Vec::new(),
            }
        }

        /// Registers the local node and the peer under `suite` in peer set `index`.
        fn register(&mut self, index: u64, suite: u8) {
            use crate::Manager as _;
            let (sake_version, cups_version) = versions(suite);
            let entry = upgrader(self.local.clone()).keyed::<PublicKey, _>(
                sake::X25519,
                sake_version,
                cups_version,
            );
            let peers = Set::try_from([self.local.public_key(), self.peer.public_key()]).unwrap();
            let _ = self.oracle.track(index, entry.peers(peers));
        }

        /// Reserves a connection the peer dials under `suite`.
        async fn listen(&self, suite: u8) -> Option<tracker::Reservation<PublicKey, Suite>> {
            self.tracker
                .accept(self.peer.public_key(), keyed(suite), keyed(suite))
                .await
        }

        /// Hands a connection held by `reservation`, made under `suite`, to the spawner.
        async fn spawn(&mut self, reservation: tracker::Reservation<PublicKey, Suite>, suite: u8) {
            let (remote, connection) = connections(
                &self.context,
                self.peer.clone(),
                self.local.clone(),
                keyed(suite),
            )
            .await;
            self.remotes.push(remote);
            assert_eq!(
                self.spawner
                    .spawn(connection, reservation, keyed(suite), keyed(suite)),
                Unreliable::new(Feedback::Ok)
            );
        }

        /// Returns the id of the next connection the router is told is ready, and the channel
        /// that answers it.
        async fn ready(&mut self) -> (u64, oneshot::Sender<Channels<PublicKey>>) {
            match self.router.recv().await {
                Some(router::Message::Ready {
                    peer,
                    id,
                    relay,
                    channels,
                }) => {
                    assert_eq!(peer, self.peer.public_key());
                    self.relays.push(relay);
                    (id, channels)
                }
                _ => panic!("expected the router to be told a connection is ready"),
            }
        }

        /// Checks that the router is next told, within a minute, that connection `id` is
        /// released.
        async fn released(&mut self, id: u64) {
            let message = select! {
                message = self.router.recv() => message,
                _ = self.context.sleep(Duration::from_secs(60)) => {
                    panic!("connection {id} must be released")
                },
            };
            match message {
                Some(router::Message::Release { peer, id: released }) => {
                    assert_eq!(peer, self.peer.public_key());
                    assert_eq!(released, id, "connection {id} must be released first");
                }
                _ => panic!("expected the router to be told connection {id} is released"),
            }
        }

        /// Connects the peer under suite 1 and registers suite 2 for it, so that a connection
        /// under suite 2 replaces this one. Returns the id of the connection.
        async fn connect_then_prefer(&mut self) -> u64 {
            self.register(0, 1);
            let reservation = self.listen(1).await.expect("peer must reserve");
            self.spawn(reservation, 1).await;
            let (id, channels) = self.ready().await;
            let _ = channels.send(answer());
            self.register(1, 2);
            self.context.sleep(COOLDOWN).await;
            id
        }
    }

    /// Returns the SAKE and CUPS versions of the keyed suite `suite`, distinct for each `suite`
    /// in 1 to 3.
    fn versions(suite: u8) -> (sake::Legacy, cups::Version) {
        match suite {
            1 => (sake::Legacy::V0, cups::Version::V0),
            2 => (sake::Legacy::V1, cups::Version::V1),
            3 => (sake::Legacy::V1, cups::Version::V0),
            _ => unreachable!("no keyed suite {suite}"),
        }
    }

    /// Returns a suite that names the peer by its key, distinct for each `suite` in 1 to 3.
    fn keyed(suite: u8) -> Suite {
        let (sake_version, cups_version) = versions(suite);
        SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519, sake_version, cups_version)
    }

    /// Returns the channels a router answers a ready connection with.
    fn answer() -> Channels<PublicKey> {
        Channels::new(Messenger::unbound(), MAX_MESSAGE_SIZE, NZUsize!(1))
    }

    /// Checks that a replacement closes the old connection only once the router answers that it
    /// installed the new one, so the router always holds a connection to the peer:
    ///
    /// ```text
    ///   router told       connections of the peer
    ///   Ready(old)        old
    ///   Ready(new)        old, new
    ///   Release(old)      new
    /// ```
    #[test]
    fn test_replacement_closes_old_connection_once_routed() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            let old = harness.connect_then_prefer().await;

            // Connect a replacement. Until the router answers, the old connection stays open.
            let reservation = harness.listen(2).await.expect("peer must reserve");
            harness.spawn(reservation, 2).await;
            let (new, channels) = harness.ready().await;
            assert!(new > old, "the replacement must hold a greater id");
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "the old connection must stay open until the router installs the new one"
            );

            // Once the router answers, the old connection closes and the new one stays.
            let _ = channels.send(answer());
            harness.released(old).await;
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "connection {new} must stay open"
            );
        });
    }

    /// Checks that a replacement the tracker revokes while the router has not answered for it
    /// does not close the old connection, which stays routed.
    #[test]
    fn test_revoked_replacement_keeps_old_connection() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            let old = harness.connect_then_prefer().await;

            // Connect a replacement and hold the router's answer.
            let reservation = harness.listen(2).await.expect("peer must reserve");
            harness.spawn(reservation, 2).await;
            let (new, channels) = harness.ready().await;
            assert!(new > old, "the replacement must hold a greater id");

            // Register sets that evict suite 2 and keep suite 1, so the tracker revokes the
            // replacement. A request on the same queue returns once the tracker has handled them.
            harness.register(2, 1);
            harness.register(3, 1);
            let _ = harness.tracker.dialable().await;

            // Once the router answers, the replacement closes and the old connection stays.
            let _ = channels.send(answer());
            harness.released(new).await;
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "the old connection must stay open"
            );
        });
    }

    /// Checks that a replacement the tracker refuses leaves the old connection open, is never
    /// routed, and releases its reservation.
    #[test]
    fn test_refused_replacement_keeps_old_connection() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            harness.connect_then_prefer().await;

            // Reserve a replacement under suite 2, then register sets that evict suite 2 and keep
            // suite 1. The tracker refuses the replacement once it connects.
            let reservation = harness.listen(2).await.expect("peer must reserve");
            harness.register(2, 1);
            harness.register(3, 3);
            harness.spawn(reservation, 2).await;

            // The router hears nothing, and the peer may be replaced again.
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "a refused replacement must not be routed nor close the old connection"
            );
            assert!(harness.listen(3).await.is_some());
        });
    }

    /// Checks that a replacement the router does not take leaves the old connection open and
    /// releases its reservation.
    #[test]
    fn test_unrouted_replacement_keeps_old_connection() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            harness.connect_then_prefer().await;

            // The router goes away before it answers for the replacement.
            let reservation = harness.listen(2).await.expect("peer must reserve");
            harness.spawn(reservation, 2).await;
            let (new, channels) = harness.ready().await;
            drop(channels);

            // Only the replacement is released. The old connection stays open, and after the
            // cooldown the peer may be replaced again.
            harness.released(new).await;
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "the old connection must stay open"
            );
            assert!(harness.listen(2).await.is_some());
        });
    }
}
