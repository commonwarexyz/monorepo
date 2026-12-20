use super::{Config, ingress::Message};
use crate::authenticated::{
    Mailbox, Suite,
    lookup::{
        actors::{peer, tracker},
        metrics,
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
use commonware_utils::Array;
use rand_core::CryptoRng;
use std::num::NonZeroUsize;
use tracing::debug;

pub struct Actor<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, N: Array, T> {
    context: ContextCell<E>,

    mailbox_size: NonZeroUsize,
    send_batch_size: NonZeroUsize,
    ping_frequency: std::time::Duration,
    max_message_size: u32,

    receiver: mailbox::UnreliableReceiver<Message<S, R, N, T>>,

    sent_messages: CounterFamily<metrics::Message<N>>,
    received_messages: CounterFamily<metrics::Message<N>>,
    rate_limited: CounterFamily<metrics::Message<N>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, N: Array, T: Suite>
    Actor<E, S, R, N, T>
{
    pub fn new(context: E, cfg: Config) -> (Self, Mailbox<Message<S, R, N, T>>) {
        let sent_messages = context.family("messages_sent", "messages sent");
        let received_messages = context.family("messages_received", "messages received");
        let rate_limited = context.family("messages_rate_limited", "messages rate limited");
        let (sender, receiver) = Mailbox::new(context.child("mailbox"), cfg.mailbox_size);

        (
            Self {
                context: ContextCell::new(context),
                mailbox_size: cfg.mailbox_size,
                send_batch_size: cfg.send_batch_size,
                ping_frequency: cfg.ping_frequency,
                max_message_size: cfg.max_message_size,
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
        tracker: tracker::Mailbox<N, T>,
        router: router::Mailbox<N>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run(mut self, tracker: tracker::Mailbox<N, T>, router: router::Mailbox<N>) {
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
                        own,
                        connection,
                        reservation,
                    } => {
                        // Clone required variables
                        let sent_messages = self.sent_messages.clone();
                        let received_messages = self.received_messages.clone();
                        let rate_limited = self.rate_limited.clone();
                        let tracker = tracker.clone();
                        let router = router.clone();

                        // Spawn peer
                        self.context.child("peer").spawn(move |context| async move {
                            // Create peer
                            debug!(?peer, "peer started");
                            let (mut peer_actor, peer_mailbox, messenger) = peer::Actor::new(
                                context,
                                peer::Config {
                                    ping_frequency: self.ping_frequency,
                                    max_message_size: self.max_message_size,
                                    sent_messages,
                                    received_messages,
                                    rate_limited,
                                    mailbox_size: self.mailbox_size,
                                    send_batch_size: self.send_batch_size,
                                },
                            );

                            // Register peer with tracker before making it routable
                            if !tracker.connect(peer.clone(), own, peer_mailbox).await {
                                debug!(?peer, "tracker refused connection");
                                drop(reservation);
                                return;
                            }

                            // Register peer with the router (may fail during shutdown). The
                            // registration holds the reservation from here on.
                            let connection_id = reservation.id();
                            let _registration =
                                router.register(peer.clone(), connection_id, reservation);
                            let Some((channels, kill)) = router
                                .ready(peer.clone(), connection_id, messenger, peer_actor.kill)
                                .await
                            else {
                                debug!(?peer, "connection was not installed");
                                return;
                            };
                            peer_actor.kill = kill;

                            // Let the tracker close the connection this one replaces, now that
                            // the router has installed this one
                            let _ = tracker.routed(peer.clone(), connection_id);

                            // Run peer
                            let result = peer_actor.run(peer.clone(), connection, channels).await;
                            match result {
                                Ok(()) => debug!(?peer, "peer shutdown gracefully"),
                                Err(e) => debug!(error = ?e, ?peer, "peer shutdown"),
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
    use crate::{
        Address, AddressableManager as _, Recipients,
        authenticated::{
            channels::Channels, data::EncodedData, lookup::actors::listener, relay::Relay,
            router::Messenger,
        },
        utils::limited::Connected as _,
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::select;
    use commonware_runtime::{IoBuf, IoBufs, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, ordered::Map};
    use futures::poll;
    use rstest::rstest;
    use std::{
        convert::Infallible,
        future::{self, Future},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    /// Time a peer waits between two reservations.
    const COOLDOWN: Duration = Duration::from_millis(200);

    /// Half of a connection that accepts every message and never receives one.
    struct Silent;

    impl Sender for Silent {
        type Error = Infallible;

        fn send(
            &mut self,
            _message: impl Into<IoBufs> + Send,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            future::ready(Ok(()))
        }
    }

    impl Receiver for Silent {
        type Error = Infallible;

        fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send {
            future::pending()
        }
    }

    /// A tracker that knows one peer and a spawner bound to it. The test reads the router mailbox
    /// of the spawner and answers in place of the router.
    struct Harness {
        context: deterministic::Context,
        peer: PublicKey,
        address: SocketAddr,
        tracker: tracker::Mailbox<PublicKey, u8>,
        oracle: tracker::Oracle<PublicKey, u8>,
        spawner: Mailbox<Message<Silent, Silent, PublicKey, u8>>,
        /// The spawner's task. Stopping it stops the tasks of its connections.
        spawner_task: Handle<()>,
        router: mailbox::UnreliableReceiver<router::Message<PublicKey>>,
        /// Relays of the connections the router was told are ready. A connection closes once
        /// its relay is dropped.
        relays: Vec<Relay<EncodedData>>,
    }

    impl Harness {
        fn new(context: &deterministic::Context) -> Self {
            let (listener, _) = listener::Mailbox::new();
            let (actor, tracker, oracle) = tracker::Actor::new(
                context.child("tracker"),
                tracker::Config {
                    name: PrivateKey::from_seed(0).public_key(),
                    mailbox_size: NZUsize!(16),
                    max_peers_per_set: 16,
                    tracked_peer_sets: NZUsize!(2),
                    peer_connection_cooldown: COOLDOWN,
                    allow_private_ips: true,
                    allow_dns: true,
                    bypass_ip_check: false,
                    listener,
                    block_duration: Duration::from_secs(100),
                },
                |_, _| true,
            );
            actor.start();
            let (router_sender, router) =
                mailbox::new_unreliable(context.child("router"), NZUsize!(16));
            let (spawner, mailbox) = Actor::new(
                context.child("spawner"),
                Config {
                    mailbox_size: NZUsize!(16),
                    send_batch_size: NZUsize!(8),
                    ping_frequency: Duration::from_secs(1),
                    max_message_size: 1_024,
                },
            );
            let spawner_task = spawner.start(tracker.clone(), router::Mailbox::new(router_sender));
            Self {
                context: context.child("harness"),
                peer: PrivateKey::from_seed(1).public_key(),
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1001),
                tracker,
                oracle,
                spawner: mailbox,
                spawner_task,
                router,
                relays: Vec::new(),
            }
        }

        /// Registers the peer under `suite` in peer set `index`.
        fn register(&mut self, index: u64, suite: u8) {
            let peers: Map<PublicKey, (Address, u8)> =
                Map::try_from([(self.peer.clone(), (self.address.into(), suite))]).unwrap();
            let _ = self
                .oracle
                .track(index, crate::AddressedPeerSet::from_suites(peers.into()));
        }

        /// Reserves a connection the peer dials under `suite`.
        async fn listen(&self, suite: u8) -> Option<tracker::Reservation<PublicKey, u8>> {
            let ip = self.address.ip();
            self.tracker
                .accept(self.peer.clone(), ip, suite, suite)
                .await
        }

        /// Reserves a connection under `suite` and hands it to the spawner.
        async fn spawn(&mut self, suite: u8) {
            let reservation = self.listen(suite).await.expect("peer must reserve");
            assert_eq!(
                self.spawner.spawn((Silent, Silent), reservation, suite),
                Unreliable::new(Feedback::Ok)
            );
        }

        /// Holds the router's reply until the test accepts or drops the connection.
        async fn ready(&mut self) -> (u64, impl FnOnce() -> bool + use<>) {
            match self.router.recv().await {
                Some(router::Message::Ready {
                    peer,
                    id,
                    relay,
                    kill,
                    channels,
                }) => {
                    assert_eq!(peer, self.peer);
                    self.relays.push(relay);
                    (id, move || channels.send((answer(), kill)).is_ok())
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
                    assert_eq!(peer, self.peer);
                    assert_eq!(released, id, "connection {id} must be released first");
                }
                _ => panic!("expected the router to be told connection {id} is released"),
            }
        }

        /// Connects the peer under suite 1 and registers suite 2 for it, so that a connection
        /// under suite 2 replaces this one. Returns the id of the connection.
        async fn connect_then_prefer(&mut self) -> u64 {
            self.register(0, 1);
            self.spawn(1).await;
            let (id, channels) = self.ready().await;
            assert!(channels());
            self.register(1, 2);
            self.context.sleep(COOLDOWN).await;
            id
        }
    }

    /// Returns the channels a router answers a ready connection with.
    fn answer() -> Channels<PublicKey> {
        Channels::new(Messenger::unbound(), 1_024, NZUsize!(1))
    }

    /// Checks that the router is never told about a connection the tracker refuses, so its peer
    /// actor never runs, and that the reservation of that connection is released.
    #[test]
    fn test_refused_connection_is_not_routed() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);

            // Reserve under suite 1, then register two peer sets that evict it. The tracker
            // refuses the connection once it connects.
            harness.register(0, 1);
            let reservation = harness.listen(1).await.expect("peer must reserve");
            harness.register(1, 2);
            harness.register(2, 2);
            assert_eq!(
                harness.spawner.spawn((Silent, Silent), reservation, 0),
                Unreliable::new(Feedback::Ok)
            );

            // The router hears of no connection, and the reservation is released.
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "a refused connection must not be routed"
            );
            assert!(harness.listen(2).await.is_some());
        });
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
            harness.spawn(2).await;
            let (new, channels) = harness.ready().await;
            assert!(new > old, "the replacement must hold a greater id");
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "the old connection must stay open until the router installs the new one"
            );

            // Once the router answers, the old connection closes and the new one stays.
            assert!(channels());
            harness.released(old).await;
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                harness.router.try_recv().is_err(),
                "connection {new} must stay open"
            );
        });
    }

    /// Checks that the task of a connection that ends early, here because the spawner stops, tells
    /// the router to release the connection, whether the router installed it or has not answered.
    #[rstest]
    #[case::installed(true)]
    #[case::awaiting_ready(false)]
    fn test_ended_task_releases_router_entry(#[case] installed: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            harness.register(0, 1);
            harness.spawn(1).await;
            let (id, channels) = harness.ready().await;
            let _pending = if installed {
                assert!(channels(), "the task must receive the router's answer");
                context.sleep(Duration::from_secs(1)).await;
                None
            } else {
                Some(channels)
            };

            // Nothing is released while the task runs. Stopping the spawner ends the task, which
            // tells the router to release the connection.
            assert!(
                harness.router.try_recv().is_err(),
                "connection {id} must not be released before its task ends"
            );
            harness.spawner_task.abort();
            harness.released(id).await;
        });
    }

    /// Checks that a later connection with the peer hands the router a greater id than an earlier
    /// one that was released first.
    #[test]
    fn test_later_connection_carries_greater_id() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(&context);
            harness.register(0, 1);

            // The router installs a first connection, which then closes and is released.
            harness.spawn(1).await;
            let (first, channels) = harness.ready().await;
            assert!(channels(), "the task must receive the router's answer");
            harness.relays.clear();
            harness.released(first).await;

            // After the cooldown the peer connects again, under a greater id.
            context.sleep(COOLDOWN).await;
            harness.spawn(1).await;
            let (second, _channels) = harness.ready().await;
            assert!(second > first, "a later connection must hold a greater id");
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
            harness.spawn(2).await;
            let (new, channels) = harness.ready().await;
            assert!(new > old, "the replacement must hold a greater id");

            // Register sets that evict suite 2 and keep suite 1, so the tracker revokes the
            // replacement. A request on the same queue returns once the tracker has handled them.
            harness.register(2, 1);
            harness.register(3, 1);
            let _ = harness.tracker.dialable().await;

            // Once the router answers, the replacement closes and the old connection stays.
            assert!(channels());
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
            assert_eq!(
                harness.spawner.spawn((Silent, Silent), reservation, 0),
                Unreliable::new(Feedback::Ok)
            );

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
            harness.spawn(2).await;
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

    /// Regression test for https://github.com/commonwarexyz/monorepo/pull/6177.
    /// A replacement withdrawn before installation must leave fresh traffic on the old link.
    #[rstest]
    // A live replacement takes over immediately.
    #[case::live(false)]
    // Withdrawing it leaves the old relay selected.
    #[case::withdrawn(true)]
    fn pr_6177_regression(#[case] withdraw: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Queue both connections for the same peer while the router is stopped.
            let mut harness = Harness::new(&context);
            let peer = harness.peer.clone();
            let (router, mailbox) = router::Actor::new(
                context.child("routing"),
                router::Config {
                    mailbox_size: NZUsize!(8),
                },
            );
            let messenger = Messenger::unbound();
            messenger.bind(mailbox.clone());
            let mut links = Vec::new();
            for suite in [1, 2] {
                harness.register(u64::from(suite), suite);
                let reservation = harness.listen(suite).await.unwrap();
                let (control, kill) = peer::Mailbox::new();
                assert!(harness.tracker.connect(peer.clone(), suite, control).await);
                let (relay, receiver) = Relay::new(
                    context.child("link").with_attribute("suite", suite),
                    NZUsize!(1),
                );
                let mut ready =
                    Box::pin(mailbox.ready(peer.clone(), reservation.id(), relay, kill));
                assert!(poll!(&mut ready).is_pending());
                links.push((reservation, ready, receiver));
                context.sleep(COOLDOWN).await;
            }

            // Evict only suite 2 and wait for the tracker to finish teardown.
            if withdraw {
                harness.register(3, 1);
                harness.register(4, 1);
                let _ = harness.tracker.dialable().await;
            }

            // Keep both reservations alive until the router has handled the fresh send.
            let payload = IoBuf::from(b"after-update");
            assert!(
                messenger
                    .content(
                        Recipients::One(peer.clone()),
                        0,
                        payload.clone().into(),
                        false
                    )
                    .accepted()
            );
            let mut peers = messenger.subscribe();
            let _router = router.start(Channels::new(messenger, 1_024, NZUsize!(2)));
            assert_eq!(peers.recv().await.unwrap(), [peer]);
            let expected = EncodedData::new(0, payload.into()).payload.coalesce();
            let selected = if withdraw { 0 } else { 1 };
            for (i, (_, ready, mut receiver)) in links.into_iter().enumerate() {
                let received = receiver
                    .low
                    .try_recv()
                    .ok()
                    .map(|m| m.into_inner().payload.coalesce());
                assert_eq!(received.as_ref(), (i == selected).then_some(&expected));
                assert_eq!(ready.await.is_some(), i == 0 || !withdraw);
            }
        });
    }
}
