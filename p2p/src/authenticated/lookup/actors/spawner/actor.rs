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

pub struct Actor<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, N: Array> {
    context: ContextCell<E>,

    mailbox_size: NonZeroUsize,
    send_batch_size: NonZeroUsize,
    ping_frequency: std::time::Duration,
    max_message_size: u32,

    receiver: mailbox::UnreliableReceiver<Message<S, R, N>>,

    sent_messages: CounterFamily<metrics::Message<N>>,
    received_messages: CounterFamily<metrics::Message<N>>,
    rate_limited: CounterFamily<metrics::Message<N>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, N: Array> Actor<E, S, R, N> {
    pub fn new(context: E, cfg: Config) -> (Self, Mailbox<Message<S, R, N>>) {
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

    pub fn start<T: Suite>(
        mut self,
        tracker: tracker::Mailbox<N, T>,
        router: router::Mailbox<N>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run<T: Suite>(mut self, tracker: tracker::Mailbox<N, T>, router: router::Mailbox<N>) {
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
                            let (peer_actor, peer_mailbox, messenger) = peer::Actor::new(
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
                            if !tracker.connect(peer.clone(), peer_mailbox).await {
                                debug!(?peer, "tracker refused connection");
                                drop(reservation);
                                return;
                            }

                            // Register peer with the router (may fail during shutdown)
                            let Some(channels) = router.ready(peer.clone(), messenger).await else {
                                debug!(?peer, "router shut down during peer setup");
                                drop(reservation);
                                return;
                            };

                            // Run peer
                            let result = peer_actor.run(peer.clone(), connection, channels).await;

                            // Let the router know the peer has exited
                            match result {
                                Ok(()) => debug!(?peer, "peer shutdown gracefully"),
                                Err(e) => debug!(error = ?e, ?peer, "peer shutdown"),
                            }
                            let _ = router.release(peer);
                            // Release the reservation
                            drop(reservation)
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
    use crate::{Address, authenticated::lookup::actors::listener};
    use commonware_actor::{Feedback, Unreliable};
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{IoBufs, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, ordered::Map};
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
    /// of the spawner.
    struct Harness {
        peer: PublicKey,
        address: SocketAddr,
        tracker: tracker::Mailbox<PublicKey, u8>,
        oracle: tracker::Oracle<PublicKey, u8>,
        spawner: Mailbox<Message<Silent, Silent, PublicKey>>,
        router: mailbox::UnreliableReceiver<router::Message<PublicKey>>,
    }

    impl Harness {
        fn new(context: &deterministic::Context) -> Self {
            let (listener, _) = listener::Mailbox::new();
            let (actor, tracker, oracle) = tracker::Actor::new(
                context.child("tracker"),
                tracker::Config {
                    public_key: PrivateKey::from_seed(0).public_key(),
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
            spawner.start(tracker.clone(), router::Mailbox::new(router_sender));
            Self {
                peer: PrivateKey::from_seed(1).public_key(),
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1001),
                tracker,
                oracle,
                spawner: mailbox,
                router,
            }
        }

        /// Registers the peer under `suite` in peer set `index`.
        fn register(&mut self, index: u64, suite: u8) {
            use crate::AddressableManager as _;
            let peers: Map<PublicKey, (Address, u8)> =
                Map::try_from([(self.peer.clone(), (self.address.into(), suite))]).unwrap();
            let _ = self
                .oracle
                .track(index, crate::AddressedPeerSet::from_suites(peers.into()));
        }

        /// Reserves a connection the peer dials under `suite`.
        async fn listen(&self, suite: u8) -> Option<tracker::Reservation<PublicKey>> {
            let ip = self.address.ip();
            self.tracker.listen(self.peer.clone(), ip, suite).await
        }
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
                harness.spawner.spawn((Silent, Silent), reservation),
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
}
