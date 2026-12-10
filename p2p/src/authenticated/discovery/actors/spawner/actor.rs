use super::{Config, ingress::Message};
use crate::authenticated::{
    Mailbox,
    discovery::{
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
use commonware_cryptography::PublicKey;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{CounterFamily, MetricsExt as _},
};
use commonware_stream::{Receiver, Sender};
use rand_core::CryptoRng;
use std::{num::NonZeroUsize, time::Duration};
use tracing::debug;

pub struct Actor<E: Spawner + Clock + CryptoRng + Metrics, O: Sender, I: Receiver, C: PublicKey> {
    context: ContextCell<E>,

    mailbox_size: NonZeroUsize,
    send_batch_size: NonZeroUsize,
    gossip_bit_vec_frequency: Duration,
    max_message_size: u32,
    max_peer_set_size: u64,
    peer_gossip_max_count: usize,
    info_verifier: InfoVerifier<C>,

    receiver: mailbox::UnreliableReceiver<Message<O, I, C>>,

    sent_messages: CounterFamily<metrics::Message<C>>,
    received_messages: CounterFamily<metrics::Message<C>>,
    rate_limited: CounterFamily<metrics::Message<C>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, O: Sender, I: Receiver, C: PublicKey>
    Actor<E, O, I, C>
{
    pub fn new(context: E, cfg: Config<C>) -> (Self, Mailbox<Message<O, I, C>>) {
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

    pub fn start(mut self, tracker: tracker::Mailbox<C>, router: router::Mailbox<C>) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run(mut self, tracker: tracker::Mailbox<C>, router: router::Mailbox<C>) {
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

                                // Get greeting from tracker (returns None if not eligible)
                                let Some(greeting) =
                                    tracker.connect(peer.clone(), peer_mailbox, is_dialer).await
                                else {
                                    debug!(?peer, "peer not eligible");
                                    drop(reservation);
                                    return;
                                };

                                // Register peer with the router (may fail during shutdown). A
                                // peer holds one connection at a time, so each one takes the
                                // same slot. The registration holds the reservation from here on.
                                let connection_id = 0;
                                let _registration =
                                    router.register(peer.clone(), connection_id, reservation);
                                let Some(channels) = router
                                    .ready(peer.clone(), connection_id, messenger)
                                    .await
                                else {
                                    debug!(?peer, "router shut down during peer setup");
                                    return;
                                };

                                // Run peer (greeting is sent first before main loop)
                                let result = peer_actor
                                    .run(peer.clone(), greeting, connection, tracker, channels)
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
    use crate::authenticated::{channels::Channels, discovery::types, router::Messenger};
    use commonware_actor::{Feedback, Unreliable, mailbox};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::select;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader,
        cups::{self, Cups},
        sake::{self, Sake},
        utils::Timeout,
    };
    use commonware_utils::{NZUsize, SystemTimeExt};
    use rstest::rstest;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    const STREAM_NAMESPACE: &[u8] = b"test_discovery_spawner_actor";
    const IP_NAMESPACE: &[u8] = b"test_discovery_spawner_actor_IP";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    type Sender =
        <SakeCups<PublicKey, ChaCha20Poly1305> as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
    type Receiver =
        <SakeCups<PublicKey, ChaCha20Poly1305> as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;
    type Connection = (Sender, Receiver);

    fn handshake(signer: PrivateKey) -> Timeout<SakeCups<PublicKey, ChaCha20Poly1305>> {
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

    fn spawner_config(me: PublicKey) -> Config<PublicKey> {
        Config {
            mailbox_size: NZUsize!(10),
            send_batch_size: NZUsize!(8),
            gossip_bit_vec_frequency: Duration::from_secs(30),
            max_message_size: MAX_MESSAGE_SIZE,
            max_peer_set_size: 128,
            peer_gossip_max_count: 10,
            info_verifier: types::Info::verifier(
                me,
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
    ) -> (Connection, Connection) {
        let peer = peer_signer.public_key();
        let local = signer.public_key();
        let (peer_sink, local_stream) = mocks::Channel::init();
        let (local_sink, peer_stream) = mocks::Channel::init();

        let listener = context.child("listener").spawn({
            let expected = peer.clone();
            move |context| async move {
                handshake(signer)
                    .listen(
                        context,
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
                local,
                SakeCupsSuite::keyed::<PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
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
        local: PublicKey,
    ) -> (
        Mailbox<Message<Sender, Receiver, PublicKey>>,
        mailbox::Receiver<tracker::Message<PublicKey>>,
        mailbox::UnreliableReceiver<router::Message<PublicKey>>,
        tracker::ingress::Releaser<PublicKey>,
        Handle<()>,
    ) {
        let (tracker_sender, tracker_receiver) = mailbox::new::<tracker::Message<PublicKey>>(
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
            Actor::<deterministic::Context, Sender, Receiver, PublicKey>::new(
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
            let local = signer.public_key();
            let ((_, mut peer_receiver), spawner_connection) =
                connections(&context, peer_signer, signer).await;
            let (mut spawner, mut tracker_receiver, _router_receiver, releaser, _handle) =
                setup(context.child("setup"), local);
            let reservation = tracker::Reservation::new(Metadata::Listener(peer.clone()), releaser);

            assert_eq!(
                spawner.spawn(spawner_connection, reservation),
                Unreliable::new(Feedback::Ok)
            );

            let tracker::Message::Connect {
                public_key,
                responder,
                ..
            } = tracker_receiver
                .recv()
                .await
                .expect("connect should be sent")
            else {
                panic!("unexpected tracker message");
            };
            assert_eq!(public_key, peer);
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
            let local = signer.public_key();
            let ((_, mut peer_receiver), spawner_connection) =
                connections(&context, peer_signer, signer.clone()).await;
            let (mut spawner, mut tracker_receiver, mut router_receiver, releaser, _handle) =
                setup(context.child("setup"), local);
            let reservation = tracker::Reservation::new(Metadata::Listener(peer.clone()), releaser);

            assert_eq!(
                spawner.spawn(spawner_connection, reservation),
                Unreliable::new(Feedback::Ok)
            );

            let tracker::Message::Connect {
                public_key,
                responder,
                ..
            } = tracker_receiver
                .recv()
                .await
                .expect("connect should be sent")
            else {
                panic!("unexpected tracker message");
            };
            assert_eq!(public_key, peer);
            let greeting = types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch_millis(),
                |namespace, message| signer.sign(namespace, message),
            );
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
            let local = signer.public_key();
            let (_remote, spawner_connection) =
                connections(&context, peer_signer, signer.clone()).await;
            let (mut spawner, mut tracker_receiver, mut router_receiver, releaser, handle) =
                setup(context.child("setup"), local);
            let reservation = tracker::Reservation::new(Metadata::Listener(peer.clone()), releaser);
            assert_eq!(
                spawner.spawn(spawner_connection, reservation),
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
            let greeting = types::Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                context.current().epoch_millis(),
                |namespace, message| signer.sign(namespace, message),
            );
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
}
