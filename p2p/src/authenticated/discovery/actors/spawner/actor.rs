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
        tracker: tracker::Mailbox<U::Name, U::Suite, U::Signature>,
        router: router::Mailbox<U::Name>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite, U::Signature>,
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
                                let Some(greeting) = tracker
                                    .connect(peer.clone(), suite.clone(), peer_mailbox, is_dialer)
                                    .await
                                else {
                                    debug!(?peer, "tracker refused connection");
                                    drop(reservation);
                                    return;
                                };

                                // Register peer with the router (may fail during shutdown)
                                let connection_id = reservation.id();
                                let Some(channels) = router
                                    .ready(peer.clone(), connection_id, messenger)
                                    .await
                                else {
                                    debug!(?peer, "router shut down during peer setup");
                                    drop(reservation);
                                    return;
                                };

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

                                // Let the router know the peer has exited
                                match result {
                                    Ok(()) => debug!(?peer, "peer shutdown gracefully"),
                                    Err(e) => debug!(error = ?e, ?peer, "peer shutdown"),
                                }
                                let _ = router.release(peer, connection_id);
                                // Release the reservation
                                drop(reservation);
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
    use crate::authenticated::discovery::types;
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
    use commonware_utils::{NZUsize, SystemTimeExt, non_empty_vec};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    const STREAM_NAMESPACE: &[u8] = b"test_discovery_spawner_actor";
    const IP_NAMESPACE: &[u8] = b"test_discovery_spawner_actor_IP";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    type TestUpgrader = SakeCups<PrivateKey, ChaCha20Poly1305>;
    type Suite = SakeCupsSuite<PublicKey>;
    type Sender = <TestUpgrader as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
    type Receiver = <TestUpgrader as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;
    type Connection = (Sender, Receiver);

    fn upgrader(signer: PrivateKey) -> TestUpgrader {
        Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                name: signer.public_key(),
                signer,
                kem: sake::X25519,
                synchrony_bound: Duration::from_secs(10),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        )
    }

    fn handshake(signer: PrivateKey) -> Timeout<TestUpgrader> {
        Timeout::new(upgrader(signer), Duration::from_secs(10))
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
                        |_| async move { Some(non_empty_vec![SakeCupsSuite::keyed()]) },
                        local_stream,
                        local_sink,
                    )
                    .await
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
                SakeCupsSuite::keyed(),
                peer_stream,
                peer_sink,
            )
            .await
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
        tracker::ingress::Releaser<PublicKey>,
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
            let ((_, mut peer_receiver), spawner_connection) =
                Box::pin(connections(&context, peer_signer, signer.clone())).await;
            let (mut spawner, mut tracker_receiver, _router_receiver, releaser, _handle) =
                setup(context.child("setup"), signer);
            let reservation =
                tracker::Reservation::new(Metadata::Listener(peer.clone()), 0, releaser);

            assert_eq!(
                spawner.spawn(spawner_connection, reservation, SakeCupsSuite::keyed()),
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
            let ((_, mut peer_receiver), spawner_connection) =
                Box::pin(connections(&context, peer_signer, signer.clone())).await;
            let (mut spawner, mut tracker_receiver, mut router_receiver, releaser, _handle) =
                setup(context.child("setup"), signer.clone());
            let reservation =
                tracker::Reservation::new(Metadata::Listener(peer.clone()), 0, releaser);

            assert_eq!(
                spawner.spawn(spawner_connection, reservation, SakeCupsSuite::keyed()),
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
}
