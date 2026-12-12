use super::{
    Config,
    directory::{self, Directory},
    ingress::{Mailbox, Message, Oracle},
};
use crate::{
    PeerSetUpdate,
    authenticated::discovery::actors::{peer, tracker::ingress::Releaser},
};
use commonware_actor::mailbox;
use commonware_cryptography::PublicKey;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Spawner, spawn_cell,
};
use commonware_utils::{
    channel::{fallible::FallibleExt, mpsc, ring},
    ordered::Set,
};
use rand::{Rng, seq::SliceRandom};
use std::collections::HashMap;
use tracing::debug;

/// The tracker actor that manages peer discovery and connection reservations.
pub struct Actor<E: Spawner + Rng + Clock + RuntimeMetrics, C: PublicKey> {
    context: ContextCell<E>,

    /// The local identity advertised in greetings.
    public_key: C,

    /// The maximum number of peer address records allowed in a single message.
    peer_gossip_max_count: usize,

    /// The mailbox for the actor.
    ///
    /// We use this to support sending a [`Message::Release`] message to the actor
    /// during [`Drop`].
    receiver: mailbox::Receiver<Message<C>>,

    /// Tracks peer sets and peer connectivity information.
    directory: Directory<E, C>,

    /// Set when a peer connects and cleared when it is killed or released.
    mailboxes: HashMap<C, peer::Mailbox<C>>,

    /// Subscribers to peer set updates.
    subscribers: Vec<mpsc::UnboundedSender<PeerSetUpdate<C>>>,

    /// Subscribers to the set of blocked peers.
    blocked_subscribers: Vec<ring::Sender<Set<C>>>,
}

impl<E: Spawner + Rng + Clock + RuntimeMetrics, C: PublicKey> Actor<E, C> {
    /// Create a new tracker [Actor] from the given `context` and `cfg`.
    pub fn new(context: E, cfg: Config<C>) -> (Self, Mailbox<C>, Oracle<C>) {
        let public_key = cfg.myself.public_key.clone();

        // General initialization
        let directory_cfg = directory::Config {
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            max_sets: cfg.tracked_peer_sets,
            dial_fail_limit: cfg.dial_fail_limit,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            block_duration: cfg.block_duration,
        };

        // Create the mailboxes
        let (sender, receiver) = mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let oracle = Oracle::new(sender.clone(), public_key.clone(), cfg.max_peers_per_set);
        let releaser = Releaser::new(sender.clone());

        // Create the directory
        let directory = Directory::init(
            context.child("directory"),
            cfg.bootstrappers,
            cfg.myself,
            directory_cfg,
            releaser,
        );

        let actor = Self {
            context: ContextCell::new(context),
            public_key,
            peer_gossip_max_count: cfg.peer_gossip_max_count,
            receiver,
            directory,
            mailboxes: HashMap::new(),
            subscribers: Vec::new(),
            blocked_subscribers: Vec::new(),
        };

        (actor, Mailbox::new(sender), oracle)
    }

    /// Start the actor and run it in the background.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping tracker");
            },
            _ = self.directory.wait_for_unblock() => {
                if self.directory.unblock_expired() {
                    self.notify_blocked();
                }
            },
            Some(msg) = self.receiver.recv() else {
                debug!("mailbox closed, stopping tracker");
                break;
            } => {
                self.handle_msg(msg);
            },
        }
    }

    /// Send the current blocked set to every blocked-set subscriber, dropping
    /// subscribers that have gone away.
    fn notify_blocked(&mut self) {
        let blocked = self.directory.blocked_peers();
        self.blocked_subscribers
            .retain(|subscriber| subscriber.send_lossy(blocked.clone()));
    }

    /// Handle a [`Message`].
    fn handle_msg(&mut self, msg: Message<C>) {
        match msg {
            Message::Register { index, peers } => {
                // Attempt to update peer set membership.
                let Some(kill_peers) = self.directory.track(index, peers) else {
                    return;
                };
                for peer in kill_peers {
                    self.kill_peer(&peer);
                }

                // Notify all subscribers about the new peer set
                let update = self
                    .directory
                    .latest_update()
                    .expect("latest update missing after successful track");
                self.subscribers
                    .retain(|subscriber| subscriber.send_lossy(update.clone()));
            }
            Message::PeerSet { index, responder } => {
                let _ = responder.send(self.directory.get_peer_set(index));
            }
            Message::Subscribe { responder } => {
                // Create a new subscription channel
                let (sender, receiver) = mpsc::unbounded_channel();

                // Send the latest peer set immediately
                if let Some(update) = self.directory.latest_update() {
                    sender.send_lossy(update);
                }
                self.subscribers.push(sender);

                // Return the receiver to the caller
                let _ = responder.send(receiver);
            }
            Message::Connect {
                public_key,
                peer,
                dialer,
                responder,
            } => {
                // Drop responder if peer is not authorized
                if !self.directory.eligible(&public_key) {
                    return;
                }

                // Mark the record as connected
                self.directory.connect(&public_key, dialer);
                self.mailboxes.insert(public_key, peer);

                // Return greeting with our own info
                let info = self.directory.info(&self.public_key).unwrap();
                let _ = responder.send(info);
            }
            Message::Construct { public_key } => {
                // Kill if peer is not authorized
                if !self.directory.eligible(&public_key) {
                    self.kill_peer(&public_key);
                    return;
                }

                let Some(peer) = self.mailboxes.get(&public_key).cloned() else {
                    return;
                };
                if let Some(bit_vec) = self.directory.get_random_bit_vec() {
                    peer.bit_vec(bit_vec);
                } else {
                    debug!("no peer sets available");
                };
            }
            Message::BitVec {
                public_key,
                bit_vec,
            } => {
                if !self.directory.eligible(&public_key) {
                    self.kill_peer(&public_key);
                    return;
                }

                let Some(peer) = self.mailboxes.get(&public_key).cloned() else {
                    return;
                };
                let Some(mut infos) = self.directory.infos(&bit_vec) else {
                    self.kill_peer(&public_key);
                    return;
                };

                // Truncate to a random selection of peers if we have too many infos
                let max = self.peer_gossip_max_count;
                if infos.len() > max {
                    // `partial_shuffle` places the `max` sampled elements at the end of the slice.
                    let _ = infos.partial_shuffle(self.context.as_mut(), max);
                    infos.drain(..infos.len() - max);
                }

                // Send the info
                if !infos.is_empty() {
                    peer.peers(infos);
                }
            }
            Message::Peers { public_key, peers } => {
                if !self.directory.eligible(&public_key) {
                    self.kill_peer(&public_key);
                    return;
                }

                // A killed connection can keep receiving until its sender returns
                if !self.mailboxes.contains_key(&public_key) {
                    return;
                }
                self.directory.update_peers(peers);
            }
            Message::Dialable { responder } => {
                let _ = responder.send(self.directory.dialable());
            }
            Message::Dial {
                public_key,
                reservation,
            } => {
                let _ = reservation.send(self.directory.dial(&public_key));
            }
            Message::Acceptable {
                public_key,
                responder,
            } => {
                let _ = responder.send(self.directory.acceptable(&public_key));
            }
            Message::Listen {
                public_key,
                reservation,
            } => {
                let _ = reservation.send(self.directory.listen(&public_key));
            }
            Message::Block { public_key } => {
                // Block the peer
                if self.directory.block(&public_key) {
                    self.notify_blocked();
                }

                // Kill the peer if we're connected to it
                self.kill_peer(&public_key);
            }
            Message::SubscribeBlocked { sender } => {
                // Start the subscriber from the current blocked set rather than
                // the next change.
                if sender.send_lossy(self.directory.blocked_peers()) {
                    self.blocked_subscribers.push(sender);
                }
            }
            Message::Release { metadata } => {
                self.mailboxes.remove(metadata.public_key());

                // Release the peer
                self.directory.release(metadata);
            }
        }
    }

    fn kill_peer(&mut self, public_key: &C) {
        if let Some(peer) = self.mailboxes.remove(public_key) {
            peer.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ingress, Manager, Provider, TrackedPeers,
        authenticated::discovery::{
            actors::{peer, tracker},
            config::Bootstrapper,
            types,
        },
    };
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey, Signature},
    };
    use commonware_runtime::{Clock, Runner, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, SystemTimeExt, bitmap::BitMap, ordered::Set};
    use futures::{FutureExt, StreamExt, future::Either};
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };
    use types::Info;

    const IP_NAMESPACE: &[u8] = b"test_tracker_actor_namespace_IP";

    fn default_test_config<C: Signer>(
        context: &impl Clock,
        signer: C,
        bootstrappers: Vec<Bootstrapper<C::PublicKey>>,
    ) -> Config<C::PublicKey> {
        Config {
            myself: Info::sign(
                signer.public_key(),
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                context.current().epoch_millis(),
                |namespace, message| signer.sign(namespace, message),
            ),
            bootstrappers,
            allow_private_ips: true,
            allow_dns: true,
            mailbox_size: NZUsize!(1024),
            max_peers_per_set: 1024,
            tracked_peer_sets: NZUsize!(2),
            peer_connection_cooldown: Duration::from_millis(200),
            peer_gossip_max_count: 5,
            dial_fail_limit: 1,
            block_duration: Duration::from_secs(100),
        }
    }

    // Helper to create Ed25519 signer and public key
    fn new_signer_and_pk(seed: u64) -> (PrivateKey, PublicKey) {
        let signer = PrivateKey::from_seed(seed);
        let pk = signer.public_key();
        (signer, pk)
    }

    fn new_peer_mailbox() -> peer::Mailbox<PublicKey> {
        let (mailbox, _receiver) = peer::Mailbox::new(crate::utils::mocks::Metrics, NZUsize!(1));
        mailbox
    }

    fn gauge_value(metrics: &str, name: &str) -> Option<i64> {
        metrics
            .lines()
            .find(|line| line.starts_with(&format!("{name} ")))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<i64>().ok())
    }

    // Helper to create Info
    fn new_peer_info(
        signer: &mut PrivateKey,
        ip_namespace: &[u8],
        socket: SocketAddr,
        timestamp: u64,
        target_pk_override: Option<PublicKey>,
        make_sig_invalid: bool,
    ) -> Info<PublicKey> {
        let peer_info_pk = target_pk_override.unwrap_or_else(|| signer.public_key());
        let ingress: Ingress = socket.into();
        let mut signature = signer.sign(ip_namespace, &(ingress.clone(), timestamp).encode());

        if make_sig_invalid && !signature.as_ref().is_empty() {
            let mut sig_bytes = signature.encode_mut();
            sig_bytes[0] = sig_bytes[0].wrapping_add(1);
            signature = Signature::decode(sig_bytes).unwrap();
        }

        Info {
            ingress,
            timestamp,
            public_key: peer_info_pk,
            signature,
        }
    }

    // Mock a connection to a peer by reserving it as if it had dialed us and the `peer` actor had
    // sent an initialization.
    async fn connect_to_peer(
        mailbox: &Mailbox<PublicKey>,
        peer: &PublicKey,
        peer_mailbox: peer::Mailbox<PublicKey>,
    ) -> tracker::Reservation<PublicKey> {
        let res = mailbox
            .listen(peer.clone())
            .await
            .expect("reservation failed");
        let dialer = false;
        let greeting = mailbox.connect(peer.clone(), peer_mailbox, dialer).await;
        assert!(
            greeting.is_some(),
            "expected greeting info for authorized peer"
        );
        res
    }

    // Test Harness
    struct TestHarness {
        mailbox: Mailbox<PublicKey>,
        oracle: Oracle<PublicKey>,
        ip_namespace: Vec<u8>,
        tracker_pk: PublicKey,
        cfg: Config<PublicKey>,
    }

    fn setup_actor(
        runner_context: deterministic::Context,
        cfg_to_clone: Config<PublicKey>,
    ) -> TestHarness {
        let tracker_pk = cfg_to_clone.myself.public_key.clone();
        let stored_cfg = cfg_to_clone.clone();
        let (actor, mailbox, oracle) = Actor::new(runner_context, cfg_to_clone);
        let ip_namespace = IP_NAMESPACE.to_vec();
        actor.start();

        TestHarness {
            mailbox,
            oracle,
            ip_namespace,
            tracker_pk,
            cfg: stored_cfg,
        }
    }

    #[test]
    fn test_connect_unauthorized_peer_returns_none() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness { mailbox, .. } = setup_actor(context.child("actor"), cfg);

            let (_unauth_signer, unauth_pk) = new_signer_and_pk(1);

            // Connect as listener - should return None for unauthorized peer
            let result = mailbox
                .connect(unauth_pk.clone(), new_peer_mailbox(), false)
                .await;
            assert!(
                result.is_none(),
                "Unauthorized peer should get None on Connect"
            );

            // Connect as dialer - should return None for unauthorized peer
            let result = mailbox.connect(unauth_pk, new_peer_mailbox(), true).await;
            assert!(
                result.is_none(),
                "Unauthorized peer should get None on Connect"
            );
        });
    }

    #[test]
    fn test_connect_authorized_peer_receives_tracker_info() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                cfg,
                ip_namespace,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_auth_signer, auth_pk) = new_signer_and_pk(1);
            oracle.track(
                0,
                Set::try_from([tracker_pk.clone(), auth_pk.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let _res = mailbox.listen(auth_pk.clone()).await.unwrap();
            let tracker_info = mailbox
                .connect(auth_pk.clone(), new_peer_mailbox(), false)
                .await
                .expect("Expected greeting info for authorized peer");

            assert_eq!(tracker_info.public_key, tracker_pk);
            assert_eq!(tracker_info.ingress, cfg.myself.ingress);
            assert!(tracker_info.verify(&ip_namespace));
        });
    }

    #[test]
    fn test_construct_no_sets_tracked() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_boot_signer, boot_pk) = new_signer_and_pk(99);
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9999);
            let cfg_with_boot = default_test_config(
                &context,
                PrivateKey::from_seed(0),
                vec![(boot_pk.clone(), boot_addr.into())],
            );
            let TestHarness {
                mailbox: new_mailbox,
                ..
            } = setup_actor(context.child("actor"), cfg_with_boot);

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _reservation = connect_to_peer(&new_mailbox, &boot_pk, peer_mailbox).await;
            new_mailbox.construct(boot_pk.clone());

            match futures::future::select(
                Box::pin(peer_receiver.recv()),
                Box::pin(context.sleep(Duration::from_millis(50))),
            )
            .await
            {
                Either::Left((Some(_), _)) => {
                    panic!("Expected no message on Construct with no sets",)
                }
                Either::Left((None, _)) => panic!("Peer mailbox closed unexpectedly"),
                Either::Right(_) => { /* Timeout: Correctly no message sent */ }
            };
        });
    }

    #[test]
    fn test_handle_bit_vec_for_unknown_index_sends_no_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_, pk1) = new_signer_and_pk(1);
            oracle.track(0, Set::try_from([tracker_pk, pk1.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox_pk1, mut peer_receiver_pk1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let bit_vec_unknown_idx = types::BitVec {
                index: 99,
                bits: BitMap::ones(1),
            };

            let _r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_pk1.clone()).await;

            // Peer lets us know it received a bit vector
            mailbox.bit_vec(pk1.clone(), bit_vec_unknown_idx);

            // No message is sent back to the peer
            assert!(peer_receiver_pk1.try_recv().is_err());
        });
    }

    #[test]
    fn test_block_peer_standard_behavior() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_s1_signer, pk1) = new_signer_and_pk(1);
            oracle.track(0, Set::try_from([tracker_pk.clone(), pk1.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox_pk1, mut peer_receiver_pk1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _reservation = connect_to_peer(&mailbox, &pk1, peer_mailbox_pk1).await;

            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;

            assert!(matches!(
                peer_receiver_pk1.recv().await,
                Some(peer::Message::Kill)
            ));

            let dialable_peers = mailbox.dialable().await;
            assert!(!dialable_peers.peers.iter().any(|peer| peer == &pk1));
        });
    }

    #[test]
    fn test_register_disconnects_removed_peer_with_known_mailbox() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            cfg.tracked_peer_sets = NZUsize!(1);
            cfg.max_peers_per_set = 2;
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_signer1, peer1_pk) = new_signer_and_pk(1);
            let (_signer2, peer2_pk) = new_signer_and_pk(2);
            oracle.track(
                0,
                Set::try_from([tracker_pk.clone(), peer1_pk.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let reservation = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox.clone()).await;
            mailbox.construct(peer1_pk.clone());
            assert!(matches!(
                peer_receiver.recv().await,
                Some(peer::Message::BitVec(_))
            ));

            oracle.track(1, Set::try_from([tracker_pk, peer2_pk]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            // Peer1 should be killed after losing tracked-set membership
            assert!(
                matches!(
                    peer_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "connected peer should be killed after losing tracked-set membership"
            );
            assert_eq!(reservation.metadata().public_key(), &peer1_pk);
        });
    }

    #[test]
    fn test_reserved_removed_peer_rejected_on_connect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            cfg.tracked_peer_sets = NZUsize!(1);
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_signer1, peer1_pk) = new_signer_and_pk(1);
            let (_signer2, peer2_pk) = new_signer_and_pk(2);
            oracle.track(
                0,
                Set::try_from([tracker_pk.clone(), peer1_pk.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let reservation = mailbox
                .listen(peer1_pk.clone())
                .await
                .expect("peer should reserve");
            assert_eq!(reservation.metadata().public_key(), &peer1_pk);

            oracle.track(1, Set::try_from([tracker_pk, peer2_pk]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(peer1_pk.clone(), peer_mailbox, false)
                    .await
                    .is_none(),
                "reserved peer should be rejected if it connects after losing tracked-set membership"
            );
            assert!(
                !matches!(
                    peer_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "discovery connect rejection is signaled by a missing greeting"
            );

            drop(reservation);
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(
                gauge_value(&context.encode(), "actor_directory_tracked"),
                Some(1),
                "dropping the reservation should release and delete the evicted peer record"
            );
        });
    }

    #[test]
    fn test_register_keeps_connected_peer_present_across_rollover() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            cfg.tracked_peer_sets = NZUsize!(1);
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_signer1, peer1_pk) = new_signer_and_pk(1);
            let (_signer2, peer2_pk) = new_signer_and_pk(2);
            oracle.track(
                0,
                Set::try_from([tracker_pk.clone(), peer1_pk.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let reservation = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox.clone()).await;

            oracle.track(
                1,
                Set::try_from([tracker_pk, peer1_pk.clone(), peer2_pk]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            assert!(
                !matches!(
                    peer_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "connected peer present in the new set should not be killed when the old set rolls off"
            );

            mailbox.construct(peer1_pk.clone());
            assert!(
                matches!(
                    peer_receiver.recv().await,
                    Some(peer::Message::BitVec(_))
                ),
                "connected peer should still receive tracker messages after rollover"
            );
            assert_eq!(reservation.metadata().public_key(), &peer1_pk);
        });
    }

    #[test]
    fn test_block_clears_peer_mailbox_and_only_kills_once() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_signer, peer_pk) = new_signer_and_pk(1);
            oracle.track(
                0,
                Set::try_from([tracker_pk.clone(), peer_pk.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let reservation = connect_to_peer(&mailbox, &peer_pk, peer_mailbox).await;

            crate::block_peer(&mut oracle, peer_pk.clone());
            context.sleep(Duration::from_millis(10)).await;

            assert!(
                matches!(
                    peer_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "connected peer should be killed when blocked"
            );

            crate::block_peer(&mut oracle, peer_pk.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert!(
                !matches!(
                    peer_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "no kill after handle has been cleared"
            );
            assert_eq!(reservation.metadata().public_key(), &peer_pk);
        });
    }

    #[test]
    fn test_blocked_subscription_tracks_block_and_expiry() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let block_duration = cfg.block_duration;
            let TestHarness {
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, pk1) = new_signer_and_pk(1);
            oracle.track(0, Set::try_from([tracker_pk.clone(), pk1.clone()]).unwrap());

            // A new subscription starts with the current, empty set.
            let mut blocked = crate::Blocker::blocked(&mut oracle);
            assert!(blocked.next().await.unwrap().iter().next().is_none());

            // Blocking publishes the peer.
            crate::block_peer(&mut oracle, pk1.clone());
            assert_eq!(
                blocked
                    .next()
                    .await
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                vec![pk1.clone()]
            );

            // Blocking an already blocked peer changes nothing, so nothing is published,
            // while a subscriber that joins now starts from the current set.
            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert!(blocked.try_recv().is_err());
            let mut late = crate::Blocker::blocked(&mut oracle);
            assert_eq!(
                late.next()
                    .await
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                vec![pk1]
            );

            // Expiry removes the peer for every subscriber.
            context
                .sleep(block_duration + Duration::from_millis(10))
                .await;
            assert!(blocked.next().await.unwrap().iter().next().is_none());
            assert!(late.next().await.unwrap().iter().next().is_none());
        });
    }

    #[test]
    fn test_block_peer_already_blocked_is_noop() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_s1_signer, pk1) = new_signer_and_pk(1);
            oracle.track(0, Set::try_from([tracker_pk.clone(), pk1.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;
            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox_pk1, mut peer_receiver_pk1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk1.clone(), peer_mailbox_pk1, false)
                    .await
                    .is_none(),
                "blocked peer should not receive a greeting"
            );
            assert!(
                !matches!(
                    peer_receiver_pk1.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "connect rejection is signaled by a missing greeting"
            );
        });
    }

    #[test]
    fn test_block_peer_non_existent_is_noop() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg_initial);

            let (_s1_signer, pk_non_existent) = new_signer_and_pk(100);

            crate::block_peer(&mut oracle, pk_non_existent);
            context.sleep(Duration::from_millis(10)).await;
        });
    }

    #[test]
    fn test_handle_peers_learns_unknown_peer() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_, pk1) = new_signer_and_pk(1);
            let (mut s2_signer, pk2) = new_signer_and_pk(2);

            oracle.track(0, Set::try_from([tracker_pk.clone(), pk1.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let pk2_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2002);
            let pk2_timestamp = context.current().epoch_millis();
            let pk2_info = new_peer_info(
                &mut s2_signer,
                &ip_namespace,
                pk2_addr,
                pk2_timestamp,
                Some(pk2.clone()),
                false,
            );

            let set1: Set<_> = [tracker_pk.clone(), pk1.clone(), pk2.clone()]
                .try_into()
                .unwrap();
            oracle.track(1, set1.clone());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox_s1, mut peer_receiver_s1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_s1.clone()).await;
            mailbox.peers(pk1.clone(), vec![pk2_info.clone()]);
            context.sleep(Duration::from_millis(10)).await;

            let _r2 = connect_to_peer(&mailbox, &pk2, new_peer_mailbox()).await;

            // Act as if pk1 received a bit vector where pk2 is not known.
            let mut bv = BitMap::zeroes(set1.len() as u64);
            let idx_tracker_in_set1 = set1.iter().position(|p| p == &tracker_pk).unwrap();
            let idx_pk1_in_set1 = set1.iter().position(|p| p == &pk1).unwrap();
            bv.set(idx_tracker_in_set1 as u64, true);
            bv.set(idx_pk1_in_set1 as u64, true);
            mailbox.bit_vec(pk1.clone(), types::BitVec { index: 1, bits: bv });
            match peer_receiver_s1.recv().await {
                Some(peer::Message::Peers(received_peers_info)) => {
                    assert_eq!(received_peers_info.len(), 1);
                    let received_pk2_info = &received_peers_info[0];
                    assert_eq!(received_pk2_info.public_key, pk2);
                    assert_eq!(received_pk2_info.ingress, Ingress::Socket(pk2_addr));
                    assert_eq!(received_pk2_info.timestamp, pk2_timestamp);
                }
                _ => panic!("pk1 did not receive expected Info for pk2",),
            }
        });
    }

    #[test]
    fn test_handle_peers_rejects_older_info_for_known_peer() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let ts_new = context.current().epoch_millis();
            let ts_old = ts_new.saturating_sub(100);

            let (_, pk1) = new_signer_and_pk(1);
            let (mut s2_signer, pk2) = new_signer_and_pk(2);

            let peer_set_0_peers: Set<_> = [tracker_pk.clone(), pk1.clone(), pk2.clone()]
                .try_into()
                .unwrap();
            oracle.track(0, peer_set_0_peers.clone());
            context.sleep(Duration::from_millis(10)).await;

            let pk2_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2002);
            let pk2_info_initial = new_peer_info(
                &mut s2_signer,
                &ip_namespace,
                pk2_addr,
                ts_new,
                Some(pk2.clone()),
                false,
            );

            let (peer_mailbox_s1, mut peer_receiver_s1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_s1.clone()).await;

            // Connect to pk2
            let _r2 = connect_to_peer(&mailbox, &pk2, new_peer_mailbox()).await;

            mailbox.peers(pk1.clone(), vec![pk2_info_initial.clone()]);
            context.sleep(Duration::from_millis(10)).await;

            let pk2_info_older = new_peer_info(
                &mut s2_signer,
                &ip_namespace,
                pk2_addr,
                ts_old,
                Some(pk2.clone()),
                false,
            );
            mailbox.peers(pk1.clone(), vec![pk2_info_older]);
            context.sleep(Duration::from_millis(10)).await;

            let mut knowledge_for_set0 = BitMap::zeroes(peer_set_0_peers.len() as u64);
            let idx_tracker_in_set0 = peer_set_0_peers.position(&tracker_pk).unwrap();
            let idx_pk1_in_set0 = peer_set_0_peers.position(&pk1).unwrap();
            knowledge_for_set0.set(idx_tracker_in_set0 as u64, true);
            knowledge_for_set0.set(idx_pk1_in_set0 as u64, true);

            let bit_vec_from_pk1 = types::BitVec {
                index: 0,
                bits: knowledge_for_set0,
            };
            mailbox.bit_vec(pk1.clone(), bit_vec_from_pk1);

            match peer_receiver_s1.recv().await {
                Some(peer::Message::Peers(received_peers_info)) => {
                    assert_eq!(received_peers_info.len(), 1);
                    let received_pk2_info = &received_peers_info[0];
                    assert_eq!(received_pk2_info.public_key, pk2);
                    assert_eq!(received_pk2_info.timestamp, ts_new);
                }
                _ => panic!("pk1 did not receive Info as expected"),
            }
        });
    }

    #[test]
    fn test_listenable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (peer_signer, peer_pk) = new_signer_and_pk(0);
            let (_peer_signer2, peer_pk2) = new_signer_and_pk(1);
            let (_peer_signer3, peer_pk3) = new_signer_and_pk(2);
            let cfg_initial = default_test_config(&context, peer_signer, Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            // None listenable because not registered
            assert!(!mailbox.acceptable(peer_pk.clone()).await);
            assert!(!mailbox.acceptable(peer_pk2.clone()).await);
            assert!(!mailbox.acceptable(peer_pk3.clone()).await);

            oracle.track(
                0,
                Set::try_from([peer_pk.clone(), peer_pk2.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Not listenable because self
            assert!(!mailbox.acceptable(peer_pk).await);
            // Listenable because registered
            assert!(mailbox.acceptable(peer_pk2).await);
            // Not listenable because not registered
            assert!(!mailbox.acceptable(peer_pk3).await);
        });
    }

    #[test]
    fn test_listen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_peer_signer, peer_pk) = new_signer_and_pk(1);

            let reservation = mailbox.listen(peer_pk.clone()).await;
            assert!(reservation.is_none());

            oracle.track(0, Set::try_from([peer_pk.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await; // Allow register to process

            assert!(mailbox.acceptable(peer_pk.clone()).await);

            let reservation = mailbox.listen(peer_pk.clone()).await;
            assert!(reservation.is_some());

            assert!(!mailbox.acceptable(peer_pk.clone()).await);

            let failed_reservation = mailbox.listen(peer_pk.clone()).await;
            assert!(failed_reservation.is_none());

            drop(reservation.unwrap());
            context.sleep(Duration::from_millis(1_010)).await; // Allow release and rate limit to pass

            let reservation_after_release = mailbox.listen(peer_pk.clone()).await;
            assert!(reservation_after_release.is_some());
        });
    }

    #[test]
    fn test_dialable_message() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_boot_signer, boot_pk) = new_signer_and_pk(99);
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
            let cfg_initial = default_test_config(
                &context,
                PrivateKey::from_seed(0),
                vec![(boot_pk.clone(), boot_addr.into())],
            );
            let TestHarness { mailbox, .. } = setup_actor(context.child("actor"), cfg_initial);

            let dialable_peers = mailbox.dialable().await;
            assert_eq!(dialable_peers.peers.len(), 1);
            assert_eq!(dialable_peers.peers[0], boot_pk);
        });
    }

    #[test]
    fn test_secondary_peers_are_connectable_but_not_primary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let mut subscription = oracle.subscribe().await;

            let (_primary_signer, primary_pk) = new_signer_and_pk(1);
            let (mut secondary_signer, secondary_pk) = new_signer_and_pk(2);
            oracle.track(
                0,
                TrackedPeers::new(
                    Set::try_from([primary_pk.clone()]).unwrap(),
                    Set::try_from([secondary_pk.clone()]).unwrap(),
                ),
            );

            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 0);
            assert_eq!(update.latest.primary.len(), 1);
            assert!(update.latest.primary.position(&primary_pk).is_some());
            assert!(update.latest.primary.position(&secondary_pk).is_none());
            assert_eq!(
                update.latest.secondary,
                Set::try_from([secondary_pk.clone()]).unwrap()
            );
            assert_eq!(update.all.primary, update.latest.primary);
            assert_eq!(
                update.all.secondary,
                Set::try_from([secondary_pk.clone()]).unwrap()
            );
            assert!(mailbox.acceptable(secondary_pk.clone()).await);

            let secondary_info = new_peer_info(
                &mut secondary_signer,
                &ip_namespace,
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9002),
                context.current().epoch_millis(),
                Some(secondary_pk.clone()),
                false,
            );
            let _primary = connect_to_peer(&mailbox, &primary_pk, new_peer_mailbox()).await;
            mailbox.peers(primary_pk.clone(), vec![secondary_info]);
            context.sleep(Duration::from_millis(10)).await;
            let updated = format!("actor_directory_updates_total{{peer=\"{secondary_pk}\"}} 1");
            assert!(
                context.encode().lines().any(|line| line == updated),
                "secondary record must be updated"
            );

            let dialable = mailbox.dialable().await;
            assert!(!dialable.peers.iter().any(|peer| peer == &secondary_pk));
        });
    }

    #[test]
    fn test_overlapping_primary_secondary_no_duplicate_in_subscription() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Same key in both sets; deduplicated as primary only.
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let mut subscription = oracle.subscribe().await;

            let (_signer, pk) = new_signer_and_pk(1);
            oracle.track(
                0,
                TrackedPeers::new(
                    Set::try_from([pk.clone()]).unwrap(),
                    Set::try_from([pk.clone()]).unwrap(),
                ),
            );

            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 0);
            assert_eq!(update.latest.primary.len(), 1);
            assert!(update.latest.primary.position(&pk).is_some());
            assert!(
                update.latest.secondary.is_empty(),
                "overlap peer is deduplicated as primary only"
            );
            assert_eq!(update.all.primary, update.latest.primary);
            assert!(
                update.all.secondary.is_empty(),
                "aggregate secondary excludes keys that are primary"
            );
            assert!(mailbox.acceptable(pk).await);
        });
    }

    #[test]
    fn test_dial_message() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_boot_signer, boot_pk) = new_signer_and_pk(99);
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
            let cfg_initial = default_test_config(
                &context,
                PrivateKey::from_seed(0),
                vec![(boot_pk.clone(), boot_addr.into())],
            );

            let TestHarness { mailbox, .. } = setup_actor(context.child("actor"), cfg_initial);

            let reservation = mailbox.dial(boot_pk.clone()).await;
            assert!(reservation.is_some());
            if let Some(res) = reservation {
                match res.metadata() {
                    crate::authenticated::discovery::actors::tracker::Metadata::Dialer(
                        pk,
                        addr,
                    ) => {
                        assert_eq!(pk, &boot_pk);
                        assert_eq!(*addr, Ingress::Socket(boot_addr));
                    }
                    _ => panic!("Expected Dialer metadata"),
                }
            }

            let (_unknown_signer, unknown_pk) = new_signer_and_pk(100);
            let no_reservation = mailbox.dial(unknown_pk).await;
            assert!(no_reservation.is_none());
        });
    }

    #[test]
    fn test_bitvec_kill_on_length_mismatch() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_signer1, pk1) = new_signer_and_pk(1);
            let (_signer2, pk2) = new_signer_and_pk(2);
            oracle.track(
                0,
                Set::try_from([tracker_pk, pk1.clone(), pk2.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _reservation = connect_to_peer(&mailbox, &pk1, peer_mailbox).await;
            let invalid_bit_vec = types::BitVec {
                index: 0,
                bits: BitMap::ones(2),
            };
            mailbox.bit_vec(pk1.clone(), invalid_bit_vec);
            assert!(matches!(
                peer_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
        });
    }

    #[test]
    fn test_bit_vec_comprehensive() {
        // Combines and clarifies parts of the old test_bit_vec
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg_initial = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (mut signer1, peer1_pk) = new_signer_and_pk(1);
            let (_signer2, peer2_pk) = new_signer_and_pk(2);

            // --- Initial Connect for unauthorized peer ---
            let (peer_mailbox1, mut peer_receiver1) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(peer1_pk.clone(), peer_mailbox1.clone(), false)
                    .await
                    .is_none(),
                "unauthorized peer should not receive a greeting"
            );
            assert!(
                !matches!(
                    peer_receiver1.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "connect rejection is signaled by a missing greeting"
            );

            // --- Register set 0, then Construct for authorized peer1 ---
            let set0_peers: Set<_> = [tracker_pk.clone(), peer1_pk.clone(), peer2_pk.clone()]
                .try_into()
                .unwrap();
            oracle.track(0, set0_peers.clone());
            context.sleep(Duration::from_millis(10)).await;

            let _r1 = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox1.clone()).await;

            mailbox.construct(peer1_pk.clone());
            let bit_vec0 = match peer_receiver1.recv().await {
                Some(peer::Message::BitVec(bv)) => bv,
                _ => panic!("Expected BitVec for set 0"),
            };
            assert_eq!(bit_vec0.index, 0);
            assert_eq!(bit_vec0.bits.len(), set0_peers.len() as u64);
            let tracker_idx_s0 = set0_peers.iter().position(|p| p == &tracker_pk).unwrap();
            assert!(
                bit_vec0.bits.get(tracker_idx_s0 as u64),
                "Tracker should know itself in set 0"
            );

            // --- Peer1 sends its info, tracker learns it, Construct reflects this ---
            let peer1_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            let peer1_ts = context.current().epoch_millis();
            let peer1_info = new_peer_info(
                &mut signer1,
                &ip_namespace,
                peer1_addr,
                peer1_ts,
                Some(peer1_pk.clone()),
                false,
            );
            mailbox.peers(peer1_pk.clone(), vec![peer1_info]);
            context.sleep(Duration::from_millis(10)).await;

            mailbox.construct(peer1_pk.clone());
            let bit_vec0_updated = match peer_receiver1.recv().await {
                Some(peer::Message::BitVec(bv)) => bv,
                _ => panic!("Expected updated BitVec for set 0"),
            };
            let peer1_idx_s0 = set0_peers.iter().position(|p| p == &peer1_pk).unwrap();
            assert!(bit_vec0_updated.bits.get(tracker_idx_s0 as u64));
            assert!(
                bit_vec0_updated.bits.get(peer1_idx_s0 as u64),
                "Tracker should know peer1 in set 0 after Peers msg"
            );

            // --- Peer1 sends BitVec for set 0, indicating it only knows tracker ---
            // Tracker should respond with Info for peer1_pk (as it just learned it)
            let mut peer1_knowledge_s0 = BitMap::zeroes(set0_peers.len() as u64);
            peer1_knowledge_s0.set(tracker_idx_s0 as u64, true); // Peer1 knows tracker
            mailbox.bit_vec(
                peer1_pk.clone(),
                types::BitVec {
                    index: 0,
                    bits: peer1_knowledge_s0,
                },
            );

            match peer_receiver1.recv().await {
                Some(peer::Message::Peers(infos)) => {
                    assert_eq!(infos.len(), 1, "Expected 1 Info (for peer1)");
                    assert_eq!(infos[0].public_key, peer1_pk);
                    assert_eq!(infos[0].ingress, peer1_addr.into());
                }
                _ => panic!("Expected Peers message from tracker"),
            }

            // --- Set eviction and peer killing ---
            let (_signer3, peer3_pk) = new_signer_and_pk(3);
            let set1_peers: Set<_> = [tracker_pk.clone(), peer2_pk.clone()].try_into().unwrap(); // New set without peer1
            oracle.track(1, set1_peers.clone());
            context.sleep(Duration::from_millis(10)).await;

            let set2_peers: Set<_> = [tracker_pk.clone(), peer3_pk.clone()].try_into().unwrap(); // Another new set without peer1
            oracle.track(2, set2_peers.clone()); // This should evict set 0 (max_sets = 2)
            context.sleep(Duration::from_millis(10)).await;

            // Peer1 was only in set 0, which is now evicted.
            assert!(
                matches!(peer_receiver1.recv().await, Some(peer::Message::Kill)),
                "Peer1 should be killed after its only set was evicted"
            );

            // Peer2 is in set1 (still active)
            let (peer_mailbox2, mut peer_receiver2) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let _r2 = connect_to_peer(&mailbox, &peer2_pk, peer_mailbox2.clone()).await;

            // Run this several times since the bitvec given may have index 1 or 2.
            let mut indices = HashSet::new();
            for _ in 0..100 {
                mailbox.construct(peer2_pk.clone());
                let Some(peer::Message::BitVec(bv)) = peer_receiver2.recv().await else {
                    panic!("Unexpected message type");
                };
                indices.insert(bv.index);
            }
            assert!(indices.contains(&1));
            assert!(indices.contains(&2));
            assert_eq!(indices.len(), 2);
        });
    }

    #[test]
    fn test_bit_vec_reply_samples_every_candidate() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            cfg.peer_gossip_max_count = 1;
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            // Track a set with three candidates besides the requester
            let (_signer1, peer1_pk) = new_signer_and_pk(1);
            let (mut signer2, peer2_pk) = new_signer_and_pk(2);
            let (mut signer3, peer3_pk) = new_signer_and_pk(3);
            let peers: Set<_> = [
                tracker_pk.clone(),
                peer1_pk.clone(),
                peer2_pk.clone(),
                peer3_pk.clone(),
            ]
            .try_into()
            .unwrap();
            oracle.track(0, peers.clone());
            context.sleep(Duration::from_millis(10)).await;

            // Connect the requester and teach the tracker the other peers' addresses
            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(8));
            let _r1 = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox).await;
            let ts = context.current().epoch_millis();
            let infos = [(&mut signer2, 2002), (&mut signer3, 2003)]
                .into_iter()
                .map(|(signer, port)| {
                    new_peer_info(
                        signer,
                        &ip_namespace,
                        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                        ts,
                        None,
                        false,
                    )
                })
                .collect();
            mailbox.peers(peer1_pk.clone(), infos);
            context.sleep(Duration::from_millis(10)).await;
            let _r2 = connect_to_peer(&mailbox, &peer2_pk, new_peer_mailbox()).await;
            let _r3 = connect_to_peer(&mailbox, &peer3_pk, new_peer_mailbox()).await;

            // Request repeatedly with a bit vector that marks nothing as known. Each reply
            // is capped at one record, so every candidate must be sampled over time.
            let mut seen = HashSet::new();
            for _ in 0..100 {
                mailbox.bit_vec(
                    peer1_pk.clone(),
                    types::BitVec {
                        index: 0,
                        bits: BitMap::zeroes(peers.len() as u64),
                    },
                );
                let Some(peer::Message::Peers(reply)) = peer_receiver.recv().await else {
                    panic!("expected Peers reply");
                };
                assert_eq!(reply.len(), 1);
                seen.insert(reply[0].public_key.clone());
            }
            for expected in [&tracker_pk, &peer2_pk, &peer3_pk] {
                assert!(seen.contains(expected), "{expected:?} was never sampled");
            }
        });
    }

    /// How the relay's connection is ended before it gossips.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Cut {
        None,
        Block,
        BitVecMismatch,
        BlockExpired,
    }

    /// Returns the address dialed for a target after a cut relay gossips a newer record for it.
    fn dial_after_cut_relay(cut: Cut, old: SocketAddr, new: SocketAddr) -> Ingress {
        deterministic::Runner::default().start(|context| async move {
            let cfg = default_test_config(&context, PrivateKey::from_seed(0), Vec::new());
            let block_duration = cfg.block_duration;
            let TestHarness {
                mailbox,
                mut oracle,
                ip_namespace,
                tracker_pk,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, honest_pk) = new_signer_and_pk(1);
            let (_, relay_pk) = new_signer_and_pk(2);
            let (mut target_signer, target_pk) = new_signer_and_pk(3);
            let peers = [
                tracker_pk,
                honest_pk.clone(),
                relay_pk.clone(),
                target_pk.clone(),
            ];
            oracle.track(0, Set::try_from(peers).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let _honest = connect_to_peer(&mailbox, &honest_pk, new_peer_mailbox()).await;
            let (relay_mailbox, mut relay_receiver) =
                peer::Mailbox::new(context.child("relay_mailbox"), NZUsize!(1));
            let _relay = connect_to_peer(&mailbox, &relay_pk, relay_mailbox).await;
            let ts = context.current().epoch_millis();
            let info = new_peer_info(&mut target_signer, &ip_namespace, old, ts, None, false);
            mailbox.peers(honest_pk, vec![info]);

            match cut {
                Cut::None => {}
                Cut::Block | Cut::BlockExpired => {
                    crate::block_peer(&mut oracle, relay_pk.clone());
                }
                Cut::BitVecMismatch => {
                    let bits = BitMap::ones(1);
                    mailbox.bit_vec(relay_pk.clone(), types::BitVec { index: 0, bits });
                }
            }
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(
                matches!(
                    relay_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                cut != Cut::None,
                "relay must be killed by {cut:?}"
            );
            if cut == Cut::BlockExpired {
                context.sleep(block_duration).await;
                let mut blocked = crate::Blocker::blocked(&mut oracle);
                assert!(
                    blocked.next().await.unwrap().is_empty(),
                    "block must have expired"
                );
            }

            let info = new_peer_info(&mut target_signer, &ip_namespace, new, ts + 1, None, false);
            mailbox.peers(relay_pk, vec![info]);
            let reservation = mailbox
                .dial(target_pk)
                .await
                .expect("target must be dialable");
            let tracker::Metadata::Dialer(_, ingress) = reservation.metadata() else {
                panic!("dial must reserve a dialer");
            };
            ingress.clone()
        })
    }

    #[test]
    fn test_killed_connection_cannot_update_peers() {
        let old = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2001);
        let new = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2002);
        let cuts = [
            Cut::None,
            Cut::Block,
            Cut::BitVecMismatch,
            Cut::BlockExpired,
        ];
        let dialed = cuts.map(|cut| (cut, dial_after_cut_relay(cut, old, new)));
        let expected =
            cuts.map(|cut| (cut, Ingress::from(if cut == Cut::None { new } else { old })));
        assert_eq!(dialed, expected);
    }
}
