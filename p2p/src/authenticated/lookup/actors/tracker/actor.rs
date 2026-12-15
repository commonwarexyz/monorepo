use super::{
    Config,
    directory::{self, Directory},
    ingress::{Mailbox, Message, Oracle},
};
use crate::{
    PeerSetUpdate,
    authenticated::{
        Pairs, Suite,
        dialing::{Mailboxes, Pair, Teardown},
        lookup::actors::{listener, peer, tracker::ingress::Releaser},
    },
};
use commonware_actor::mailbox;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Spawner, spawn_cell,
};
use commonware_utils::{
    Array,
    channel::{fallible::FallibleExt, mpsc, ring},
    ordered::Set,
};
use rand_core::Rng;
use tracing::debug;

/// The tracker actor that manages peer discovery and connection reservations.
pub struct Actor<E: Spawner + Rng + Clock + RuntimeMetrics, N: Array, S> {
    context: ContextCell<E>,

    /// The mailbox for the actor.
    ///
    /// We use this to support sending a [`Message::Release`] message to the actor
    /// during [`Drop`].
    receiver: mailbox::Receiver<Message<N, S>>,

    /// The mailbox for the listener.
    listener: listener::Mailbox,

    /// Tracks peer sets and peer connectivity information.
    directory: Directory<E, N, S>,

    /// The mailboxes of each peer's connection and of the connection that replaces it.
    mailboxes: Mailboxes<N, peer::Mailbox>,

    /// Subscribers to peer set updates.
    subscribers: Vec<mpsc::UnboundedSender<PeerSetUpdate<N>>>,

    /// Subscribers to the set of blocked peers.
    blocked_subscribers: Vec<ring::Sender<Set<N>>>,
}

impl<E: Spawner + Rng + Clock + RuntimeMetrics, N: Array, S: Suite> Actor<E, N, S> {
    /// Create a new tracker [Actor] from the given `context` and `cfg`. `pairs` tells which
    /// suites the handshake of the network runs one connection under.
    pub fn new(context: E, cfg: Config<N>, pairs: Pairs<S>) -> (Self, Mailbox<N, S>, Oracle<N, S>) {
        // General initialization
        let directory_cfg = directory::Config {
            max_sets: cfg.tracked_peer_sets,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            bypass_ip_check: cfg.bypass_ip_check,
            block_duration: cfg.block_duration,
        };

        // Create the mailboxes
        let (sender, receiver) = mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        let local = cfg.name;
        let oracle = Oracle::new(sender.clone(), local.clone(), cfg.max_peers_per_set);
        let releaser = Releaser::new(sender.clone());

        // Create the directory
        let directory = Directory::init(
            context.child("directory"),
            local,
            directory_cfg,
            releaser,
            pairs,
        );

        (
            Self {
                context: ContextCell::new(context),
                receiver,
                directory,
                listener: cfg.listener,
                mailboxes: Mailboxes::new(),
                subscribers: Vec::new(),
                blocked_subscribers: Vec::new(),
            },
            Mailbox::new(sender),
            oracle,
        )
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
                    let _ = self.listener.set(self.directory.listenable());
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
    fn handle_msg(&mut self, msg: Message<N, S>) {
        match msg {
            Message::Register { index, peers } => {
                // Identify peers whose connection state should be torn down.
                let Some(kill_peers) = self.directory.track(index, peers) else {
                    return;
                };

                // Kill active peers no longer in any tracked peer set, whose addresses changed, or
                // whose suite was evicted.
                for peer in kill_peers {
                    self.teardown(&peer);
                }

                // Send the updated listenable IPs to the listener.
                let _ = self.listener.set(self.directory.listenable());

                // Notify all subscribers about the new peer set
                let update = self
                    .directory
                    .latest_update()
                    .expect("latest update missing after successful track");
                self.subscribers
                    .retain(|subscriber| subscriber.send_lossy(update.clone()));
            }
            Message::Overwrite { peers } => {
                let mut any_changed = false;
                for (name, address) in peers {
                    // Update the peer address.
                    if !self.directory.overwrite(&name, address) {
                        continue;
                    }
                    any_changed = true;

                    // Kill the existing connection since it was established to the old address.
                    self.kill_peer(&name);
                }

                // Send the updated listenable IPs to the listener (if any changes occurred).
                if any_changed {
                    let _ = self.listener.set(self.directory.listenable());
                }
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
                name,
                own,
                peer,
                responder,
            } => {
                // Drop responder if peer is not eligible
                if !self.directory.eligible(&name) {
                    return;
                }

                // Promote the reservation unless the peer sets tracked now refuse it.
                let result = self.directory.connect(&name, own);
                if !self.mailboxes.connect(name, result, peer) {
                    return;
                }
                let _ = responder.send(());
            }
            Message::Routed { name, id } => {
                // Close the old connection, whichever end dialed, once this end's router has
                // installed its replacement. Only a replacement still pending retires it, not a
                // session nor a replacement the tracker withdrew or promoted.
                let slot = self.directory.slot(&name, id);
                if let Some(replaced) = self.mailboxes.routed(&name, slot) {
                    replaced.kill();
                }
            }
            Message::Dialable { responder } => {
                let _ = responder.send(self.directory.dialable());
            }
            Message::Dial { name, reservation } => {
                let _ = reservation.send(self.directory.dial(&name));
            }
            Message::Acceptable {
                name,
                source_ip,
                responder,
            } => {
                let _ = responder.send(self.directory.acceptable(&name, source_ip));
            }
            Message::Listen {
                name,
                source_ip,
                suite,
                own,
                decision,
                reservation,
            } => {
                let pair = Pair {
                    own: Some(own),
                    peer: suite,
                };
                let _ = reservation.send(self.directory.listen(&name, source_ip, pair, &decision));
            }
            Message::Block { name } => {
                // Block the peer
                if self.directory.block(&name) {
                    self.notify_blocked();

                    // Send the updated listenable IPs to the listener.
                    let _ = self.listener.set(self.directory.listenable());
                }

                // Kill the peer if we're connected to it
                self.kill_peer(&name);
            }
            Message::SubscribeBlocked { sender } => {
                // Start the subscriber from the current blocked set rather than
                // the next change.
                if sender.send_lossy(self.directory.blocked_peers()) {
                    self.blocked_subscribers.push(sender);
                }
            }
            Message::Release { metadata, id } => {
                let peer = metadata.name().clone();
                let session = self.directory.release(metadata, id);
                self.mailboxes.release(peer, session);
            }
        }
    }

    /// Closes the connections of a peer that the directory no longer allows.
    fn teardown(&mut self, name: &N) {
        let teardown = self.directory.teardown(name);
        for peer in self.mailboxes.take(name, teardown) {
            peer.kill();
        }
    }

    /// Closes every connection of a peer.
    fn kill_peer(&mut self, name: &N) {
        for peer in self.mailboxes.take(name, Teardown::ALL) {
            peer.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AddressableManager, AddressedPeerSet, Ingress, Provider, TrackedPeers,
        authenticated::lookup::actors::{peer, tracker::Reservation},
    };
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{
        Clock, Runner, Supervisor as _,
        deterministic::{self},
    };
    use commonware_utils::{
        NZUsize,
        ordered::{Map, Set},
    };
    use futures::{FutureExt, StreamExt};
    use rstest::rstest;
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };

    // Test Configuration Setup
    fn test_config<C: Signer>(
        signer: C,
        bypass_ip_check: bool,
    ) -> (Config<C::PublicKey>, listener::Updates) {
        let (registered_ips_sender, registered_ips_receiver) = listener::Mailbox::new();
        (
            Config {
                name: signer.public_key(),
                mailbox_size: NZUsize!(1024),
                max_peers_per_set: 1024,
                tracked_peer_sets: NZUsize!(2),
                peer_connection_cooldown: Duration::from_millis(200),
                allow_private_ips: true,
                allow_dns: true,
                bypass_ip_check,
                listener: registered_ips_sender,
                block_duration: Duration::from_secs(100),
            },
            registered_ips_receiver,
        )
    }

    // Helper to create Ed25519 signer and public key
    fn new_signer_and_pk(seed: u64) -> (PrivateKey, PublicKey) {
        let signer = PrivateKey::from_seed(seed);
        let pk = signer.public_key();
        (signer, pk)
    }

    // Test Harness
    struct TestHarness {
        mailbox: Mailbox<PublicKey, ()>,
        oracle: Oracle<PublicKey, ()>,
    }

    fn setup_actor(
        runner_context: deterministic::Context,
        cfg_to_clone: Config<PublicKey>, // Pass by value to allow cloning
    ) -> TestHarness {
        // Actor::new takes ownership, so clone again if cfg_to_clone is needed later
        let (actor, mailbox, oracle) = Actor::new(runner_context, cfg_to_clone, |_, _| true);
        actor.start();

        TestHarness { mailbox, oracle }
    }

    #[test]
    fn test_connect_unauthorized_peer_is_refused() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness { mailbox, .. } = setup_actor(context.child("actor"), cfg);

            let (_unauth_signer, unauth_pk) = new_signer_and_pk(1);
            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));

            // Connect as listener
            assert!(
                !mailbox.connect(unauth_pk.clone(), (), peer_mailbox).await,
                "Unauthorized peer should be refused on Connect"
            );
        });
    }

    #[test]
    fn test_block_peer_standard_behavior() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_, pk) = new_signer_and_pk(1);
            let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let dialable = mailbox.dialable().await;
            assert!(dialable.peers.iter().any(|peer| peer == &pk));

            crate::block_peer(&mut oracle, pk.clone());
            context.sleep(Duration::from_millis(10)).await;

            let dialable = mailbox.dialable().await;
            assert!(!dialable.peers.iter().any(|peer| peer == &pk));
        });
    }

    #[test]
    fn test_blocked_subscription_tracks_block_and_expiry() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let block_duration = cfg.block_duration;
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg);

            let (_, pk) = new_signer_and_pk(1);
            let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr.into())]).unwrap(),
            );

            // A new subscription starts with the current, empty set.
            let mut blocked = crate::Blocker::blocked(&mut oracle);
            assert!(blocked.next().await.unwrap().iter().next().is_none());

            // Blocking publishes the peer.
            crate::block_peer(&mut oracle, pk.clone());
            assert_eq!(
                blocked
                    .next()
                    .await
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                vec![pk.clone()]
            );

            // Blocking an already blocked peer changes nothing, so nothing is published,
            // while a subscriber that joins now starts from the current set.
            crate::block_peer(&mut oracle, pk.clone());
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
                vec![pk]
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
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_, pk1) = new_signer_and_pk(1);
            let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk1.clone(), addr.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;

            let dialable = mailbox.dialable().await;
            assert!(!dialable.peers.iter().any(|peer| peer == &pk1));

            crate::block_peer(&mut oracle, pk1.clone());
            context.sleep(Duration::from_millis(10)).await;

            let dialable = mailbox.dialable().await;
            assert!(!dialable.peers.iter().any(|peer| peer == &pk1));
        });
    }

    #[test]
    fn test_block_peer_non_existent_is_noop() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg_initial);

            let (_s1_signer, pk_non_existent) = new_signer_and_pk(100);

            crate::block_peer(&mut oracle, pk_non_existent);
            context.sleep(Duration::from_millis(10)).await;
        });
    }

    #[test]
    fn test_listenable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (peer_signer, peer_pk) = new_signer_and_pk(1);
            let peer_addr = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 1001);
            let (_peer_signer2, peer_pk2) = new_signer_and_pk(2);
            let peer_addr2 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 1002);
            let (_peer_signer3, peer_pk3) = new_signer_and_pk(3);
            let peer_addr3 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 3).into(), 1003);
            let (cfg_initial, _) = test_config(peer_signer, false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            // None acceptable because not registered
            assert!(
                mailbox
                    .acceptable(peer_pk.clone(), peer_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(
                mailbox
                    .acceptable(peer_pk2.clone(), peer_addr2.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(
                mailbox
                    .acceptable(peer_pk3.clone(), peer_addr3.ip())
                    .await
                    .peer()
                    .is_empty()
            );

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (peer_pk.clone(), peer_addr.into()),
                    (peer_pk2.clone(), peer_addr2.into()),
                ])
                .unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Not acceptable because self
            assert!(
                mailbox
                    .acceptable(peer_pk, peer_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            // Acceptable because registered with correct IP
            assert!(
                !mailbox
                    .acceptable(peer_pk2.clone(), peer_addr2.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            // Not acceptable with wrong IP
            assert!(
                mailbox
                    .acceptable(peer_pk2, peer_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            // Not acceptable because not registered
            assert!(
                mailbox
                    .acceptable(peer_pk3, peer_addr3.ip())
                    .await
                    .peer()
                    .is_empty()
            );
        });
    }

    #[test]
    fn test_acceptable_bypass_ip_check() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (peer_signer, peer_pk) = new_signer_and_pk(1);
            let peer_addr = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 1001);
            let (_peer_signer2, peer_pk2) = new_signer_and_pk(2);
            let peer_addr2 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 1002);
            let (_peer_signer3, peer_pk3) = new_signer_and_pk(3);
            let peer_addr3 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 3).into(), 1003);

            // Create a tracker with bypass_ip_check=true (skips IP verification)
            let (cfg, _) = test_config(peer_signer, true);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            // Unknown peer is NOT acceptable (bypass_ip_check only skips IP check)
            assert!(
                mailbox
                    .acceptable(peer_pk3.clone(), peer_addr3.ip())
                    .await
                    .peer()
                    .is_empty(),
                "Unknown peer should not be acceptable"
            );

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (peer_pk.clone(), peer_addr.into()),
                    (peer_pk2.clone(), peer_addr2.into()),
                ])
                .unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // With bypass_ip_check=true, tracked peer with wrong IP is acceptable
            assert!(
                !mailbox
                    .acceptable(peer_pk2.clone(), peer_addr.ip())
                    .await
                    .peer()
                    .is_empty(),
                "Registered peer with wrong IP should be acceptable with bypass_ip_check=true"
            );

            // Self is still not acceptable
            assert!(
                mailbox
                    .acceptable(peer_pk.clone(), peer_addr.ip())
                    .await
                    .peer()
                    .is_empty(),
                "Self should not be acceptable"
            );

            // Block peer_pk2 and verify it's not acceptable
            crate::block_peer(&mut oracle, peer_pk2.clone());
            context.sleep(Duration::from_millis(10)).await;

            assert!(
                mailbox
                    .acceptable(peer_pk2.clone(), peer_addr2.ip())
                    .await
                    .peer()
                    .is_empty(),
                "Blocked peer should not be acceptable"
            );
        });
    }

    #[test]
    fn test_listen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            let (_peer_signer, peer_pk) = new_signer_and_pk(1);
            let peer_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8080);

            let reservation = mailbox
                .accept(peer_pk.clone(), peer_addr.ip(), (), ())
                .await;
            assert!(reservation.is_none());

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(peer_pk.clone(), peer_addr.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await; // Allow register to process

            assert!(
                !mailbox
                    .acceptable(peer_pk.clone(), peer_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );

            let reservation = mailbox
                .accept(peer_pk.clone(), peer_addr.ip(), (), ())
                .await;
            assert!(reservation.is_some());

            assert!(
                mailbox
                    .acceptable(peer_pk.clone(), peer_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );

            let failed_reservation = mailbox
                .accept(peer_pk.clone(), peer_addr.ip(), (), ())
                .await;
            assert!(failed_reservation.is_none());

            drop(reservation.unwrap());
            context.sleep(Duration::from_millis(1_010)).await; // Allow release and rate limit to pass

            let reservation_after_release = mailbox
                .accept(peer_pk.clone(), peer_addr.ip(), (), ())
                .await;
            assert!(reservation_after_release.is_some());
        });
    }

    #[test]
    fn test_dialable_message() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_boot_signer, boot_pk) = new_signer_and_pk(99);
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(boot_pk.clone(), boot_addr.into())]).unwrap(),
            );

            let dialable = mailbox.dialable().await;
            assert_eq!(dialable.peers.len(), 1);
            assert_eq!(dialable.peers[0], boot_pk);
        });
    }

    #[test]
    fn test_dial_message() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_boot_signer, boot_pk) = new_signer_and_pk(99);
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
            let (cfg_initial, _) = test_config(PrivateKey::from_seed(0), false);

            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg_initial);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(boot_pk.clone(), boot_addr.into())]).unwrap(),
            );

            let result = mailbox.dial(boot_pk.clone()).await;
            assert!(result.is_some());
            if let Some((res, ingress, _)) = result {
                match res.metadata() {
                    crate::authenticated::lookup::actors::tracker::Metadata::Dialer(pk) => {
                        assert_eq!(pk, &boot_pk);
                    }
                    _ => panic!("Expected Dialer metadata"),
                }
                assert_eq!(ingress, Ingress::Socket(boot_addr));
            }

            let (_unknown_signer, unknown_pk) = new_signer_and_pk(100);
            let no_reservation = mailbox.dial(unknown_pk).await;
            assert!(no_reservation.is_none());
        });
    }

    #[test]
    fn test_secondary_peers_are_acceptable_but_not_primary_or_dialable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let mut subscription = oracle.subscribe().await;

            let (_primary_signer, primary_pk) = new_signer_and_pk(1);
            let primary_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9001);
            let (_secondary_signer, secondary_pk) = new_signer_and_pk(2);
            let secondary_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9002);

            oracle.track(
                0,
                TrackedPeers::new(
                    Map::<_, crate::Address>::try_from([(primary_pk.clone(), primary_addr.into())])
                        .unwrap(),
                    Map::<_, crate::Address>::try_from([(
                        secondary_pk.clone(),
                        secondary_addr.into(),
                    )])
                    .unwrap(),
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

            let dialable = mailbox.dialable().await;
            assert!(dialable.peers.iter().any(|peer| peer == &primary_pk));
            assert!(!dialable.peers.iter().any(|peer| peer == &secondary_pk));
            assert!(mailbox.dial(secondary_pk.clone()).await.is_none());
            assert!(
                !mailbox
                    .acceptable(secondary_pk, secondary_addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
        });
    }

    #[test]
    fn test_overlapping_primary_secondary_no_duplicate_in_subscription() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Duplicate key across primary/secondary maps; deduplicated as primary only.
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let mut subscription = oracle.subscribe().await;

            let (_signer, pk) = new_signer_and_pk(1);
            let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9001);
            oracle.track(
                0,
                TrackedPeers::new(
                    Map::<_, crate::Address>::try_from([(pk.clone(), addr.into())]).unwrap(),
                    Map::<_, crate::Address>::try_from([(pk.clone(), addr.into())]).unwrap(),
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

            let dialable = mailbox.dialable().await;
            assert!(dialable.peers.iter().any(|peer| peer == &pk));
            assert!(!mailbox.acceptable(pk, addr.ip()).await.peer().is_empty());
        });
    }

    #[test]
    fn test_block_clears_peer_mailbox_and_only_kills_once() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // 1) Setup actor
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            // 2) Register & connect an authorized peer
            let (_peer_signer, peer_pk) = new_signer_and_pk(1);
            let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(peer_pk.clone(), peer_addr.into())]).unwrap(),
            );
            // let the register take effect
            context.sleep(Duration::from_millis(10)).await;

            let reservation = mailbox
                .accept(peer_pk.clone(), peer_addr.ip(), (), ())
                .await;
            assert!(reservation.is_some());

            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(peer_pk.clone(), (), peer_mailbox).await);

            // 3) Block it → should see exactly one Kill
            crate::block_peer(&mut oracle, peer_pk.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert!(
                matches!(peer_rx.next().await, Some(peer::Message::Kill)),
                "connected peer must be killed on first Block"
            );

            // 4) Block again → mailbox was removed, so no new Kill
            crate::block_peer(&mut oracle, peer_pk.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert!(
                !matches!(
                    peer_rx.next().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "no kill after handle has been cleared"
            );
        });
    }

    #[test]
    fn test_register_disconnects_removed_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, my_pk) = new_signer_and_pk(0);
            let my_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);

            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 9001);
            let pk_2 = new_signer_and_pk(2).1;
            let addr_2 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9002);

            let (mut cfg, mut listener_receiver) = test_config(signer, false);
            cfg.tracked_peer_sets = NZUsize!(1);
            cfg.max_peers_per_set = 2;

            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            // Register set with myself and one other peer
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (my_pk.clone(), my_addr.into()),
                    (pk_1.clone(), addr_1.into()),
                ])
                .unwrap(),
            );
            // let the register take effect
            context.sleep(Duration::from_millis(10)).await;

            // Wait for a listener update
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&my_addr.ip()));
            assert!(registered_ips.contains(&addr_1.ip()));
            assert!(!registered_ips.contains(&addr_2.ip()));

            // Mark peer as connected
            let reservation = mailbox.accept(pk_1.clone(), addr_1.ip(), (), ()).await;
            assert!(reservation.is_some());

            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk_1.clone(), (), peer_mailbox).await);

            // Register another set which doesn't include first peer
            oracle.track(
                1,
                Map::<_, crate::Address>::try_from([(pk_2.clone(), addr_2.into())]).unwrap(),
            );

            // Wait for a listener update
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&my_addr.ip()));
            assert!(!registered_ips.contains(&addr_1.ip()));
            assert!(registered_ips.contains(&addr_2.ip()));

            // The first peer should have received a kill message because its
            // peer set was removed when `tracked_peer_sets` is 1.
            assert!(matches!(peer_rx.next().await, Some(peer::Message::Kill)),)
        });
    }

    #[test]
    fn test_register_keeps_connected_peer_present_across_rollover() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, _) = new_signer_and_pk(0);
            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 9001);
            let pk_2 = new_signer_and_pk(2).1;
            let addr_2 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9002);

            let (mut cfg, mut listener_receiver) = test_config(signer, false);
            cfg.tracked_peer_sets = NZUsize!(1);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk_1.clone(), addr_1.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_1.ip()));
            assert!(!registered_ips.contains(&addr_2.ip()));

            let reservation = mailbox
                .accept(pk_1.clone(), addr_1.ip(), (), ())
                .await
                .expect("peer should reserve");
            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk_1.clone(), (), peer_mailbox).await);

            oracle.track(
                1,
                Map::<_, crate::Address>::try_from([
                    (pk_1.clone(), addr_1.into()),
                    (pk_2.clone(), addr_2.into()),
                ])
                .unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_1.ip()));
            assert!(registered_ips.contains(&addr_2.ip()));

            assert!(
                !matches!(peer_rx.next().now_or_never(), Some(Some(peer::Message::Kill))),
                "connected peer present in the new set should not be killed when the old set rolls off"
            );
            assert_eq!(reservation.metadata().name(), &pk_1);
        });
    }

    #[test]
    fn test_reserved_removed_peer_rejected_on_connect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, _) = new_signer_and_pk(0);
            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 9001);
            let pk_2 = new_signer_and_pk(2).1;
            let addr_2 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9002);

            let (mut cfg, mut listener_receiver) = test_config(signer, false);
            cfg.tracked_peer_sets = NZUsize!(1);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk_1.clone(), addr_1.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_1.ip()));
            assert!(!registered_ips.contains(&addr_2.ip()));

            let reservation = mailbox
                .accept(pk_1.clone(), addr_1.ip(), (), ())
                .await
                .expect("peer should reserve");
            assert_eq!(reservation.metadata().name(), &pk_1);

            oracle.track(
                1,
                Map::<_, crate::Address>::try_from([(pk_2.clone(), addr_2.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_1.ip()));
            assert!(registered_ips.contains(&addr_2.ip()));

            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                !mailbox.connect(pk_1.clone(), (), peer_mailbox).await,
                "connect rejection is signaled by dropping the reply"
            );
        });
    }

    #[test]
    fn test_reserved_peer_refused_on_connect_after_tracked_address_change() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, _) = new_signer_and_pk(0);
            let pk = new_signer_and_pk(1).1;
            let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            let (mut cfg, mut listener_receiver) = test_config(signer, false);
            cfg.tracked_peer_sets = NZUsize!(2);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_a.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_a.ip()));

            let (reservation, ingress, _) =
                mailbox.dial(pk.clone()).await.expect("peer should reserve");
            assert_eq!(reservation.metadata().name(), &pk);
            assert_eq!(ingress, Ingress::Socket(addr_a));

            oracle.track(
                1,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_b.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_a.ip()));
            assert!(registered_ips.contains(&addr_b.ip()));

            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                !mailbox.connect(pk.clone(), (), peer_mailbox).await,
                "connect rejection is signaled by dropping the reply"
            );
        });
    }

    #[test]
    fn test_reserved_peer_refused_on_connect_after_overwrite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, _) = new_signer_and_pk(0);
            let pk = new_signer_and_pk(1).1;
            let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            let (cfg, mut listener_receiver) = test_config(signer, false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_a.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_a.ip()));

            let (reservation, ingress, _) =
                mailbox.dial(pk.clone()).await.expect("peer should reserve");
            assert_eq!(reservation.metadata().name(), &pk);
            assert_eq!(ingress, Ingress::Socket(addr_a));

            oracle.overwrite([(pk.clone(), addr_b.into())].try_into().unwrap());
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_a.ip()));
            assert!(registered_ips.contains(&addr_b.ip()));

            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                !mailbox.connect(pk.clone(), (), peer_mailbox).await,
                "connect rejection is signaled by dropping the reply"
            );
        });
    }

    #[test]
    fn test_stale_inbound_source_rejected_after_overwrite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, _) = new_signer_and_pk(0);
            let pk = new_signer_and_pk(1).1;
            let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            let (cfg, mut listener_receiver) = test_config(signer, false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            // Start a handshake from the peer's registered address.
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_a.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_a.ip()));
            let decision = mailbox.acceptable(pk.clone(), addr_a.ip()).await;
            assert!(!decision.pairs.is_empty());

            // Change the address while the handshake is in flight.
            oracle.overwrite([(pk.clone(), addr_b.into())].try_into().unwrap());
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_a.ip()));
            assert!(registered_ips.contains(&addr_b.ip()));

            // The listener hands back the original decision when reserving the peer.
            let reservation = mailbox
                .listen(pk.clone(), addr_a.ip(), (), (), decision)
                .await;
            assert!(
                reservation.is_none(),
                "the old source IP must fail the reservation check"
            );

            // A fresh handshake from the new address can reserve the same peer.
            let reservation = mailbox.accept(pk, addr_b.ip(), (), ()).await;
            assert!(reservation.is_some());
        });
    }

    #[test]
    fn test_overwrite_triggers_listener() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, my_pk) = new_signer_and_pk(0);
            let my_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);

            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 9001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 9002);

            let (cfg, mut listener_receiver) = test_config(signer, false);
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (my_pk.clone(), my_addr.into()),
                    (pk_1.clone(), addr_1.into()),
                ])
                .unwrap(),
            );

            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_1.ip()));
            assert!(!registered_ips.contains(&addr_2.ip()));

            oracle.overwrite([(pk_1.clone(), addr_2.into())].try_into().unwrap());

            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_1.ip()));
            assert!(registered_ips.contains(&addr_2.ip()));
        });
    }

    #[test]
    fn test_overwrite_via_oracle() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, pk) = new_signer_and_pk(1);
            let addr_1 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1002);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_1.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            let result = mailbox.dial(pk.clone()).await;
            assert!(result.is_some());
            let (_, ingress, _) = result.unwrap();
            assert_eq!(ingress, Ingress::Socket(addr_1));

            oracle.overwrite([(pk.clone(), addr_2.into())].try_into().unwrap());

            context.sleep(Duration::from_millis(1010)).await;

            let result = mailbox.dial(pk.clone()).await;
            assert!(result.is_some());
            let (_, ingress, _) = result.unwrap();
            assert_eq!(ingress, Ingress::Socket(addr_2));
        });
    }

    #[test]
    fn test_overwrite_blocked_peer_not_in_listenable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, my_pk) = new_signer_and_pk(0);
            let my_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);

            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 9001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 9002);

            let (cfg, mut listener_receiver) = test_config(signer, false);
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (my_pk.clone(), my_addr.into()),
                    (pk_1.clone(), addr_1.into()),
                ])
                .unwrap(),
            );

            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_1.ip()));

            crate::block_peer(&mut oracle, pk_1.clone());
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_1.ip()));

            oracle.overwrite([(pk_1.clone(), addr_2.into())].try_into().unwrap());

            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_1.ip()));
            assert!(!registered_ips.contains(&addr_2.ip()));
        });
    }

    #[test]
    fn test_overwrite_untracked_peer_silently_ignored() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness { mut oracle, .. } = setup_actor(context.child("actor"), cfg);

            let (_, pk) = new_signer_and_pk(1);
            let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);

            // Peer not in the directory is silently skipped (no error, no effect)
            oracle.overwrite([(pk, addr.into())].try_into().unwrap());
        });
    }

    #[test]
    fn test_overwrite_changes_acceptable_ip() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pk_1 = new_signer_and_pk(1).1;
            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 9001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 9002);

            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk_1.clone(), addr_1.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            assert!(
                !mailbox
                    .acceptable(pk_1.clone(), addr_1.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(
                mailbox
                    .acceptable(pk_1.clone(), addr_2.ip())
                    .await
                    .peer()
                    .is_empty()
            );

            oracle.overwrite([(pk_1.clone(), addr_2.into())].try_into().unwrap());

            assert!(
                mailbox
                    .acceptable(pk_1.clone(), addr_1.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(
                !mailbox
                    .acceptable(pk_1.clone(), addr_2.ip())
                    .await
                    .peer()
                    .is_empty()
            );
        });
    }

    #[test]
    fn test_overwrite_severs_existing_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, _) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, pk) = new_signer_and_pk(1);
            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_1.into())]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Establish connection
            let reservation = mailbox.accept(pk.clone(), addr_1.ip(), (), ()).await;
            assert!(reservation.is_some());

            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk.clone(), (), peer_mailbox).await);

            // Update address - should kill the connection
            oracle.overwrite([(pk.clone(), addr_2.into())].try_into().unwrap());

            // Peer should receive kill message
            assert!(matches!(peer_rx.next().await, Some(peer::Message::Kill)));
        });
    }

    #[test]
    fn test_add_set_severs_connection_on_address_change() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, mut listener_receiver) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, pk) = new_signer_and_pk(1);
            let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            // Register peer set with peer at address A
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_a.into())]).unwrap(),
            );
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(registered_ips.contains(&addr_a.ip()));

            // Establish connection to peer
            let reservation = mailbox.accept(pk.clone(), addr_a.ip(), (), ()).await;
            assert!(reservation.is_some());

            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk.clone(), (), peer_mailbox).await);

            // Register new peer set with same peer at address B
            oracle.track(
                1,
                Map::<_, crate::Address>::try_from([(pk.clone(), addr_b.into())]).unwrap(),
            );

            // Peer should receive Kill message (connection severed due to address change)
            assert!(matches!(peer_rx.next().await, Some(peer::Message::Kill)));

            // Verify listenable IPs updated to new address
            let registered_ips = listener_receiver.next().await.unwrap();
            assert!(!registered_ips.contains(&addr_a.ip()));
            assert!(registered_ips.contains(&addr_b.ip()));
        });
    }

    #[test]
    fn test_overwrite_batch_mixed_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (cfg, mut listener_receiver) = test_config(PrivateKey::from_seed(0), false);
            let TestHarness {
                mailbox,
                mut oracle,
                ..
            } = setup_actor(context.child("actor"), cfg);

            let (_, pk_tracked) = new_signer_and_pk(1);
            let (_, pk_unchanged) = new_signer_and_pk(2);
            let (_, pk_untracked) = new_signer_and_pk(3);

            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);
            let addr_unchanged = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)), 1003);

            // Register some peers
            oracle.track(
                0,
                Map::<_, crate::Address>::try_from([
                    (pk_tracked.clone(), addr_1.into()),
                    (pk_unchanged.clone(), addr_unchanged.into()),
                ])
                .unwrap(),
            );
            let _ = listener_receiver.next().await.unwrap();

            // Establish connection to pk_tracked
            let reservation = mailbox
                .accept(pk_tracked.clone(), addr_1.ip(), (), ())
                .await;
            assert!(reservation.is_some());
            let (tracked_mailbox, mut tracked_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk_tracked.clone(), (), tracked_mailbox)
                    .await
            );

            // Establish connection to pk_unchanged
            let reservation = mailbox
                .accept(pk_unchanged.clone(), addr_unchanged.ip(), (), ())
                .await;
            assert!(reservation.is_some());
            let (unchanged_mailbox, mut unchanged_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk_unchanged.clone(), (), unchanged_mailbox)
                    .await
            );

            // Call overwrite with mix of tracked+changed, tracked+unchanged, and unknown peers
            oracle.overwrite(
                [
                    (pk_tracked.clone(), addr_2.into()),
                    (pk_unchanged.clone(), addr_unchanged.into()),
                    (pk_untracked.clone(), addr_1.into()),
                ]
                .try_into()
                .unwrap(),
            );

            // Only tracked+changed peer (pk_tracked) gets killed
            assert!(matches!(tracked_rx.next().await, Some(peer::Message::Kill)));

            // Unchanged peer should NOT receive kill - verify the receiver has no pending messages.
            assert!(
                !matches!(
                    unchanged_rx.next().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "Unchanged peer should not receive kill"
            );
        });
    }

    /// Starts a tracker whose peers each carry a `u8` suite and that tracks two peer sets.
    fn setup_suites(
        context: deterministic::Context,
    ) -> (
        Mailbox<PublicKey, u8>,
        Oracle<PublicKey, u8>,
        listener::Updates,
    ) {
        let (mut cfg, updates) = test_config(PrivateKey::from_seed(0), false);
        cfg.tracked_peer_sets = NZUsize!(2);
        let (actor, mailbox, oracle) = Actor::new(context, cfg, |_, _| true);
        actor.start();
        (mailbox, oracle, updates)
    }

    /// Returns a peer set that registers `peer` at `address` under `suite`.
    fn suited(peer: &PublicKey, address: SocketAddr, suite: u8) -> AddressedPeerSet<PublicKey, u8> {
        let peers = Map::try_from([(peer.clone(), (address.into(), suite))]).unwrap();
        AddressedPeerSet::from_suites(peers.into())
    }

    /// Checks that the dialer and the listener each receive the suite registered for a peer.
    #[test]
    fn test_tracked_suite_reaches_dial_and_acceptable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk_1 = new_signer_and_pk(1).1;
            let pk_2 = new_signer_and_pk(2).1;
            let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            // Register two peers under distinct explicit suites.
            oracle.track(0, suited(&pk_1, addr_1, 7));
            listener_receiver.next().await.unwrap();
            oracle.track(1, suited(&pk_2, addr_2, 0));
            listener_receiver.next().await.unwrap();

            assert_eq!(
                mailbox.acceptable(pk_1.clone(), addr_1.ip()).await.peer(),
                [7]
            );
            let (_reservation, _, suite) = mailbox.dial(pk_1).await.expect("peer must reserve");
            assert_eq!(suite.peer, 7);
            assert_eq!(mailbox.acceptable(pk_2, addr_2.ip()).await.peer(), [0]);
        });
    }

    /// Checks that a peer registered under different suites by two tracked peer sets is dialed
    /// under the latest and accepted under either, and that a suite two sets repeat is listed
    /// once.
    #[test]
    fn test_dial_uses_latest_suite_and_listen_accepts_every_tracked_suite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);

            // Two sets that repeat a suite list it once.
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            oracle.track(1, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [1]);

            // A set with a new suite evicts the first set and leaves both suites registered.
            oracle.track(2, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            assert_eq!(
                mailbox.acceptable(pk.clone(), addr.ip()).await.peer(),
                [2, 1]
            );

            // The older suite is still accepted, and a dial uses the latest.
            let reservation = mailbox.accept(pk.clone(), addr.ip(), 1, 1).await;
            assert!(reservation.is_some());
            drop(reservation);
            context.sleep(Duration::from_millis(400)).await;
            let (_reservation, _, suite) = mailbox.dial(pk).await.expect("peer must reserve");
            assert_eq!(suite.peer, 2);
        });
    }

    /// Checks that a connection survives a new peer set that registers a different suite, and
    /// closes once the set that registered its own suite is evicted.
    #[test]
    fn test_connection_closes_when_its_suite_is_evicted() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);

            // Connect to the peer under its first suite.
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            let reservation = mailbox.accept(pk.clone(), addr.ip(), 1, 1).await;
            assert!(reservation.is_some());
            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk.clone(), 0, peer_mailbox).await);

            // A set that registers a new suite keeps the connection.
            oracle.track(1, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            assert!(peer_rx.next().now_or_never().is_none());

            // The next set evicts the one that registered the connection's suite.
            oracle.track(2, suited(&pk, addr, 2));
            assert!(matches!(peer_rx.next().await, Some(peer::Message::Kill)));

            // The peer is next accepted under the remaining suite alone.
            drop(reservation);
            assert_eq!(mailbox.acceptable(pk, addr.ip()).await.peer(), [2]);
        });
    }

    /// Checks that a connection under a suite that later peer sets keep registering stays open
    /// when an older set with another suite is evicted.
    #[test]
    fn test_connection_survives_eviction_of_another_suite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);

            // Connect to the peer under the suite of its latest set.
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            oracle.track(1, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            let reservation = mailbox.accept(pk.clone(), addr.ip(), 2, 2).await;
            assert!(reservation.is_some());
            let (peer_mailbox, mut peer_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk.clone(), 0, peer_mailbox).await);

            // Evict the set that registered the other suite.
            oracle.track(2, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            assert!(peer_rx.next().now_or_never().is_none());
        });
    }

    /// Checks that a reservation made under a suite cannot connect once the peer set that
    /// registered the suite is evicted.
    #[test]
    fn test_reserved_peer_refused_on_connect_after_suite_evicted() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);

            // Reserve a dial under the first suite.
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            let (_reservation, _, suite) =
                mailbox.dial(pk.clone()).await.expect("peer must reserve");
            assert_eq!(suite.peer, 1);

            // Evict the suite before the dial connects.
            oracle.track(1, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            oracle.track(2, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));
            assert!(
                !mailbox.connect(pk, 0, peer_mailbox).await,
                "connect rejection is signaled by dropping the reply"
            );
        });
    }

    /// Checks that a dial reserved before its peer left every tracked set is decided when it
    /// connects, from the sets tracked then. Sets that add the peer back at the same address under
    /// the suite of the dial admit it. Sets that add it back under another suite, or at another
    /// address, refuse it.
    #[test]
    fn test_readded_peer_is_decided_at_connect() {
        // The suite and port the third set adds the peer back under, and whether it is admitted.
        for (suite, port, admitted) in [(1, 1001, true), (2, 1001, false), (1, 1002, false)] {
            let executor = deterministic::Runner::default();
            executor.start(|context| async move {
                let (mailbox, mut oracle, mut listener_receiver) =
                    setup_suites(context.child("actor"));
                let pk = new_signer_and_pk(1).1;
                let other = new_signer_and_pk(2).1;
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
                let other_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1001);

                // Reserve a dial under suite 1.
                oracle.track(0, suited(&pk, addr, 1));
                listener_receiver.next().await.unwrap();
                let (_reservation, _, dialed) =
                    mailbox.dial(pk.clone()).await.expect("peer must reserve");
                assert_eq!(dialed.peer, 1);

                // Two sets without the peer remove it from every tracked set, and a third adds it
                // back before the dial connects.
                oracle.track(1, suited(&other, other_addr, 1));
                oracle.track(2, suited(&other, other_addr, 1));
                oracle.track(3, suited(&pk, SocketAddr::new(addr.ip(), port), suite));
                let (peer_mailbox, _peer_rx) = peer::Mailbox::new(NZUsize!(1));
                assert_eq!(
                    mailbox.connect(pk, 0, peer_mailbox).await,
                    admitted,
                    "suite {suite}, port {port}"
                );
            });
        }
    }

    /// Checks that an inbound handshake admitted under a suite cannot reserve the peer once the
    /// peer set that registered the suite is evicted.
    #[test]
    fn test_inbound_suite_rejected_after_eviction() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);

            // Admit the peer under the first suite.
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [1]);

            // Evict the suite while the handshake runs.
            oracle.track(1, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            oracle.track(2, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();
            assert!(
                mailbox.accept(pk.clone(), addr.ip(), 1, 1).await.is_none(),
                "inbound handshake under an evicted suite must be rejected"
            );
            assert!(mailbox.accept(pk, addr.ip(), 2, 2).await.is_some());
        });
    }

    /// Checks that overwriting a peer's address keeps its suites.
    #[test]
    fn test_overwrite_keeps_suites() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1002);

            oracle.track(0, suited(&pk, addr_a, 7));
            listener_receiver.next().await.unwrap();
            oracle.overwrite([(pk.clone(), addr_b.into())].try_into().unwrap());
            listener_receiver.next().await.unwrap();

            assert!(
                mailbox
                    .acceptable(pk.clone(), addr_a.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert_eq!(mailbox.acceptable(pk, addr_b.ip()).await.peer(), [7]);
        });
    }

    /// Connects to `pk` under suite 1, then registers suite 2 for it in a second peer set and
    /// waits out the reservation cooldown. Returns the reservation and the peer mailbox receiver
    /// of the connection.
    async fn connect_then_prefer(
        context: &deterministic::Context,
        mailbox: &Mailbox<PublicKey, u8>,
        oracle: &mut Oracle<PublicKey, u8>,
        listener_receiver: &mut listener::Updates,
        pk: &PublicKey,
        addr: SocketAddr,
    ) -> (Reservation<PublicKey, u8>, ring::Receiver<peer::Message>) {
        oracle.track(0, suited(pk, addr, 1));
        listener_receiver.next().await.unwrap();
        let reservation = mailbox
            .accept(pk.clone(), addr.ip(), 1, 1)
            .await
            .expect("peer must reserve");
        let (peer_mailbox, peer_rx) = peer::Mailbox::new(NZUsize!(1));
        assert!(mailbox.connect(pk.clone(), 0, peer_mailbox).await);
        assert!(
            mailbox
                .acceptable(pk.clone(), addr.ip())
                .await
                .peer()
                .is_empty()
        );
        oracle.track(1, suited(pk, addr, 2));
        listener_receiver.next().await.unwrap();
        context.sleep(Duration::from_millis(400)).await;
        (reservation, peer_rx)
    }

    /// Connects the replacement reserved for `pk`. Returns the peer mailbox receiver of the
    /// replacement.
    async fn connect_replacement(
        mailbox: &Mailbox<PublicKey, u8>,
        pk: &PublicKey,
    ) -> ring::Receiver<peer::Message> {
        let (peer_mailbox, peer_rx) = peer::Mailbox::new(NZUsize!(1));
        assert!(
            mailbox.connect(pk.clone(), 0, peer_mailbox).await,
            "replacement must connect"
        );
        peer_rx
    }

    /// Checks that `peer_rx` has no pending message, then that it receives `Kill` once peer sets
    /// `index` and `index + 1` register suite 3 alone for `pk` at `addr`. Those sets evict every
    /// suite registered before while the peer stays eligible.
    async fn assert_current(
        mailbox: &Mailbox<PublicKey, u8>,
        oracle: &mut Oracle<PublicKey, u8>,
        pk: &PublicKey,
        addr: SocketAddr,
        index: u64,
        peer_rx: &mut ring::Receiver<peer::Message>,
    ) {
        assert!(
            peer_rx.next().now_or_never().is_none(),
            "the connection must be open"
        );

        // Evict the suite of the connection. A request on the same queue returns only after the
        // tracker has processed both peer sets.
        oracle.track(index, suited(pk, addr, 3));
        oracle.track(index + 1, suited(pk, addr, 3));
        let _ = mailbox.acceptable(pk.clone(), addr.ip()).await.peer();
        assert!(
            matches!(
                peer_rx.next().now_or_never(),
                Some(Some(peer::Message::Kill))
            ),
            "evicting the connection's suite must send Kill to its mailbox"
        );
    }

    /// Checks that a peer connected under a suite other than its latest is dialable and
    /// acceptable under the latest. Whichever end dials the replacement, the tracker leaves the
    /// old connection open when the replacement connects and closes it once this end's router
    /// has installed the replacement. The new one takes over when the old one is released.
    #[rstest]
    // We dial the replacement.
    #[case::dialer(true)]
    // The peer dials the replacement.
    #[case::listener(false)]
    fn test_routed_replacement_closes_old_connection(#[case] dialer: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // The peer may connect again under the latest suite alone.
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [2]);
            assert_eq!(mailbox.dialable().await.peers, vec![pk.clone()]);
            assert!(mailbox.accept(pk.clone(), addr.ip(), 1, 1).await.is_none());
            let replacement = if dialer {
                let (replacement, _, suite) =
                    mailbox.dial(pk.clone()).await.expect("peer must reserve");
                assert_eq!(suite.peer, 2);
                replacement
            } else {
                mailbox
                    .accept(pk.clone(), addr.ip(), 2, 2)
                    .await
                    .expect("peer must reserve")
            };

            // One replacement runs at a time, also once the cooldown of its reservation is over,
            // and the old connection stays open meanwhile.
            context.sleep(Duration::from_millis(200)).await;
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(mailbox.dialable().await.peers.is_empty());
            assert!(old_rx.next().now_or_never().is_none());

            // The replacement connects, and the old connection stays open.
            let mut new_rx = connect_replacement(&mailbox, &pk).await;
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(
                old_rx.next().now_or_never().is_none(),
                "the tracker must leave the old connection open"
            );

            // Once the router has installed the replacement, the tracker closes the old
            // connection. A request on the same queue returns only after the tracker has
            // handled the report.
            let _ = mailbox.routed(pk.clone(), replacement.id());
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(matches!(
                old_rx.next().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));

            // Once the old connection is released, the new one is the peer's connection under
            // the latest suite.
            drop(old);
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert_current(&mailbox, &mut oracle, &pk, addr, 2, &mut new_rx).await;
        });
    }

    /// Checks that a replacement released after the tracker closed the old connection lets the
    /// peer connect again under the latest suite after the cooldown, and that connection is the
    /// peer's once the old one is released.
    #[test]
    fn test_released_replacement_lets_peer_reconnect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // Dial a replacement and connect it. Once the router has installed it, the tracker
            // closes the old connection.
            let (replacement, _, suite) =
                mailbox.dial(pk.clone()).await.expect("peer must reserve");
            assert_eq!(suite.peer, 2);
            let _new_rx = connect_replacement(&mailbox, &pk).await;
            let _ = mailbox.routed(pk.clone(), replacement.id());
            assert!(matches!(old_rx.next().await, Some(peer::Message::Kill)));

            // The peer closes the replacement before the old connection is released. After the
            // cooldown the peer connects again under the latest suite.
            drop(replacement);
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [2]);
            let (_again, _, suite) = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            assert_eq!(suite.peer, 2);
            let mut again_rx = connect_replacement(&mailbox, &pk).await;

            // Once the old connection is released, the new one is the peer's connection.
            drop(old);
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert_current(&mailbox, &mut oracle, &pk, addr, 2, &mut again_rx).await;
        });
    }

    /// Checks that evicting the suite of a connected replacement closes it and leaves the old
    /// connection open while the suite of that connection stays registered.
    #[test]
    fn test_evicted_suite_closes_connected_replacement() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // Dial a replacement and connect it.
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            let mut new_rx = connect_replacement(&mailbox, &pk).await;

            // A peer set that registers the old suite alone leaves the suite of the replacement
            // registered in the set before it. A request on the same queue returns only after the
            // tracker has processed the set.
            oracle.track(2, suited(&pk, addr, 1));
            let _ = mailbox.acceptable(pk.clone(), addr.ip()).await.peer();
            assert!(
                new_rx.next().now_or_never().is_none(),
                "the replacement must stay open while its suite is registered"
            );

            // A second such set evicts the suite of the replacement, which closes it.
            oracle.track(3, suited(&pk, addr, 1));
            let _ = mailbox.acceptable(pk.clone(), addr.ip()).await.peer();
            assert!(
                matches!(
                    new_rx.next().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "evicting the suite of a connected replacement must close it"
            );
            assert!(
                old_rx.next().now_or_never().is_none(),
                "the old connection must stay open"
            );
        });
    }

    /// Checks that blocking a peer whose replacement connected, before its router installed the
    /// replacement, closes both connections.
    #[test]
    fn test_block_closes_both_connections_of_a_replacement() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // Dial a replacement and connect it. The old connection stays open.
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            let mut new_rx = connect_replacement(&mailbox, &pk).await;
            assert!(old_rx.next().now_or_never().is_none());

            // Blocking the peer closes both connections.
            crate::block_peer(&mut oracle, pk);
            assert!(matches!(old_rx.next().await, Some(peer::Message::Kill)));
            assert!(matches!(new_rx.next().await, Some(peer::Message::Kill)));
        });
    }

    /// Checks that a replacement whose suite is evicted while it is only reserved is refused when
    /// it connects, and that the old connection stays open.
    #[test]
    fn test_stale_replacement_is_refused_at_connect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");

            // Two peer sets that register the old suite alone evict the suite of the replacement.
            oracle.track(2, suited(&pk, addr, 1));
            oracle.track(3, suited(&pk, addr, 1));

            // The replacement is refused when it connects.
            let (peer_mailbox, _) = peer::Mailbox::new(NZUsize!(1));
            assert!(!mailbox.connect(pk.clone(), 0, peer_mailbox).await);
            assert!(
                old_rx.next().now_or_never().is_none(),
                "a rejected replacement must leave the old connection open"
            );
        });
    }

    /// What happens to the peer between the reservation of a replacement dial and its connect.
    #[derive(Clone, Copy, Debug)]
    enum Meanwhile {
        /// A set registers the suite of the old connection again. Suite 2 stays registered.
        RolledBack,
        /// Two sets evict the set that registered suite 2.
        Evicted,
        /// A set moves the peer to another address.
        Moved,
    }

    /// Checks that a replacement the dialer reserved is judged once, when it is reserved. A set
    /// that registers the suite of the old connection again while the handshake runs does not
    /// refuse it: it connects, the old connection closes once the router installed it, and a
    /// later replacement returns to suite 1. A replacement whose suite was evicted, or whose peer
    /// moved, is still refused.
    #[rstest]
    #[case::rolled_back(Meanwhile::RolledBack)]
    #[case::evicted(Meanwhile::Evicted)]
    #[case::moved(Meanwhile::Moved)]
    fn test_reserved_replacement_is_judged_once(#[case] meanwhile: Meanwhile) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;
            let (replacement, _, suite) =
                mailbox.dial(pk.clone()).await.expect("peer must reserve");
            assert_eq!(suite.peer, 2);

            // Change the peer sets while the handshake runs. A request on the same queue returns
            // only after the tracker has processed them.
            match meanwhile {
                Meanwhile::RolledBack => {
                    oracle.track(2, suited(&pk, addr, 1));
                }
                Meanwhile::Evicted => {
                    oracle.track(2, suited(&pk, addr, 1));
                    oracle.track(3, suited(&pk, addr, 1));
                }
                Meanwhile::Moved => {
                    let moved = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1001);
                    oracle.track(2, suited(&pk, moved, 2));
                }
            }
            let _ = mailbox.acceptable(pk.clone(), addr.ip()).await;
            let failures = || {
                let line = format!("actor_directory_replacement_failures_total{{peer=\"{pk}\"}} 1");
                context.encode().lines().any(|metric| metric == line)
            };

            // An evicted suite or a changed address refuses the replacement.
            let (peer_mailbox, mut new_rx) = peer::Mailbox::new(NZUsize!(1));
            let connected = mailbox.connect(pk.clone(), 0, peer_mailbox).await;
            if !matches!(meanwhile, Meanwhile::RolledBack) {
                assert!(!connected, "{meanwhile:?}");
                drop(replacement);
                let _ = mailbox.acceptable(pk.clone(), addr.ip()).await;
                assert!(failures(), "{}", context.encode());
                return;
            }

            // A rolled back suite does not. The replacement connects and retires the old
            // connection once the router installed it.
            assert!(connected, "the replacement must connect");
            assert!(old_rx.next().now_or_never().is_none());
            let _ = mailbox.routed(pk.clone(), replacement.id());
            assert!(matches!(old_rx.next().await, Some(peer::Message::Kill)));
            drop(old);

            // Suite 1 now ranks ahead of the connection, so after the cooldown a later
            // replacement returns to it and retires the connection under suite 2.
            context.sleep(Duration::from_millis(400)).await;
            let (back, _, suite) = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            assert_eq!(suite.peer, 1);
            let _back_rx = connect_replacement(&mailbox, &pk).await;
            let _ = mailbox.routed(pk.clone(), back.id());
            assert!(matches!(new_rx.next().await, Some(peer::Message::Kill)));
            assert!(!failures(), "no replacement may fail: {}", context.encode());
        });
    }

    /// Checks that a replacement connects next to an old connection that is closing because its
    /// suite was evicted, even if a set registered that suite again before the old connection was
    /// released.
    #[test]
    fn test_replacement_connects_next_to_a_closing_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");

            // Evicting suite 1 closes the old connection. A later set registers suite 1 again
            // before the old connection is released.
            oracle.track(2, suited(&pk, addr, 2));
            assert!(matches!(old_rx.next().await, Some(peer::Message::Kill)));
            oracle.track(3, suited(&pk, addr, 1));

            // The replacement connects.
            let _new_rx = connect_replacement(&mailbox, &pk).await;
        });
    }

    /// Checks that the tracker drops the mailbox of a connected replacement, without sending it
    /// `Kill`, once the replacement is released while the old reservation is still held.
    #[test]
    fn test_released_replacement_is_forgotten() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // Dial a replacement and connect it.
            let replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            let mut new_rx = connect_replacement(&mailbox, &pk).await;
            assert!(new_rx.next().now_or_never().is_none());

            // Release the replacement. A request on the same queue returns only after the tracker
            // has processed the release, and by then it has dropped the mailbox.
            drop(replacement);
            let _ = mailbox.acceptable(pk.clone(), addr.ip()).await.peer();
            assert!(
                matches!(new_rx.next().now_or_never(), Some(None)),
                "a released replacement must be forgotten without Kill"
            );
            assert!(
                old_rx.next().now_or_never().is_none(),
                "the old connection must stay open"
            );
        });
    }

    /// Checks that a replacement that does not connect leaves the old connection open, that a
    /// reservation within the cooldown is turned down and counted as rate limited although the
    /// listener admitted its handshake before the cooldown started, and that the peer may then
    /// be replaced again.
    #[test]
    fn test_failed_replacement_keeps_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (_old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // The listener admits a handshake of the peer. Meanwhile a replacement is reserved
            // and released without connecting.
            let admitted = mailbox.acceptable(pk.clone(), addr.ip()).await;
            assert_eq!(admitted.clone().peer(), [2]);
            let replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            drop(replacement);
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(old_rx.next().now_or_never().is_none());

            // A reservation requested within the cooldown is turned down and counted as rate
            // limited.
            let limits = || {
                let line = format!("actor_directory_limits_total{{peer=\"{pk}\"}} 1");
                context.encode().lines().any(|metric| metric == line)
            };
            assert!(!limits());
            assert!(
                mailbox
                    .listen(pk.clone(), addr.ip(), 2, 2, admitted)
                    .await
                    .is_none()
            );
            assert!(limits(), "{}", context.encode());

            // After the cooldown the peer may replace the connection.
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [2]);
            assert!(mailbox.accept(pk, addr.ip(), 2, 2).await.is_some());
            assert!(old_rx.next().now_or_never().is_none());
        });
    }

    /// Checks that a replacement reserved before the old connection closes on its own connects
    /// as the peer's only connection.
    #[test]
    fn test_replacement_outlives_closed_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, _old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // The old connection closes while the replacement is reserved.
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            drop(old);
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );

            // The replacement connects as the peer's connection.
            let mut new_rx = connect_replacement(&mailbox, &pk).await;
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert_current(&mailbox, &mut oracle, &pk, addr, 2, &mut new_rx).await;
        });
    }

    /// Checks that evicting the suite of the old connection after its replacement connected
    /// closes the old connection, which the tracker still holds, and leaves the replacement open.
    #[test]
    fn test_evicted_old_suite_leaves_replacement_open() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;

            // Dial a replacement and connect it.
            let _replacement = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            let mut new_rx = connect_replacement(&mailbox, &pk).await;

            // Evict the suite of the old connection before it is released. The tracker closes it.
            oracle.track(2, suited(&pk, addr, 2));
            assert!(matches!(old_rx.next().await, Some(peer::Message::Kill)));
            drop(old);
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert_current(&mailbox, &mut oracle, &pk, addr, 3, &mut new_rx).await;
        });
    }

    /// What happens before the tracker hears that the router installed a connection.
    #[derive(Clone, Copy, Debug)]
    enum Before {
        /// Nothing, and the report names the old connection.
        Session,
        /// The old connection is released, so the replacement takes its place.
        Promoted,
        /// Peer sets evict the suite of the replacement and keep the suite of the old one.
        Revoked,
        /// The replacement is released.
        Released,
    }

    /// Checks that a report that the router installed a connection closes nothing unless the
    /// connection is a replacement the tracker still holds.
    #[rstest]
    fn test_routed_closes_only_for_a_held_replacement(
        #[values(Before::Session, Before::Promoted, Before::Revoked, Before::Released)]
        before: Before,
    ) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            let (old, mut old_rx) = connect_then_prefer(
                &context,
                &mailbox,
                &mut oracle,
                &mut listener_receiver,
                &pk,
                addr,
            )
            .await;
            let (replacement, _, _) = mailbox.dial(pk.clone()).await.expect("peer must reserve");
            let mut new_rx = connect_replacement(&mailbox, &pk).await;

            // Bring the replacement into the state the case names, then report a connection as
            // installed. A request on the same queue returns only after the tracker has handled
            // the report.
            let (mut old, mut replacement) = (Some(old), Some(replacement));
            let id = match before {
                Before::Session => old.as_ref().unwrap().id(),
                Before::Promoted => {
                    drop(old.take());
                    replacement.as_ref().unwrap().id()
                }
                Before::Revoked => {
                    oracle.track(2, suited(&pk, addr, 1));
                    oracle.track(3, suited(&pk, addr, 1));
                    assert!(matches!(new_rx.next().await, Some(peer::Message::Kill)));
                    replacement.as_ref().unwrap().id()
                }
                Before::Released => replacement.take().unwrap().id(),
            };
            let _ = mailbox.routed(pk.clone(), id);
            let _ = mailbox.acceptable(pk.clone(), addr.ip()).await.peer();

            // The report sends no Kill. A connection the tracker still holds has nothing pending,
            // and one it released or withdrew before the report has ended.
            let ended = match before {
                Before::Session => [false, false],
                Before::Promoted => [true, false],
                Before::Revoked | Before::Released => [false, true],
            };
            for (rx, ended, name) in [
                (&mut old_rx, ended[0], "old connection"),
                (&mut new_rx, ended[1], "replacement"),
            ] {
                let polled = rx.next().now_or_never();
                if ended {
                    assert!(
                        matches!(polled, Some(None)),
                        "the {name} must end without Kill"
                    );
                } else {
                    assert!(polled.is_none(), "the {name} must stay open");
                }
            }
            drop((old, replacement));
        });
    }

    /// Checks that a replacement under the latest suite waits for the reservation cooldown
    /// started by the older suite, and succeeds once the cooldown elapses.
    #[test]
    fn test_replacement_waits_for_the_cooldown() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, mut listener_receiver) = setup_suites(context.child("actor"));
            let pk = new_signer_and_pk(1).1;
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1001);
            oracle.track(0, suited(&pk, addr, 1));
            listener_receiver.next().await.unwrap();
            oracle.track(1, suited(&pk, addr, 2));
            listener_receiver.next().await.unwrap();

            // A connection under the older suite starts the cooldown.
            let old = mailbox
                .accept(pk.clone(), addr.ip(), 1, 1)
                .await
                .expect("older suite must reserve");
            let (peer_mailbox, _old_rx) = peer::Mailbox::new(NZUsize!(1));
            assert!(mailbox.connect(pk.clone(), 0, peer_mailbox).await);

            // Within that cooldown the latest suite waits before dialing, accepting, or reserving.
            assert!(mailbox.dialable().await.peers.is_empty());
            assert!(
                mailbox
                    .acceptable(pk.clone(), addr.ip())
                    .await
                    .peer()
                    .is_empty()
            );
            assert!(mailbox.accept(pk.clone(), addr.ip(), 2, 2).await.is_none());

            // Once the cooldown elapses, the latest suite is accepted and reserved.
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.dialable().await.peers, vec![pk.clone()]);
            assert_eq!(mailbox.acceptable(pk.clone(), addr.ip()).await.peer(), [2]);
            let new = mailbox
                .accept(pk.clone(), addr.ip(), 2, 2)
                .await
                .expect("latest suite must reserve");
            drop((old, new));
        });
    }
}
