use super::{
    Config,
    directory::{self, Directory},
    ingress::{Mailbox, Message, Oracle},
};
use crate::{
    PeerSetUpdate,
    authenticated::{
        Pairs, Suite,
        dialing::{Mailboxes, Pair, Slot, Teardown},
        discovery::{
            actors::{peer, tracker::ingress::Releaser},
            types,
        },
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
use rand::{Rng, seq::SliceRandom};
use tracing::debug;

/// The tracker actor that manages peer discovery and connection reservations.
pub struct Actor<E: Spawner + Rng + Clock + RuntimeMetrics, N: Array, S> {
    context: ContextCell<E>,

    /// The maximum number of peer address records allowed in a single message.
    peer_gossip_max_count: usize,

    /// The mailbox for the actor.
    ///
    /// We use this to support sending a [`Message::Release`] message to the actor
    /// during [`Drop`].
    receiver: mailbox::Receiver<Message<N, S>>,

    /// Tracks peer sets and peer connectivity information.
    directory: Directory<E, N, S>,

    /// The mailboxes of each peer's connection and of the connection that replaces it.
    mailboxes: Mailboxes<N, peer::Mailbox<N>>,

    /// Subscribers to peer set updates.
    subscribers: Vec<mpsc::UnboundedSender<PeerSetUpdate<N>>>,

    /// Subscribers to the set of blocked peers.
    blocked_subscribers: Vec<ring::Sender<Set<N>>>,
}

impl<E, N, S> Actor<E, N, S>
where
    E: Spawner + Rng + Clock + RuntimeMetrics,
    N: Array,
    S: Suite,
{
    /// Create a new tracker [Actor] from the given `context` and `cfg`. `pairs` tells which
    /// suites the handshake of the network runs one connection under.
    pub fn new(
        context: E,
        cfg: Config<N, S>,
        pairs: Pairs<S>,
    ) -> (Self, Mailbox<N, S>, Oracle<N, S>) {
        let name = cfg.myself.name.clone();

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
        let oracle = Oracle::new(sender.clone(), name, cfg.max_peers_per_set);
        let releaser = Releaser::new(sender.clone());

        // Create the directory
        let directory = Directory::init(
            context.child("directory"),
            cfg.bootstrappers,
            cfg.myself,
            cfg.known,
            directory_cfg,
            releaser,
            pairs,
        );

        let actor = Self {
            context: ContextCell::new(context),
            peer_gossip_max_count: cfg.peer_gossip_max_count,
            receiver,
            directory,
            mailboxes: Mailboxes::new(),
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
    fn handle_msg(&mut self, msg: Message<N, S>) {
        match msg {
            Message::Register { index, peers } => {
                // Attempt to update peer set membership.
                let Some(kill_peers) = self.directory.track(index, peers) else {
                    return;
                };
                for peer in kill_peers {
                    self.teardown(&peer);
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
                name,
                own,
                peer,
                dialer,
                responder,
            } => {
                // Drop responder if peer is not authorized
                if !self.directory.eligible(&name) {
                    return;
                }

                // Sign our greeting with the key the connection authenticated the local node
                // with before marking the peer connected. Drop the responder if the handshake
                // does not hold it.
                let Some(greeting) = self.directory.greeting(&own) else {
                    debug!(?name, ?own, "no local key for the connection's own suite");
                    return;
                };

                // Mark the record as connected. Drop the responder if the peer is no longer
                // accepted under the peer suite of its reservation.
                let result = self.directory.connect(&name, own, dialer);
                if !self.mailboxes.connect(name, result, peer) {
                    return;
                }

                // Return greeting with our own info
                let _ = responder.send(greeting);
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
            Message::Construct {
                name,
                id,
                peer_start,
            } => {
                // Kill if peer is not authorized
                if !self.directory.eligible(&name) {
                    self.kill_peer(&name);
                    return;
                }

                let Some(slot) = self.mailbox_slot(&name, id) else {
                    return;
                };
                if let Some(bit_vec) = self.directory.get_random_bit_vec(&name, peer_start) {
                    let peer = self.mailbox(&name, slot);
                    peer.bit_vec(bit_vec);
                } else {
                    debug!("no peer sets available");
                }
            }
            Message::BitVec { name, id, bit_vec } => {
                if !self.directory.eligible(&name) {
                    self.kill_peer(&name);
                    return;
                }

                let Some(slot) = self.mailbox_slot(&name, id) else {
                    return;
                };
                let Some(mut infos) = self.directory.infos(&bit_vec) else {
                    self.close(&name, id);
                    return;
                };

                // Truncate to a random selection of peers if we have too many infos
                let max = self.peer_gossip_max_count;
                if infos.len() > max {
                    // `partial_shuffle` places the `max` sampled elements at the end of the slice.
                    let _ = infos.partial_shuffle(self.context.as_mut(), max);
                    infos.drain(..infos.len() - max);
                }

                // Send the info. A peer set has one protocol, so its records are all of one
                // format. Legacy records go out as legacy Peers, which peers that know no suites
                // can read. Named records go out as NamedPeers for the set the bit vector names,
                // so the requester verifies each record under the suite that set registers.
                let Some(first) = infos.first() else {
                    return;
                };
                let peer = self.mailbox(&name, slot);
                let count = infos.len();
                if matches!(first, types::Signed::Keyed(_)) {
                    let keyed: Vec<_> = infos
                        .into_iter()
                        .filter_map(|info| match info {
                            types::Signed::Keyed(info) => Some(info),
                            types::Signed::Named(_) => None,
                        })
                        .collect();
                    debug_assert_eq!(keyed.len(), count, "a peer set has one record format");
                    peer.peers(keyed);
                } else {
                    let named: Vec<_> = infos
                        .into_iter()
                        .filter_map(|info| match info {
                            types::Signed::Named(info) => Some(info),
                            types::Signed::Keyed(_) => None,
                        })
                        .collect();
                    debug_assert_eq!(named.len(), count, "a peer set has one record format");
                    peer.named_peers(types::NamedPeers {
                        index: bit_vec.index,
                        named,
                    });
                }
            }
            Message::Keyed { peers } => {
                self.directory.update_keyed(peers);
            }
            Message::Peers { peers } => {
                self.directory.update_peers(peers);
            }
            Message::Dialable { responder } => {
                let _ = responder.send(self.directory.dialable());
            }
            Message::Dial { name, reservation } => {
                let _ = reservation.send(self.directory.dial(&name));
            }
            Message::Acceptable { name, responder } => {
                let _ = responder.send(self.directory.acceptable(&name));
            }
            Message::Listen {
                name,
                suite,
                own,
                decision,
                reservation,
            } => {
                let pair = Pair {
                    own: Some(own),
                    peer: suite,
                };
                let _ = reservation.send(self.directory.listen(&name, pair, &decision));
            }
            Message::Block { name } => {
                // Block the peer
                if self.directory.block(&name) {
                    self.notify_blocked();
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

    /// Returns the slot holding the mailbox of reservation `id` for `name`, if present.
    fn mailbox_slot(&self, name: &N, id: u64) -> Option<Slot> {
        let slot = self.directory.slot(name, id)?;
        self.mailboxes.get(name, slot).is_some().then_some(slot)
    }

    /// Returns the mailbox `slot` holds for `name`, which [Self::mailbox_slot] found.
    fn mailbox(&self, name: &N, slot: Slot) -> &peer::Mailbox<N> {
        self.mailboxes
            .get(name, slot)
            .expect("mailbox_slot found the mailbox")
    }

    /// Closes the connection of the peer that reservation `id` holds, and no other.
    fn close(&mut self, name: &N, id: u64) {
        let Some(slot) = self.directory.slot(name, id) else {
            return;
        };
        if let Some(peer) = self.mailboxes.remove(name, slot) {
            peer.kill();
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
        Ingress, Manager, PeerSet, Provider, TrackedPeers,
        authenticated::discovery::{
            actors::{peer, tracker},
            types,
        },
    };
    use commonware_actor::mailbox;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{
        Signer,
        ed25519::{PrivateKey, PublicKey, Signature},
    };
    use commonware_runtime::{Clock, Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize, NonEmptyBytes, SystemTimeExt,
        bitmap::BitMap,
        ordered::{Map, Set},
    };
    use futures::{FutureExt, StreamExt, future::Either};
    use rstest::rstest;
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use types::{Info, Myself};

    const IP_NAMESPACE: &[u8] = b"test_tracker_actor_namespace_IP";

    fn default_test_config<C: Signer, S: 'static>(
        context: &impl Clock,
        signer: C,
        bootstrappers: Vec<(C::PublicKey, Ingress, S)>,
    ) -> Config<C::PublicKey, S> {
        Config {
            myself: Myself::keyed(
                signer,
                IP_NAMESPACE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                context.current().epoch_millis(),
            ),
            known: Default::default(),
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
            name: peer_info_pk,
            signature: types::RawSignature(signature.encode().into()),
        }
    }

    // Mock a connection to a peer by reserving it as if it had dialed us and the `peer` actor had
    // sent an initialization.
    async fn connect_to_peer(
        mailbox: &Mailbox<PublicKey, ()>,
        peer: &PublicKey,
        peer_mailbox: peer::Mailbox<PublicKey>,
    ) -> tracker::Reservation<PublicKey, ()> {
        let res = mailbox
            .accept(peer.clone(), (), ())
            .await
            .expect("reservation failed");
        let dialer = false;
        let greeting = mailbox
            .connect(peer.clone(), (), peer_mailbox, dialer)
            .await;
        assert!(
            greeting.is_some(),
            "expected greeting info for authorized peer"
        );
        res
    }

    // Test Harness
    struct TestHarness {
        mailbox: Mailbox<PublicKey, ()>,
        oracle: Oracle<PublicKey, ()>,
        ip_namespace: Vec<u8>,
        tracker_pk: PublicKey,
        cfg: Config<PublicKey, ()>,
    }

    fn setup_actor(
        runner_context: deterministic::Context,
        cfg_to_clone: Config<PublicKey, ()>,
    ) -> TestHarness {
        let tracker_pk = cfg_to_clone.myself.name.clone();
        let stored_cfg = cfg_to_clone.clone();
        let (actor, mailbox, oracle) = Actor::new(runner_context, cfg_to_clone, |_, _| true);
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
                .connect(unauth_pk.clone(), (), new_peer_mailbox(), false)
                .await;
            assert!(
                result.is_none(),
                "Unauthorized peer should get None on Connect"
            );

            // Connect as dialer - should return None for unauthorized peer
            let result = mailbox
                .connect(unauth_pk, (), new_peer_mailbox(), true)
                .await;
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

            let _res = mailbox.accept(auth_pk.clone(), (), ()).await.unwrap();
            let tracker_info = mailbox
                .connect(auth_pk.clone(), (), new_peer_mailbox(), false)
                .await
                .expect("Expected greeting info for authorized peer");

            let types::Signed::Keyed(tracker_info) = tracker_info else {
                panic!("expected keyed greeting");
            };
            assert_eq!(tracker_info.name, tracker_pk);
            assert_eq!(tracker_info.ingress, cfg.myself.ingress);
            assert!(cfg.myself.keys.verify_keyed(
                &tracker_info.name,
                NonEmptyBytes::new(&ip_namespace).unwrap(),
                &(tracker_info.ingress.clone(), tracker_info.timestamp).encode(),
                tracker_info.signature.0.as_ref(),
            ));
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
                vec![(boot_pk.clone(), boot_addr.into(), ())],
            );
            let TestHarness {
                mailbox: new_mailbox,
                ..
            } = setup_actor(context.child("actor"), cfg_with_boot);

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let reservation = connect_to_peer(&new_mailbox, &boot_pk, peer_mailbox).await;
            new_mailbox.construct(boot_pk.clone(), reservation.id(), None);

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

            let r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_pk1).await;

            // Peer lets us know it received a bit vector
            mailbox.bit_vec(pk1.clone(), r1.id(), bit_vec_unknown_idx);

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
            let reservation = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox).await;
            mailbox.construct(peer1_pk.clone(), reservation.id(), None);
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
            assert_eq!(reservation.metadata().name(), &peer1_pk);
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
                .accept(peer1_pk.clone(), (), ())
                .await
                .expect("peer should reserve");
            assert_eq!(reservation.metadata().name(), &peer1_pk);

            oracle.track(1, Set::try_from([tracker_pk, peer2_pk]).unwrap());
            context.sleep(Duration::from_millis(10)).await;

            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(peer1_pk.clone(), (), peer_mailbox, false)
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
            let reservation = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox).await;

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

            mailbox.construct(peer1_pk.clone(), reservation.id(), None);
            assert!(
                matches!(
                    peer_receiver.recv().await,
                    Some(peer::Message::BitVec(_))
                ),
                "connected peer should still receive tracker messages after rollover"
            );
            assert_eq!(reservation.metadata().name(), &peer1_pk);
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
            assert_eq!(reservation.metadata().name(), &peer_pk);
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
                    .connect(pk1.clone(), (), peer_mailbox_pk1, false)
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
            mailbox.peers(vec![(types::Signed::Keyed(pk2_info.clone()), ())]);
            context.sleep(Duration::from_millis(10)).await;

            let r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_s1).await;
            let _r2 = connect_to_peer(&mailbox, &pk2, new_peer_mailbox()).await;

            // Act as if pk1 received a bit vector where pk2 is not known.
            let mut bv = BitMap::zeroes(set1.len() as u64);
            let idx_tracker_in_set1 = set1.iter().position(|p| p == &tracker_pk).unwrap();
            let idx_pk1_in_set1 = set1.iter().position(|p| p == &pk1).unwrap();
            bv.set(idx_tracker_in_set1 as u64, true);
            bv.set(idx_pk1_in_set1 as u64, true);
            mailbox.bit_vec(pk1.clone(), r1.id(), types::BitVec { index: 1, bits: bv });
            match peer_receiver_s1.recv().await {
                Some(peer::Message::Peers(received_peers_info)) => {
                    assert_eq!(received_peers_info.len(), 1);
                    let received_pk2_info = &received_peers_info[0];
                    assert_eq!(received_pk2_info.name, pk2);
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
            let r1 = connect_to_peer(&mailbox, &pk1, peer_mailbox_s1).await;

            // Connect to pk2
            let _r2 = connect_to_peer(&mailbox, &pk2, new_peer_mailbox()).await;

            mailbox.peers(vec![(types::Signed::Keyed(pk2_info_initial.clone()), ())]);
            context.sleep(Duration::from_millis(10)).await;

            let pk2_info_older = new_peer_info(
                &mut s2_signer,
                &ip_namespace,
                pk2_addr,
                ts_old,
                Some(pk2.clone()),
                false,
            );
            mailbox.peers(vec![(types::Signed::Keyed(pk2_info_older), ())]);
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
            mailbox.bit_vec(pk1.clone(), r1.id(), bit_vec_from_pk1);

            match peer_receiver_s1.recv().await {
                Some(peer::Message::Peers(received_peers_info)) => {
                    assert_eq!(received_peers_info.len(), 1);
                    let received_pk2_info = &received_peers_info[0];
                    assert_eq!(received_pk2_info.name, pk2);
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
            assert!(mailbox.acceptable(peer_pk.clone()).await.peer().is_empty());
            assert!(mailbox.acceptable(peer_pk2.clone()).await.peer().is_empty());
            assert!(mailbox.acceptable(peer_pk3.clone()).await.peer().is_empty());

            oracle.track(
                0,
                Set::try_from([peer_pk.clone(), peer_pk2.clone()]).unwrap(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Not listenable because self
            assert!(mailbox.acceptable(peer_pk).await.peer().is_empty());
            // Listenable because registered
            assert!(!mailbox.acceptable(peer_pk2).await.peer().is_empty());
            // Not listenable because not registered
            assert!(mailbox.acceptable(peer_pk3).await.peer().is_empty());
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

            let reservation = mailbox.accept(peer_pk.clone(), (), ()).await;
            assert!(reservation.is_none());

            oracle.track(0, Set::try_from([peer_pk.clone()]).unwrap());
            context.sleep(Duration::from_millis(10)).await; // Allow register to process

            assert!(!mailbox.acceptable(peer_pk.clone()).await.peer().is_empty());

            let reservation = mailbox.accept(peer_pk.clone(), (), ()).await;
            assert!(reservation.is_some());

            assert!(mailbox.acceptable(peer_pk.clone()).await.peer().is_empty());

            let failed_reservation = mailbox.accept(peer_pk.clone(), (), ()).await;
            assert!(failed_reservation.is_none());

            drop(reservation.unwrap());
            context.sleep(Duration::from_millis(1_010)).await; // Allow release and rate limit to pass

            let reservation_after_release = mailbox.accept(peer_pk.clone(), (), ()).await;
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
                vec![(boot_pk.clone(), boot_addr.into(), ())],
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
            assert!(
                !mailbox
                    .acceptable(secondary_pk.clone())
                    .await
                    .peer()
                    .is_empty()
            );

            let secondary_info = new_peer_info(
                &mut secondary_signer,
                &ip_namespace,
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9002),
                context.current().epoch_millis(),
                Some(secondary_pk.clone()),
                false,
            );
            mailbox.peers(vec![(types::Signed::Keyed(secondary_info), ())]);
            context.sleep(Duration::from_millis(10)).await;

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
            assert!(!mailbox.acceptable(pk).await.peer().is_empty());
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
                vec![(boot_pk.clone(), boot_addr.into(), ())],
            );

            let TestHarness { mailbox, .. } = setup_actor(context.child("actor"), cfg_initial);

            let reservation = mailbox.dial(boot_pk.clone()).await;
            assert!(reservation.is_some());
            if let Some((res, _)) = reservation {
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
            let reservation = connect_to_peer(&mailbox, &pk1, peer_mailbox).await;
            let invalid_bit_vec = types::BitVec {
                index: 0,
                bits: BitMap::ones(2),
            };
            mailbox.bit_vec(pk1.clone(), reservation.id(), invalid_bit_vec);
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
                    .connect(peer1_pk.clone(), (), peer_mailbox1.clone(), false)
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

            let r1 = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox1.clone()).await;

            mailbox.construct(peer1_pk.clone(), r1.id(), None);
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
            mailbox.peers(vec![(types::Signed::Keyed(peer1_info), ())]);
            context.sleep(Duration::from_millis(10)).await;

            mailbox.construct(peer1_pk.clone(), r1.id(), None);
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
                r1.id(),
                types::BitVec {
                    index: 0,
                    bits: peer1_knowledge_s0,
                },
            );

            match peer_receiver1.recv().await {
                Some(peer::Message::Peers(infos)) => {
                    assert_eq!(infos.len(), 1, "Expected 1 Info (for peer1)");
                    assert_eq!(infos[0].name, peer1_pk);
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
            let r2 = connect_to_peer(&mailbox, &peer2_pk, peer_mailbox2).await;

            // Run this several times since the bitvec given may have index 1 or 2.
            let mut indices = HashSet::new();
            for _ in 0..100 {
                mailbox.construct(peer2_pk.clone(), r2.id(), None);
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
            let r1 = connect_to_peer(&mailbox, &peer1_pk, peer_mailbox).await;
            let ts = context.current().epoch_millis();
            let infos = [(&mut signer2, 2002), (&mut signer3, 2003)]
                .into_iter()
                .map(|(signer, port)| {
                    let info = new_peer_info(
                        signer,
                        &ip_namespace,
                        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                        ts,
                        None,
                        false,
                    );
                    (types::Signed::Keyed(info), ())
                })
                .collect();
            mailbox.peers(infos);
            context.sleep(Duration::from_millis(10)).await;
            let _r2 = connect_to_peer(&mailbox, &peer2_pk, new_peer_mailbox()).await;
            let _r3 = connect_to_peer(&mailbox, &peer3_pk, new_peer_mailbox()).await;

            // Request repeatedly with a bit vector that marks nothing as known. Each reply
            // is capped at one record, so every candidate must be sampled over time.
            let mut seen = HashSet::new();
            for _ in 0..100 {
                mailbox.bit_vec(
                    peer1_pk.clone(),
                    r1.id(),
                    types::BitVec {
                        index: 0,
                        bits: BitMap::zeroes(peers.len() as u64),
                    },
                );
                let Some(peer::Message::Peers(reply)) = peer_receiver.recv().await else {
                    panic!("expected Peers reply");
                };
                assert_eq!(reply.len(), 1);
                seen.insert(reply[0].name.clone());
            }
            for expected in [&tracker_pk, &peer2_pk, &peer3_pk] {
                assert!(seen.contains(expected), "{expected:?} was never sampled");
            }
        });
    }

    /// Starts a tracker whose peers each carry a `u8` suite and that tracks two peer sets.
    fn setup_suites(
        context: deterministic::Context,
        cfg: Config<PublicKey, u8>,
    ) -> (Mailbox<PublicKey, u8>, Oracle<PublicKey, u8>) {
        let (actor, mailbox, oracle) = Actor::new(context, cfg, |_, _| true);
        actor.start();
        (mailbox, oracle)
    }

    /// Returns a peer set that registers the local peer and `peer` under `suite`.
    fn suited(local: &PublicKey, peer: &PublicKey, suite: u8) -> PeerSet<PublicKey, u8> {
        let peers = Map::try_from([(local.clone(), suite), (peer.clone(), suite)]).unwrap();
        PeerSet::from_suites(peers.into())
    }

    /// Checks that a peer registered under different suites by two tracked peer sets is accepted
    /// under either, latest first, and that a suite two sets repeat is listed once.
    #[test]
    fn test_peer_is_accepted_under_every_tracked_suite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let cfg = default_test_config(&context, signer, Vec::new());
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let pk = new_signer_and_pk(1).1;

            // Two sets that repeat a suite list it once.
            oracle.track(0, suited(&local, &pk, 1));
            oracle.track(1, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(mailbox.acceptable(pk.clone()).await.peer(), [1]);

            // A set with a new suite evicts the first set and leaves both suites registered.
            oracle.track(2, suited(&local, &pk, 2));
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(mailbox.acceptable(pk.clone()).await.peer(), [2, 1]);
            assert!(mailbox.accept(pk.clone(), 1, 1).await.is_some());

            // A newer set updates the preferred suite and evicts the oldest set.
            oracle.track(3, suited(&local, &pk, 0));
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(mailbox.acceptable(pk).await.peer(), [0, 2]);
        });
    }

    /// Checks that a connection survives a new peer set that registers a different suite, and
    /// closes once the set that registered its own suite is evicted.
    #[test]
    fn test_connection_closes_when_its_suite_is_evicted() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let cfg = default_test_config(&context, signer, Vec::new());
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let pk = new_signer_and_pk(1).1;

            // Connect to the peer under its first suite.
            oracle.track(0, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;
            let _reservation = mailbox
                .accept(pk.clone(), 1, 1)
                .await
                .expect("peer must reserve");
            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk.clone(), 1, peer_mailbox, false)
                    .await
                    .is_some()
            );

            // A set that registers a new suite keeps the connection.
            oracle.track(1, suited(&local, &pk, 2));
            context.sleep(Duration::from_millis(10)).await;
            assert!(peer_receiver.recv().now_or_never().is_none());

            // The next set evicts the one that registered the connection's suite.
            oracle.track(2, suited(&local, &pk, 2));
            assert!(matches!(
                peer_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
        });
    }

    /// Checks that a reservation made under a suite cannot connect once the peer set that
    /// registered the suite is evicted, and that the evicted suite is refused afterwards.
    #[test]
    fn test_evicted_suite_cannot_connect_or_reserve() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let cfg = default_test_config(&context, signer, Vec::new());
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let pk = new_signer_and_pk(1).1;

            // Reserve the peer under the first suite.
            oracle.track(0, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;
            let reservation = mailbox
                .accept(pk.clone(), 1, 1)
                .await
                .expect("peer must reserve");

            // Evict the suite before the reservation connects.
            oracle.track(1, suited(&local, &pk, 2));
            oracle.track(2, suited(&local, &pk, 2));
            context.sleep(Duration::from_millis(10)).await;
            let (peer_mailbox, _peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk.clone(), 1, peer_mailbox, false)
                    .await
                    .is_none(),
                "discovery connect rejection must omit the greeting"
            );

            // The evicted suite is refused and the remaining one accepted.
            drop(reservation);
            context.sleep(Duration::from_millis(400)).await;
            assert!(mailbox.accept(pk.clone(), 1, 1).await.is_none());
            assert!(mailbox.accept(pk, 2, 2).await.is_some());
        });
    }

    /// Checks that a reservation made before its peer left every tracked set is decided when it
    /// connects, from the sets tracked then: admitted if a set registers its suite for the peer
    /// again, and refused if the sets that add the peer back register another suite.
    #[rstest]
    #[case::same_suite(1, true)]
    #[case::other_suite(2, false)]
    fn test_readded_peer_is_decided_at_connect(#[case] suite: u8, #[case] admitted: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let cfg = default_test_config(&context, signer, Vec::new());
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let pk = new_signer_and_pk(1).1;
            let other = new_signer_and_pk(2).1;

            // Reserve the peer under suite 1.
            oracle.track(0, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;
            let _reservation = mailbox
                .accept(pk.clone(), 1, 1)
                .await
                .expect("peer must reserve");

            // Two sets without the peer remove it from every tracked set, and a third adds it
            // back before the reservation connects.
            oracle.track(1, suited(&local, &other, 1));
            oracle.track(2, suited(&local, &other, 1));
            oracle.track(3, suited(&local, &pk, suite));
            context.sleep(Duration::from_millis(10)).await;
            let (peer_mailbox, _peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            let greeting = mailbox.connect(pk, 1, peer_mailbox, false).await;
            assert_eq!(greeting.is_some(), admitted);
        });
    }

    /// Returns a tracker whose bootstrapper is configured under suite 0, with the name of the
    /// local node and of the bootstrapper.
    fn setup_bootstrapper(
        context: &deterministic::Context,
    ) -> (
        Mailbox<PublicKey, u8>,
        Oracle<PublicKey, u8>,
        PublicKey,
        PublicKey,
    ) {
        let (signer, local) = new_signer_and_pk(0);
        let boot = new_signer_and_pk(99).1;
        let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
        let mut cfg = default_test_config(
            context,
            signer.clone(),
            vec![(boot.clone(), address.into(), 0)],
        );
        cfg.myself.keys = Arc::new(types::Parity(types::Keyed(signer)));
        let (mailbox, oracle) = setup_suites(context.child("actor"), cfg);
        (mailbox, oracle, local, boot)
    }

    /// Dials the bootstrapper, expects the dial to run under peer suite `suite`, and connects it
    /// under own suite `suite`. Returns the reservation and the peer mailbox receiver of the
    /// connection.
    async fn dial_bootstrapper(
        context: &deterministic::Context,
        mailbox: &Mailbox<PublicKey, u8>,
        boot: &PublicKey,
        suite: u8,
    ) -> (
        tracker::Reservation<PublicKey, u8>,
        mailbox::UnreliableReceiver<peer::Message<PublicKey>>,
    ) {
        let (reservation, pair) = mailbox
            .dial(boot.clone())
            .await
            .expect("bootstrapper must reserve");
        assert_eq!(pair.peer, suite);
        let (peer_mailbox, receiver) =
            peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
        assert!(
            mailbox
                .connect(boot.clone(), suite, peer_mailbox, true)
                .await
                .is_some()
        );
        (reservation, receiver)
    }

    /// Checks that a set that names a bootstrapper under another suite replaces its connection
    /// without a gap. The connection under the configured suite stays open, the node dials the
    /// new suite, and the old connection is asked to close once, after this end's router has
    /// installed the replacement. The replaced suite admits no new connection, while the old
    /// connection runs and after it closed.
    ///
    /// ```text
    ///   bootstrapper suite   connections       admitted   dialed
    ///   0, configured        (0, 0)            -          -
    ///   7, set 0             (0, 0)            7          (7, 7)
    ///   7                    (0, 0) (7, 7)     -          -        routed, then (0, 0) closes
    ///   7                    (7, 7)            -          -
    ///   7                    -                 7          (7, 7)
    /// ```
    #[test]
    fn test_bootstrapper_connection_is_replaced_under_the_suite_a_set_names() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, local, boot) = setup_bootstrapper(&context);

            // No peer set names the bootstrapper. Connect under its configured suite.
            assert_eq!(mailbox.acceptable(boot.clone()).await.peer(), [0]);
            let (old, mut old_receiver) = dial_bootstrapper(&context, &mailbox, &boot, 0).await;

            // A peer set names it under suite 7. The connection stays open. Only suite 7 is
            // admitted, to replace it, and suite 0 admits no new connection.
            oracle.track(0, suited(&local, &boot, 7));
            context.sleep(Duration::from_millis(400)).await;
            assert!(old_receiver.recv().now_or_never().is_none());
            assert_eq!(mailbox.acceptable(boot.clone()).await.peer(), [7]);
            assert!(mailbox.accept(boot.clone(), 0, 0).await.is_none());

            // The node dials the new suite. The old connection stays open while the replacement
            // connects.
            let (replacement, mut new_receiver) =
                dial_bootstrapper(&context, &mailbox, &boot, 7).await;
            assert!(old_receiver.recv().now_or_never().is_none());

            // Once the router has installed the replacement, the tracker asks the old
            // connection to close, once. A request on the same queue returns only after the
            // tracker has handled the report.
            let _ = mailbox.routed(boot.clone(), replacement.id());
            assert!(mailbox.acceptable(boot.clone()).await.peer().is_empty());
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));
            drop(old);
            assert!(mailbox.acceptable(boot.clone()).await.peer().is_empty());
            assert!(!matches!(old_receiver.recv().now_or_never(), Some(Some(_))));
            assert!(new_receiver.recv().now_or_never().is_none());

            // The replaced suite is forgotten: with the new connection up nothing is admitted,
            // and once it closes the bootstrapper is admitted and dialed under suite 7 alone.
            context.sleep(Duration::from_millis(400)).await;
            assert!(mailbox.accept(boot.clone(), 0, 0).await.is_none());
            drop(replacement);
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(boot.clone()).await.peer(), [7]);
            assert!(mailbox.accept(boot.clone(), 0, 0).await.is_none());
            let (_reservation, pair) = mailbox.dial(boot).await.expect("bootstrapper must reserve");
            assert_eq!(pair.peer, 7);
        });
    }

    /// Checks that the connection under a replaced bootstrapper suite stays open while the
    /// bootstrapper cannot answer under the new suite. Each replacement dial fails and is counted,
    /// the old connection is never asked to close, and it closes only once a later replacement
    /// is installed.
    #[test]
    fn test_bootstrapper_connection_stays_while_its_replacement_cannot_connect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, local, boot) = setup_bootstrapper(&context);
            let (old, mut old_receiver) = dial_bootstrapper(&context, &mailbox, &boot, 0).await;
            oracle.track(0, suited(&local, &boot, 7));

            // Three replacement dials under suite 7 fail. The old connection stays open.
            for _ in 0..3 {
                context.sleep(Duration::from_millis(400)).await;
                let (replacement, pair) = mailbox
                    .dial(boot.clone())
                    .await
                    .expect("bootstrapper must reserve");
                assert_eq!(pair.peer, 7);
                drop(replacement);
                assert!(mailbox.acceptable(boot.clone()).await.peer().is_empty());
                assert!(old_receiver.recv().now_or_never().is_none());
            }
            let metrics = context.encode();
            assert!(
                metrics.contains(&format!(r#"replacement_failures_total{{peer="{boot}"}} 3"#)),
                "{metrics}"
            );

            // A replay under suite 7 looks current until the old link reports its greeting.
            let key = PrivateKey::from_seed(99);
            let replay = types::NamedInfo::sign(
                boot.clone(),
                IP_NAMESPACE,
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000),
                100,
                7,
                |namespace, message| key.sign(namespace, message),
            );
            mailbox.peers(vec![(types::Signed::Named(replay), 7)]);
            let primary = Set::try_from([local, boot.clone()]).unwrap();
            let position = primary.position(&boot).unwrap() as u64;
            for (start, known) in [(None, true), (Some(200), false)] {
                mailbox.construct(boot.clone(), old.id(), start);
                let Some(peer::Message::BitVec(vector)) = old_receiver.recv().await else {
                    panic!("expected a bit vector on the old link");
                };
                assert_eq!(vector.bits.get(position), known);
            }

            // The fourth dial connects as a replacement of the old connection, which closes once
            // the router has installed it.
            context.sleep(Duration::from_millis(400)).await;
            let (replacement, _new_receiver) =
                dial_bootstrapper(&context, &mailbox, &boot, 7).await;
            assert!(old_receiver.recv().now_or_never().is_none());
            let _ = mailbox.routed(boot.clone(), replacement.id());
            assert!(mailbox.acceptable(boot).await.peer().is_empty());
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));
        });
    }

    /// Checks that a bootstrapper suite a set replaces while the bootstrapper has no connection
    /// is forgotten at once: the bootstrapper is admitted and dialed under the new suite alone,
    /// and a dial under the replaced suite that was reserved before the set is refused when it
    /// connects.
    #[test]
    fn test_bootstrapper_suite_is_forgotten_at_once_without_a_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mailbox, mut oracle, local, boot) = setup_bootstrapper(&context);

            // A dial under the configured suite is reserved when the set arrives.
            let (reservation, pair) = mailbox
                .dial(boot.clone())
                .await
                .expect("bootstrapper must reserve");
            assert_eq!(pair.peer, 0);
            oracle.track(0, suited(&local, &boot, 7));

            // Its handshake completes under suite 0, and the tracker refuses the connection.
            let (peer_mailbox, _receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(boot.clone(), 0, peer_mailbox, true)
                    .await
                    .is_none()
            );
            drop(reservation);

            // Only suite 7 is admitted and dialed.
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(boot.clone()).await.peer(), [7]);
            assert!(mailbox.accept(boot.clone(), 0, 0).await.is_none());
            let (_reservation, pair) = mailbox.dial(boot).await.expect("bootstrapper must reserve");
            assert_eq!(pair.peer, 7);
        });
    }

    /// Checks that a connected bootstrapper stays connected once the last peer set that names it
    /// is evicted, and is reached under that set's suite afterwards.
    #[test]
    fn test_bootstrapper_keeps_connection_after_its_last_set_is_evicted() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let boot_pk = new_signer_and_pk(99).1;
            let other = new_signer_and_pk(1).1;
            let boot_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);
            let cfg = default_test_config(
                &context,
                signer,
                vec![(boot_pk.clone(), boot_addr.into(), 2)],
            );
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);

            // Connect to the bootstrapper under the suite of the set that names it.
            oracle.track(0, suited(&local, &boot_pk, 7));
            context.sleep(Duration::from_millis(10)).await;
            let reservation = mailbox
                .accept(boot_pk.clone(), 7, 7)
                .await
                .expect("bootstrapper must reserve");
            let (peer_mailbox, mut peer_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(boot_pk.clone(), 7, peer_mailbox, false)
                    .await
                    .is_some()
            );

            // Sets that do not name the bootstrapper evict the one that does. The connection
            // stays open.
            oracle.track(1, suited(&local, &other, 7));
            oracle.track(2, suited(&local, &other, 7));
            context.sleep(Duration::from_millis(10)).await;
            assert!(peer_receiver.recv().now_or_never().is_none());

            // Once the connection closes, the bootstrapper is reached under the same suite.
            drop(reservation);
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(boot_pk.clone()).await.peer(), [7]);
            let (_reservation, suite) = mailbox
                .dial(boot_pk)
                .await
                .expect("bootstrapper must reserve");
            assert_eq!(suite.peer, 7);
        });
    }

    /// Connects to `pk` under suite 1, then registers suite 2 for it in a second peer set and
    /// waits out the reservation cooldown. Returns the tracker handles, the reservation, and the
    /// peer mailbox receiver of the connection.
    async fn connect_then_prefer(
        context: &deterministic::Context,
        pk: &PublicKey,
    ) -> (
        Mailbox<PublicKey, u8>,
        Oracle<PublicKey, u8>,
        tracker::Reservation<PublicKey, u8>,
        mailbox::UnreliableReceiver<peer::Message<PublicKey>>,
    ) {
        let (signer, local) = new_signer_and_pk(0);
        let cfg = default_test_config(context, signer, Vec::new());
        let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
        oracle.track(0, suited(&local, pk, 1));
        context.sleep(Duration::from_millis(10)).await;
        let reservation = mailbox
            .accept(pk.clone(), 1, 1)
            .await
            .expect("peer must reserve");
        let (peer_mailbox, peer_receiver) =
            peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
        assert!(
            mailbox
                .connect(pk.clone(), 1, peer_mailbox, false)
                .await
                .is_some()
        );
        assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
        oracle.track(1, suited(&local, pk, 2));
        context.sleep(Duration::from_millis(400)).await;
        (mailbox, oracle, reservation, peer_receiver)
    }

    /// Checks that a peer connected under a suite other than its latest is accepted again under
    /// the latest. Whichever end dials the replacement, the tracker leaves the old connection open
    /// when the replacement connects and closes it once this end's router has installed the
    /// replacement. Releasing the old connection afterwards leaves the new one in place.
    #[rstest]
    // We dial the replacement.
    #[case::dialer(true)]
    // The peer dials the replacement.
    #[case::listener(false)]
    fn test_connection_is_replaced_under_the_latest_suite(#[case] dialer: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // The peer is accepted under the latest suite alone.
            assert_eq!(mailbox.acceptable(pk.clone()).await.peer(), [2]);
            assert!(mailbox.accept(pk.clone(), 1, 1).await.is_none());
            let replacement = if dialer {
                dial_replacement(&context, &mailbox, &mut signer).await
            } else {
                mailbox
                    .accept(pk.clone(), 2, 2)
                    .await
                    .expect("peer must reserve")
            };

            // One replacement runs at a time, also once the cooldown of its reservation is over,
            // and the old connection stays open meanwhile.
            context.sleep(Duration::from_millis(200)).await;
            assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
            assert!(old_receiver.recv().now_or_never().is_none());

            // The replacement connects, and the old connection stays open.
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, dialer).await;
            assert!(
                old_receiver.recv().now_or_never().is_none(),
                "the tracker must leave the old connection open"
            );

            // Once the router has installed the replacement, the tracker closes the old
            // connection. A request on the same queue returns only after the tracker has
            // handled the report.
            let _ = mailbox.routed(pk.clone(), replacement.id());
            assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));

            // Releasing the old connection leaves the new one connected under the latest suite.
            drop(old);
            assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
            assert!(new_receiver.recv().now_or_never().is_none());

            // The tracker still closes the new connection when its suite is evicted.
            oracle.track(2, suited(&local, &pk, 3));
            oracle.track(3, suited(&local, &pk, 3));
            assert!(matches!(
                new_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
        });
    }

    /// Checks that a replacement that does not connect leaves the old connection open, that a
    /// handshake admitted before it and reserved within the cooldown is turned down and counted
    /// as rate limited, and that the peer may then be replaced again.
    #[test]
    fn test_failed_replacement_keeps_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pk = new_signer_and_pk(1).1;
            let (mailbox, _oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // Admit two handshakes. Reserve a replacement for the first and release it without
            // connecting.
            let second = mailbox.acceptable(pk.clone()).await;
            assert_eq!(second.clone().peer(), [2]);
            let replacement = mailbox.accept(pk.clone(), 2, 2).await;
            assert!(replacement.is_some());
            drop(replacement);
            assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
            assert!(old_receiver.recv().now_or_never().is_none());

            // The second handshake, reserved within the cooldown, is turned down and counted as
            // rate limited.
            let limits = || {
                let line = format!("actor_directory_limits_total{{peer=\"{pk}\"}} 1");
                context.encode().lines().any(|metric| metric == line)
            };
            assert!(!limits());
            assert!(mailbox.listen(pk.clone(), 2, 2, second).await.is_none());
            assert!(limits(), "{}", context.encode());

            // After the cooldown the peer may replace the connection.
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.acceptable(pk.clone()).await.peer(), [2]);
            assert!(mailbox.accept(pk, 2, 2).await.is_some());
            assert!(old_receiver.recv().now_or_never().is_none());
        });
    }

    /// Checks that a replacement under the latest suite waits for the reservation cooldown
    /// started by the older suite, and succeeds once the cooldown elapses.
    #[test]
    fn test_replacement_waits_for_the_cooldown() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let cfg = default_test_config(&context, signer, Vec::new());
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let (mut peer_signer, pk) = new_signer_and_pk(1);
            oracle.track(0, suited(&local, &pk, 1));
            oracle.track(1, suited(&local, &pk, 2));
            let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
            let timestamp = context.current().epoch_millis();
            let info = new_peer_info(
                &mut peer_signer,
                IP_NAMESPACE,
                address,
                timestamp,
                None,
                false,
            );
            mailbox.peers(vec![(types::Signed::Keyed(info), 2)]);

            // A connection under the older suite starts the cooldown.
            let old = mailbox
                .accept(pk.clone(), 1, 1)
                .await
                .expect("older suite must reserve");
            let (peer_mailbox, _old_receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk.clone(), 1, peer_mailbox, false)
                    .await
                    .is_some()
            );

            // Within that cooldown the latest suite waits before dialing, accepting, or reserving.
            assert!(mailbox.dialable().await.peers.is_empty());
            assert!(mailbox.acceptable(pk.clone()).await.peer().is_empty());
            assert!(mailbox.accept(pk.clone(), 2, 2).await.is_none());

            // Once the cooldown elapses, the latest suite is accepted and reserved.
            context.sleep(Duration::from_millis(400)).await;
            assert_eq!(mailbox.dialable().await.peers, vec![pk.clone()]);
            assert_eq!(mailbox.acceptable(pk.clone()).await.peer(), [2]);
            let new = mailbox
                .accept(pk.clone(), 2, 2)
                .await
                .expect("latest suite must reserve");
            drop((old, new));
        });
    }

    /// Learns the address of the peer of `signer`, then dials a replacement for its connection
    /// under suite 2. Returns the reservation.
    async fn dial_replacement(
        context: &deterministic::Context,
        mailbox: &Mailbox<PublicKey, u8>,
        signer: &mut PrivateKey,
    ) -> tracker::Reservation<PublicKey, u8> {
        let pk = signer.public_key();
        let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1001);
        let timestamp = context.current().epoch_millis();
        let info = new_peer_info(signer, IP_NAMESPACE, address, timestamp, None, false);
        mailbox.peers(vec![(types::Signed::Keyed(info), 2)]);
        let (replacement, suite) = mailbox.dial(pk).await.expect("peer must reserve");
        assert_eq!(suite.peer, 2);
        replacement
    }

    /// Connects the replacement reserved for `pk`, as its dialer if `dialer` is set and as its
    /// listener otherwise. Returns the peer mailbox receiver of the replacement.
    async fn connect_replacement(
        context: &deterministic::Context,
        mailbox: &Mailbox<PublicKey, u8>,
        pk: &PublicKey,
        dialer: bool,
    ) -> mailbox::UnreliableReceiver<peer::Message<PublicKey>> {
        let (peer_mailbox, receiver) =
            peer::Mailbox::new(context.child("new_peer_mailbox"), NZUsize!(1));
        assert!(
            mailbox
                .connect(pk.clone(), 2, peer_mailbox, dialer)
                .await
                .is_some()
        );
        receiver
    }

    /// Checks that once a replacement connects, the tracker answers gossip on the connection that
    /// asks: the replacement on the replacement, and the old connection, which it still holds, on
    /// the old connection. Once the old connection is released, the replacement is still answered,
    /// and gossip that carries the released reservation gets no answer.
    #[test]
    fn test_gossip_is_answered_on_the_asking_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, _oracle, old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;
            let replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;

            // The replacement receives the bit vector it asks for. A request from the old
            // connection is answered on the old connection and not on the replacement. The
            // tracker handles it before it answers the query that follows.
            mailbox.construct(pk.clone(), replacement.id(), None);
            assert!(matches!(
                new_receiver.recv().await,
                Some(peer::Message::BitVec(_))
            ));
            mailbox.construct(pk.clone(), old.id(), None);
            let _ = mailbox.dialable().await;
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::BitVec(_)))
            ));
            assert!(new_receiver.recv().now_or_never().is_none());

            // The peers a bit vector asks for go to the connection that sent it.
            let bit_vec = types::BitVec {
                index: 1,
                bits: BitMap::zeroes(2),
            };
            mailbox.bit_vec(pk.clone(), replacement.id(), bit_vec.clone());
            assert!(matches!(
                new_receiver.recv().await,
                Some(peer::Message::Peers(_))
            ));
            mailbox.bit_vec(pk.clone(), old.id(), bit_vec.clone());
            let _ = mailbox.dialable().await;
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Peers(_)))
            ));
            assert!(new_receiver.recv().now_or_never().is_none());

            // Gossip from the released old connection is not answered on the replacement.
            let released = old.id();
            drop(old);
            mailbox.construct(pk.clone(), released, None);
            mailbox.bit_vec(pk.clone(), released, bit_vec);
            let _ = mailbox.dialable().await;
            assert!(new_receiver.recv().now_or_never().is_none());

            // The replacement is the peer's connection and still receives what it asks for.
            mailbox.construct(pk, replacement.id(), None);
            assert!(matches!(
                new_receiver.recv().await,
                Some(peer::Message::BitVec(_))
            ));
        });
    }

    /// Checks the form of the reply to a bit vector, which follows the protocol of the set it
    /// asks about (here an even suite is keyed and an odd one named). A set of a keyed suite
    /// answers with legacy `Peers`. A set of a named suite answers with `NamedPeers` for that set,
    /// holding only records of its suite.
    #[test]
    fn test_reply_format_follows_the_set() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let mut cfg = default_test_config(&context, signer.clone(), Vec::new());
            cfg.myself.keys = Arc::new(types::Parity(types::Keyed(signer)));
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let (mut peer_signer, pk) = new_signer_and_pk(1);

            // Set 0 names both peers under keyed suite 2, set 1 under named suite 1.
            oracle.track(0, suited(&local, &pk, 2));
            oracle.track(1, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;

            // Connect the peer and hold a record of it under each suite.
            let reservation = mailbox.accept(pk.clone(), 2, 2).await.unwrap();
            let (peer_mailbox, mut receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(8));
            assert!(
                mailbox
                    .connect(pk.clone(), 2, peer_mailbox, false)
                    .await
                    .is_some()
            );
            let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2001);
            let timestamp = context.current().epoch_millis();
            let keyed = new_peer_info(
                &mut peer_signer,
                IP_NAMESPACE,
                address,
                timestamp,
                None,
                false,
            );
            mailbox.keyed(vec![keyed]);
            let named = types::NamedInfo::sign(
                pk.clone(),
                IP_NAMESPACE,
                address,
                timestamp,
                1,
                |namespace, message| peer_signer.sign(namespace, message),
            );
            mailbox.peers(vec![(types::Signed::Named(named.clone()), 1)]);
            context.sleep(Duration::from_millis(10)).await;

            // Set 0 answers with legacy Peers holding the local record and the peer's.
            let ask = |index| types::BitVec {
                index,
                bits: BitMap::zeroes(2),
            };
            mailbox.bit_vec(pk.clone(), reservation.id(), ask(0));
            let Some(peer::Message::Peers(peers)) = receiver.recv().await else {
                panic!("expected legacy Peers for a set of a keyed suite");
            };
            assert_eq!(peers.len(), 2);

            // Set 1 answers with NamedPeers for set 1 holding both records under scheme 1.
            mailbox.bit_vec(pk.clone(), reservation.id(), ask(1));
            let Some(peer::Message::NamedPeers(peers)) = receiver.recv().await else {
                panic!("expected NamedPeers for a set of a named suite");
            };
            assert_eq!(peers.index, 1);
            assert_eq!(peers.named.len(), 2);
            assert!(peers.named.iter().all(|info| info.scheme == 1));
            assert!(peers.named.contains(&named));
            assert!(receiver.recv().now_or_never().is_none());
        });
    }

    /// Checks that the reply to a bit vector for set `i` is `NamedPeers` for set `i`, with the
    /// record held under the suite that set registers for the peer.
    #[test]
    fn test_named_peers_reply_carries_its_set() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (signer, local) = new_signer_and_pk(0);
            let mut cfg = default_test_config(&context, signer.clone(), Vec::new());
            cfg.myself.keys = Arc::new(types::Parity(types::Keyed(signer)));
            let (mailbox, mut oracle) = setup_suites(context.child("actor"), cfg);
            let (peer_signer, pk) = new_signer_and_pk(1);

            // Sets 0 and 1 name both peers under named suites 1 and 3.
            for (index, suite) in [(0, 1), (1, 3)] {
                oracle.track(index, suited(&local, &pk, suite));
            }
            context.sleep(Duration::from_millis(10)).await;

            // Connect the peer and hold a record of it under each suite.
            let reservation = mailbox.accept(pk.clone(), 3, 3).await.unwrap();
            let (peer_mailbox, mut receiver) =
                peer::Mailbox::new(context.child("peer_mailbox"), NZUsize!(8));
            assert!(
                mailbox
                    .connect(pk.clone(), 3, peer_mailbox, false)
                    .await
                    .is_some()
            );
            let timestamp = context.current().epoch_millis();
            let record = |port, scheme| {
                types::NamedInfo::sign(
                    pk.clone(),
                    IP_NAMESPACE,
                    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                    timestamp,
                    scheme,
                    |namespace, message| peer_signer.sign(namespace, message),
                )
            };
            let held = [(0, record(2001, 1)), (1, record(2003, 3))];
            mailbox.peers(
                held.iter()
                    .map(|(_, info)| (types::Signed::Named(info.clone()), info.scheme))
                    .collect(),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Each set answers with its own index, the record of the peer held under its suite
            // and the local record signed under its suite.
            for (index, info) in held {
                let bit_vec = types::BitVec {
                    index,
                    bits: BitMap::zeroes(2),
                };
                mailbox.bit_vec(pk.clone(), reservation.id(), bit_vec);
                let Some(peer::Message::NamedPeers(peers)) = receiver.recv().await else {
                    panic!("expected NamedPeers");
                };
                assert_eq!(peers.index, index);
                let scheme = info.scheme;
                let theirs: Vec<_> = peers
                    .named
                    .iter()
                    .filter(|named| named.name == pk)
                    .collect();
                assert_eq!(theirs, [&info]);
                assert!(peers.named.iter().all(|named| named.scheme == scheme));

                // The reply is one message.
                assert!(receiver.recv().now_or_never().is_none());
            }
        });
    }

    /// Checks that a malformed bit vector closes only the connection that holds the reservation
    /// it is reported under. Under the reservation of the old connection, still held, it closes
    /// that connection alone, and once released it closes nothing. Under the replacement's, it
    /// closes the replacement and the tracker drops its mailbox.
    #[test]
    fn test_invalid_bit_vec_closes_only_a_held_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, _oracle, old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // Dial a replacement and connect it. The old connection stays open.
            let replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;

            // A bit vector longer than its peer set, reported under the held old reservation,
            // closes the old connection and leaves the replacement open. The tracker handles it
            // before it answers the query that follows.
            let bit_vec = types::BitVec {
                index: 1,
                bits: BitMap::ones(3),
            };
            mailbox.bit_vec(pk.clone(), old.id(), bit_vec.clone());
            let _ = mailbox.dialable().await;
            assert!(matches!(
                old_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));
            assert!(
                new_receiver.recv().now_or_never().is_none(),
                "a bit vector under the old reservation must leave the replacement open"
            );

            // So does one under the old reservation once it is released.
            let released = old.id();
            drop(old);
            mailbox.bit_vec(pk.clone(), released, bit_vec.clone());
            let _ = mailbox.dialable().await;
            assert!(
                new_receiver.recv().now_or_never().is_none(),
                "a bit vector under a released reservation must leave the replacement open"
            );

            // One under the reservation of the replacement closes it, and the tracker drops its
            // mailbox.
            mailbox.bit_vec(pk, replacement.id(), bit_vec);
            let _ = mailbox.dialable().await;
            assert!(matches!(
                new_receiver.recv().now_or_never(),
                Some(Some(peer::Message::Kill))
            ));
            assert!(matches!(new_receiver.recv().now_or_never(), Some(None)));
        });
    }

    /// Checks that evicting the suite of a connected replacement closes it and leaves the old
    /// connection open while the suite of that connection stays registered.
    #[test]
    fn test_evicted_suite_closes_connected_replacement() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // Dial a replacement and connect it.
            let _replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;

            // A peer set that registers the old suite alone leaves the suite of the replacement
            // registered in the set before it. A request on the same queue returns only after the
            // tracker has processed the set.
            oracle.track(2, suited(&local, &pk, 1));
            let _ = mailbox.dialable().await;
            assert!(
                new_receiver.recv().now_or_never().is_none(),
                "the replacement must stay open while its suite is registered"
            );

            // A second such set evicts the suite of the replacement, which closes it.
            oracle.track(3, suited(&local, &pk, 1));
            let _ = mailbox.dialable().await;
            assert!(
                matches!(
                    new_receiver.recv().now_or_never(),
                    Some(Some(peer::Message::Kill))
                ),
                "evicting the suite of a connected replacement must close it"
            );
            assert!(
                old_receiver.recv().now_or_never().is_none(),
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
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // Dial a replacement and connect it. The old connection stays open.
            let _replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;
            assert!(old_receiver.recv().now_or_never().is_none());

            // Blocking the peer closes both connections.
            crate::block_peer(&mut oracle, pk);
            assert!(matches!(
                old_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
            assert!(matches!(
                new_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
        });
    }

    /// Checks that a replacement whose suite is evicted while it is only reserved is turned down
    /// when it connects, and that the old connection stays open.
    #[test]
    fn test_stale_replacement_is_rejected_at_connect() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;
            let _replacement = dial_replacement(&context, &mailbox, &mut signer).await;

            // Two peer sets that register the old suite alone evict the suite of the replacement.
            oracle.track(2, suited(&local, &pk, 1));
            oracle.track(3, suited(&local, &pk, 1));

            // The replacement connects and gets no greeting, which closes it.
            let (peer_mailbox, _new_receiver) =
                peer::Mailbox::new(context.child("new_peer_mailbox"), NZUsize!(1));
            assert!(
                mailbox
                    .connect(pk.clone(), 2, peer_mailbox, true)
                    .await
                    .is_none()
            );
            assert!(
                old_receiver.recv().now_or_never().is_none(),
                "a rejected replacement must leave the old connection open"
            );
        });
    }

    /// Checks that a dialed replacement is judged once, when it is reserved: a peer set that
    /// registers the suite of the old connection again while the handshake runs does not refuse
    /// it. The replacement connects and retires the old connection, nothing counts as a failed
    /// replacement, and a later replacement moves the connection back to the preferred suite.
    #[test]
    fn test_replacement_is_installed_after_its_suite_rolls_back() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;
            let replacement = dial_replacement(&context, &mailbox, &mut signer).await;

            // A set registers suite 1 again while set 1 still registers suite 2, so suite 1 is
            // preferred over suite 2.
            oracle.track(2, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;

            // The replacement connects and retires the old connection once routed.
            let _new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;
            let _ = mailbox.routed(pk.clone(), replacement.id());
            assert!(matches!(
                old_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
            drop(old);
            context.sleep(Duration::from_millis(10)).await;
            let failures = format!("actor_directory_replacement_failures_total{{peer=\"{pk}\"}}");
            assert!(
                !context
                    .encode()
                    .lines()
                    .any(|line| line.starts_with(&failures)),
                "{}",
                context.encode()
            );

            // After the cooldown, a replacement is dialed under the preferred suite 1.
            context.sleep(Duration::from_millis(400)).await;
            let (_back, suite) = mailbox.dial(pk).await.expect("peer must reserve");
            assert_eq!(suite.peer, 1);
        });
    }

    /// Checks that a replacement connects next to an old connection that is closing because its
    /// suite was evicted, even if a set registered that suite again before the old connection was
    /// released.
    #[test]
    fn test_replacement_connects_next_to_a_closing_connection() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;
            let _replacement = dial_replacement(&context, &mailbox, &mut signer).await;

            // Evicting suite 1 closes the old connection. A later set registers suite 1 again
            // before the old connection is released.
            oracle.track(2, suited(&local, &pk, 2));
            assert!(matches!(
                old_receiver.recv().await,
                Some(peer::Message::Kill)
            ));
            oracle.track(3, suited(&local, &pk, 1));
            context.sleep(Duration::from_millis(10)).await;

            // The replacement connects.
            let _new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;
        });
    }

    /// Checks that the tracker drops the mailbox of a connected replacement, without sending it
    /// `Kill`, once the replacement is released while the old reservation is still held.
    #[test]
    fn test_released_replacement_is_forgotten() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, _oracle, _old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;

            // Dial a replacement and connect it.
            let replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;
            assert!(new_receiver.recv().now_or_never().is_none());

            // Release the replacement. A request on the same queue returns only after the tracker
            // has processed the release, and by then it has dropped the mailbox.
            drop(replacement);
            let _ = mailbox.dialable().await;
            assert!(
                matches!(new_receiver.recv().now_or_never(), Some(None)),
                "a released replacement must be forgotten without Kill"
            );
            assert!(
                old_receiver.recv().now_or_never().is_none(),
                "the old connection must stay open"
            );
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
            let (_, local) = new_signer_and_pk(0);
            let (mut signer, pk) = new_signer_and_pk(1);
            let (mailbox, mut oracle, old, mut old_receiver) =
                connect_then_prefer(&context, &pk).await;
            let replacement = dial_replacement(&context, &mailbox, &mut signer).await;
            let mut new_receiver = connect_replacement(&context, &mailbox, &pk, true).await;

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
                    oracle.track(2, suited(&local, &pk, 1));
                    oracle.track(3, suited(&local, &pk, 1));
                    assert!(matches!(
                        new_receiver.recv().await,
                        Some(peer::Message::Kill)
                    ));
                    replacement.as_ref().unwrap().id()
                }
                Before::Released => replacement.take().unwrap().id(),
            };
            let _ = mailbox.routed(pk.clone(), id);
            let _ = mailbox.dialable().await;

            // The report sends no Kill. A connection the tracker still holds has nothing pending,
            // and one it released or withdrew before the report has ended.
            let ended = match before {
                Before::Session => [false, false],
                Before::Promoted => [true, false],
                Before::Revoked | Before::Released => [false, true],
            };
            for (receiver, ended, name) in [
                (&mut old_receiver, ended[0], "old connection"),
                (&mut new_receiver, ended[1], "replacement"),
            ] {
                let polled = receiver.recv().now_or_never();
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
}
