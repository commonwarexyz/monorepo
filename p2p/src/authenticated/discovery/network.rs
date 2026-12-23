//! Implementation of an `authenticated` network.

use super::{
    Upgrader,
    actors::{dialer, listener, spawner, tracker},
    config::{Config, min_message_size},
};
use crate::{
    Channel,
    authenticated::{
        MAX_PAYLOAD_OVERHEAD, Suite,
        channels::{self, Channels},
        discovery::types::{InfoVerifier, Myself},
        max_size, router,
        stream::Config as StreamConfig,
    },
    sizing::max_retained_peers,
};
use commonware_macros::select;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Network as RNetwork, Quota, Resolver, Spawner, spawn_cell,
};
use commonware_stream::utils::Timeout;
use commonware_utils::{SystemTimeExt, Widen, ordered::Set, union};
use rand_core::CryptoRng;
use std::sync::Arc;
use tracing::{debug, info};

/// Unique suffix for discovery tracker messages.
const TRACKER_SUFFIX: &[u8] = b"_TRACKER";

/// Unique suffix for stream authentication.
const STREAM_SUFFIX: &[u8] = b"_STREAM";

/// Unique suffix for signed discovery address records.
const IP_SUFFIX: &[u8] = b"_IP";

/// Implementation of an `authenticated` network.
pub struct Network<E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics, U: Upgrader> {
    context: ContextCell<E>,
    cfg: Config<U>,
    max_frame_size: u32,
    max_peer_set_size: u64,

    channels: Channels<U::Name>,
    tracker: tracker::Actor<E, U::Name, U::Suite>,
    tracker_mailbox: tracker::Mailbox<U::Name, U::Suite>,
    info_verifier: InfoVerifier<U>,
}

impl<E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics, U: Upgrader> Network<E, U>
where
    U::Suite: Suite,
{
    /// Create a new instance of an `authenticated` network.
    ///
    /// # Parameters
    ///
    /// * `cfg`: Configuration for the network.
    ///
    /// # Returns
    ///
    /// * A tuple containing the network instance and the oracle that
    ///   can be used by a developer to configure which peers are authorized.
    ///
    /// # Panics
    ///
    /// Panics if the configured payload limit exceeds the stream limit or is too small for peer
    /// discovery messages ([`Config::max_message_size`]), or if capacity arithmetic overflows.
    pub fn new(context: E, cfg: Config<U>) -> (Self, tracker::Oracle<U::Name, U::Suite>) {
        // `max_size` subtracts framing overhead from `U::MAX_SIZE`, so this bound guarantees
        // that adding the overhead back cannot overflow.
        assert!(
            cfg.max_message_size <= max_size::<U>(),
            "maximum message size exceeds stream limit"
        );
        let max_frame_size = cfg
            .max_message_size
            .checked_add(MAX_PAYLOAD_OVERHEAD)
            .expect("maximum frame size overflow");

        // Bootstrappers persist outside the tracked peer-set window. Reserve capacity for each
        // distinct remote identity without folding them into the per-set limit.
        let local = cfg.handshake.name();
        let persistent_peers = Set::from_iter_dedup(
            cfg.bootstrappers
                .iter()
                .map(|(peer, _, _)| peer.clone())
                .filter(|peer| peer != &local),
        )
        .len();
        let max_retained_peers = max_retained_peers(
            cfg.max_peers_per_set,
            cfg.tracked_peer_sets,
            persistent_peers,
        );

        // Use the same identity for local records and peer verification.
        let ip_namespace = union(&union(&cfg.namespace, TRACKER_SUFFIX), IP_SUFFIX);
        let identity = Arc::new(cfg.handshake.identity().clone());
        let myself = Myself {
            name: local.clone(),
            ingress: cfg.dialable.clone(),
            timestamp: context.current().epoch_millis(),
            namespace: ip_namespace.clone(),
            keys: identity.clone(),
        };
        let info_verifier = InfoVerifier::<U>::from_arc(
            local,
            identity,
            cfg.peer_gossip_max_count.get(),
            cfg.synchrony_bound,
            ip_namespace,
        );

        // Peer discovery messages must fit the frame of an application payload at the limit. A
        // frame sized for the local keys and peer-set capacity instead would differ between nodes,
        // and a stream that packs messages could fill one that its peer rejects.
        let min_message_size =
            min_message_size::<U::Name>(cfg.max_peers_per_set, info_verifier.signatures.max_size());
        assert!(
            Widen::<usize>::widen(cfg.max_message_size) >= min_message_size,
            "maximum message size is below the {min_message_size} bytes peer discovery needs"
        );
        let max_peer_set_size: u64 = Widen::widen(cfg.max_peers_per_set.get());

        // Start with no tracked peer sets.
        let (tracker, tracker_mailbox, oracle) = tracker::Actor::new(
            context.child("tracker"),
            tracker::Config {
                myself,
                known: info_verifier.known(),
                bootstrappers: cfg.bootstrappers.clone(),
                allow_private_ips: cfg.allow_private_ips,
                allow_dns: cfg.allow_dns,
                mailbox_size: cfg.mailbox_size,
                max_peers_per_set: cfg.max_peers_per_set.get(),
                tracked_peer_sets: cfg.tracked_peer_sets,
                peer_connection_cooldown: cfg.peer_connection_cooldown,
                peer_gossip_max_count: cfg.peer_gossip_max_count.get(),
                max_frame_size: Widen::widen(max_frame_size),
                dial_fail_limit: cfg.dial_fail_limit,
                block_duration: cfg.block_duration,
            },
            U::pairs,
        );
        let messenger = router::Messenger::unbound();
        let channels = Channels::new(messenger, cfg.max_message_size, max_retained_peers);

        (
            Self {
                context: ContextCell::new(context),
                cfg,
                max_frame_size,
                max_peer_set_size,

                channels,
                tracker,
                tracker_mailbox,
                info_verifier,
            },
            oracle,
        )
    }

    /// Register a new channel over the network.
    ///
    /// # Parameters
    ///
    /// * `channel`: Unique identifier for the channel.
    /// * `rate`: Message quota for the channel. Inbound traffic on each connection is paced
    ///   independently, so a peer is paced on both of its connections while one replaces the
    ///   other. The returned sender applies the same quota independently to each recipient.
    ///
    /// # Backpressure
    ///
    /// All peer connections share the channel's inbound mailbox. Enqueueing never waits for
    /// capacity. When the mailbox is full, the arriving message is dropped and queued messages
    /// remain. There is no per-peer reservation or fairness.
    ///
    /// The mailbox holds one quota burst for every identity allowed by the derived retained-peer
    /// bound. This includes honest traffic since protocol events can synchronize honest senders,
    /// but does not cover receiver stalls or sustained ingress above the receiver's drain rate.
    /// The returned receiver reports this capacity through [`crate::Receiver::capacity`].
    ///
    /// Outbound send invocations from all channels share one router mailbox. The final mailbox
    /// capacity is [`Config::mailbox_size`] plus every registered channel's derived inbound
    /// capacity. This capacity is pooled rather than reserved per channel, and each send uses one
    /// slot regardless of its number of recipients.
    ///
    /// The derived capacity budgets per-recipient quota bursts for every configured remote
    /// identity. It does not reserve space for arbitrary offline recipient identities, so bursts
    /// to those identities may be rejected under backpressure.
    ///
    /// For memory budgeting, multiply the derived retained-peer bound by the burst size and maximum
    /// message size, then add queue and allocator overhead.
    ///
    /// # Panics
    ///
    /// Panics if `channel` is already registered or if the derived channel or router mailbox
    /// capacity overflows.
    ///
    /// # Returns
    ///
    /// * A tuple containing the sender and receiver for the channel (how to communicate
    ///   with external peers on the network). It is safe to close either the sender or receiver
    ///   without impacting the ability to process messages on other channels.
    pub fn register(
        &mut self,
        channel: Channel,
        rate: Quota,
    ) -> (channels::Sender<U::Name, E>, channels::Receiver<U::Name>) {
        let context = self
            .context
            .child("channel")
            .with_attribute("index", channel);
        self.channels.register(channel, rate, context)
    }

    /// Starts the network.
    ///
    /// After the network is started, it is not possible to add more channels.
    ///
    /// # Panics
    ///
    /// Panics if adding the internal mailbox capacity to the registered channel capacities
    /// overflows.
    pub fn start(mut self) -> Handle<()> {
        // Size the router mailbox from the registered channels before binding their senders.
        // Submissions made before binding are accepted and dropped.
        let (router, router_mailbox) = router::Actor::new(
            self.context.child("router"),
            router::Config {
                mailbox_size: self.channels.outbound_mailbox_size(self.cfg.mailbox_size),
            },
        );
        self.channels.bind(router_mailbox.clone());
        spawn_cell!(self.context, self.run(router, router_mailbox))
    }

    async fn run(
        self,
        router: router::Actor<E, U::Name>,
        router_mailbox: router::Mailbox<U::Name>,
    ) {
        // Start tracker
        let mut tracker_task = self.tracker.start();

        // Start router
        let mut router_task = router.start(self.channels);

        // Start spawner
        let (spawner, spawner_mailbox) = spawner::Actor::new(
            self.context.child("spawner"),
            spawner::Config {
                mailbox_size: self.cfg.mailbox_size,
                send_batch_size: self.cfg.send_batch_size,
                gossip_bit_vec_frequency: self.cfg.gossip_bit_vec_frequency.get(),
                max_message_size: self.cfg.max_message_size,
                max_peer_set_size: self.max_peer_set_size,
                peer_gossip_max_count: self.cfg.peer_gossip_max_count.get(),
                info_verifier: self.info_verifier,
            },
        );
        let mut spawner_task = spawner.start(self.tracker_mailbox.clone(), router_mailbox);

        // Inbound and outbound connections share the same handshake policy.
        let stream = Arc::new(StreamConfig::new(
            Timeout::new(self.cfg.handshake, self.cfg.handshake_timeout),
            union(&self.cfg.namespace, STREAM_SUFFIX),
            self.max_frame_size,
        ));

        // Start listener
        let listener = listener::Actor::new(
            self.context.child("listener"),
            listener::Config {
                address: self.cfg.listen,
                stream: stream.clone(),
                allow_private_ips: self.cfg.allow_private_ips,
                max_concurrent_handshakes: self.cfg.max_concurrent_handshakes,
                allowed_handshake_rate_per_ip: self.cfg.allowed_handshake_rate_per_ip,
                allowed_handshake_rate_per_subnet: self.cfg.allowed_handshake_rate_per_subnet,
            },
        );
        let mut listener_task =
            listener.start(self.tracker_mailbox.clone(), spawner_mailbox.clone());

        // Start dialer
        let dialer = dialer::Actor::new(
            self.context.child("dialer"),
            dialer::Config {
                stream,
                dial_timeout: self.cfg.dial_timeout.get(),
                dial_frequency: self.cfg.dial_frequency.get(),
                peer_connection_cooldown: self.cfg.peer_connection_cooldown,
                allow_private_ips: self.cfg.allow_private_ips,
            },
        );
        let mut dialer_task = dialer.start(self.tracker_mailbox, spawner_mailbox);

        let mut shutdown = self.context.stopped();

        // If any task completes, the network should stop
        info!("network started");
        select! {
            _ = &mut shutdown => {
                debug!("context shutdown, stopping network");
            },
            tracker = &mut tracker_task => {
                debug!(?tracker, "tracker stopped, shutting down network");
            },
            router = &mut router_task => {
                debug!(?router, "router stopped, shutting down network");
            },
            spawner = &mut spawner_task => {
                debug!(?spawner, "spawner stopped, shutting down network");
            },
            listener = &mut listener_task => {
                debug!(?listener, "listener stopped, shutting down network");
            },
            dialer = &mut dialer_task => {
                debug!(?dialer, "dialer stopped, shutting down network");
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ingress, Manager,
        authenticated::discovery::{
            actors::peer,
            types::{Error as InfoError, Info, RawSignature, Signed},
        },
    };
    use commonware_codec::{Encode, FixedSize as _};
    use commonware_cryptography::{
        Blake3, ChaCha20Poly1305, Signer,
        ed25519::{PrivateKey, PublicKey, Signature},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner, Supervisor as _, deterministic};
    use commonware_stream::{
        Entry as _, SakeCupsSuite, cups,
        cups::Cups,
        sake::{self, Identity, Sake},
    };
    use commonware_utils::{NZUsize, ordered::Set};
    use rstest::rstest;
    use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

    #[rstest]
    #[case(
        b"discovery-test",
        b"discovery-test_TRACKER_IP",
        b"discovery-test_STREAM"
    )]
    #[case(b"", b"_TRACKER_IP", b"_STREAM")]
    fn greeting_and_verifier_use_the_authenticated_identity_and_gossip_namespace(
        #[case] prefix: &'static [u8],
        #[case] namespace: &'static [u8],
        #[case] stream: &'static [u8],
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Register the key that names this node before its other signing key.
            let signer = PrivateKey::from_seed(0);
            let peer_signer = PrivateKey::from_seed(1);
            let local = signer.public_key();
            let peer = peer_signer.public_key();
            let address = SocketAddr::from(([127, 0, 0, 1], 7000));
            let identity = Identity::new(local.clone())
                .with::<Blake3>(signer.clone(), sake::X25519)
                .with::<Blake3>(PrivateKey::from_seed(2), sake::X25519);
            let upgrader = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
                identity,
                Duration::from_secs(5),
                Duration::from_secs(10),
                Sequential,
            ));
            let entry = upgrader.keyed::<PublicKey, _, Blake3>(
                sake::X25519,
                sake::KeyedVersion::V1,
                cups::Version::V1,
            );
            let cfg = Config::local(
                upgrader,
                prefix,
                address,
                address,
                Vec::new(),
                NZUsize!(2),
                64 * 1024,
                NZUsize!(1_000),
            );
            let timestamp = context.current().epoch_millis();
            let (network, oracle) = Network::new(context.child("network"), cfg);

            // The same record and key verify only in the discovery namespace.
            let ingress = Ingress::from(address);
            let message = (ingress, timestamp).encode();
            let peer_info = |namespace: &[u8]| Info {
                ingress: address.into(),
                timestamp,
                name: peer.clone(),
                signature: RawSignature(peer_signer.sign(namespace, &message).encode().into()),
            };
            assert!(
                network
                    .info_verifier
                    .validate_peers(&context, &[peer_info(namespace)])
                    .is_ok()
            );
            assert!(matches!(
                network
                    .info_verifier
                    .validate_peers(&context, &[peer_info(stream)]),
                Err(InfoError::InvalidSignature)
            ));

            // Check that the greeting uses the upgrader's identity and the gossip namespace.
            network.tracker.start();
            let keyed = entry.suite(&());
            let mut oracle = oracle;
            oracle.track(
                0,
                entry.peers(Set::try_from([local.clone(), peer.clone()]).unwrap()),
            );
            let _reservation = network
                .tracker_mailbox
                .accept(peer.clone(), keyed.clone(), keyed.clone())
                .await
                .unwrap();
            let (mailbox, _receiver) = peer::Mailbox::new(context.child("peer"), NZUsize!(1));
            let greeting = network
                .tracker_mailbox
                .connect(peer, keyed, mailbox, false)
                .await
                .unwrap();
            let Signed::Keyed(greeting) = greeting else {
                panic!("expected keyed greeting");
            };
            assert_eq!(greeting.name, local);
            assert_eq!(greeting.ingress, address.into());
            assert_eq!(greeting.timestamp, timestamp);
            assert_eq!(
                greeting.signature.encode(),
                signer.sign(namespace, &message).encode()
            );
        });
    }

    /// Checks that a network reaches a bootstrapper that no tracked peer set names under its
    /// configured suite.
    #[test]
    fn test_bootstrapper_uses_configured_suite() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let boot = PrivateKey::from_seed(1).public_key();
            let address = SocketAddr::from(([127, 0, 0, 1], 7000));
            let cfg = Config::test(
                PrivateKey::from_seed(0),
                address,
                vec![(
                    boot.clone(),
                    SocketAddr::from(([127, 0, 0, 1], 7001)).into(),
                )],
                64 * 1024,
            );
            let (network, _oracle) = Network::new(context.child("network"), cfg);
            network.tracker.start();
            let keyed = SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                sake::X25519,
                sake::KeyedVersion::V1,
                cups::Version::V1,
            );
            assert_eq!(
                network.tracker_mailbox.acceptable(boot.clone()).await.pairs,
                [(keyed.clone(), None)]
            );
            let (_reservation, suite) = network
                .tracker_mailbox
                .dial(boot)
                .await
                .expect("bootstrapper must reserve");
            assert_eq!(suite.peer, keyed);
        });
    }

    /// Returns a configuration for sets of at most `max_peers_per_set` and the given payload limit.
    fn sized(
        max_peers_per_set: NonZeroUsize,
        max_message_size: usize,
    ) -> Config<impl Upgrader<Name = PublicKey, Suite = SakeCupsSuite>> {
        Config {
            max_peers_per_set,
            ..Config::test(
                PrivateKey::from_seed(0),
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Vec::new(),
                crate::max_message_size([max_message_size]),
            )
        }
    }

    /// Nodes with the same payload limit use the same frame, whatever their peer-set capacities.
    /// The limit is the smallest that the larger capacity allows.
    #[test]
    fn test_payload_limit_sizes_frame() {
        let limit = min_message_size::<PublicKey>(NZUsize!(200_000), Signature::SIZE);
        for capacity in [NZUsize!(2), NZUsize!(200_000)] {
            deterministic::Runner::default().start(|context| async move {
                let (network, _) = Network::new(context.child("network"), sized(capacity, limit));
                assert_eq!(
                    Widen::<usize>::widen(network.max_frame_size),
                    limit + Widen::<usize>::widen(MAX_PAYLOAD_OVERHEAD)
                );
            });
        }
    }

    /// The limit must fit the larger of one address record and one bit vector.
    #[rstest]
    #[case::record(NZUsize!(2))]
    #[case::bit_vec(NZUsize!(200_000))]
    #[should_panic(expected = "bytes peer discovery needs")]
    fn test_payload_limit_below_min(#[case] capacity: NonZeroUsize) {
        let limit = min_message_size::<PublicKey>(capacity, Signature::SIZE) - 1;
        deterministic::Runner::default().start(|context| async move {
            let _ = Network::new(context.child("network"), sized(capacity, limit));
        });
    }
}
