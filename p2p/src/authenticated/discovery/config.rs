use super::types;
#[cfg(test)]
use crate::authenticated::stream::test_upgrader;
use crate::{Ingress, authenticated::MAX_PAYLOAD_OVERHEAD};
#[cfg(test)]
use commonware_cryptography::{Blake3, ChaCha20Poly1305, PublicKey, Signer};
use commonware_runtime::Quota;
use commonware_stream::Upgrader;
#[cfg(test)]
use commonware_stream::{SakeCups, SakeCupsSuite, cups, sake};
use commonware_utils::{Array, NZDuration, NZU32, NZUsize, NonZeroDuration, Widen};
use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};

/// Known peer, its ingress address, and the suite used to connect to it until a tracked peer set
/// first names it.
pub type Bootstrapper<N, S> = (N, Ingress, S);

/// Returns the smallest [`Config::max_message_size`] that fits the peer discovery messages of peers
/// named by `N`, in sets of at most `max_peers_per_set` identities, with signatures of at most
/// `max_signature_size` encoded bytes.
///
/// Discovery sends on the network like any other component, so pass this to
/// [`crate::max_message_size`] with the largest payloads of the application. Every node must set
/// the same limit. Use the largest signature that any of them registers.
///
/// # Panics
///
/// Panics if the size overflows a `usize`.
pub fn min_message_size<N: Array>(
    max_peers_per_set: NonZeroUsize,
    max_signature_size: usize,
) -> usize {
    // A connection carries messages with the framing of an application payload at the limit.
    let max_bit_vec = Widen::widen(max_peers_per_set.get());
    types::min_frame_size::<N>(max_bit_vec, max_signature_size)
        - Widen::<usize>::widen(MAX_PAYLOAD_OVERHEAD)
}

/// Configuration for the peer-to-peer instance.
///
/// # Warning
/// It is recommended to synchronize network and handshake settings across peers (with
/// the exception of local signing credentials, `listen`, `bootstrappers`, `allow_private_ips`,
/// `max_peers_per_set`, `mailbox_size`, `send_batch_size`, and `dial_timeout`). If this is not
/// synchronized, connections could be unnecessarily dropped, messages could be parsed
/// incorrectly, and/or peers will rate limit each other during normal operation.
#[derive(Clone)]
pub struct Config<U: Upgrader>
where
    U::Name: Array,
{
    /// Authenticates peers and supplies the identity used for discovery records.
    pub handshake: U,

    /// Namespace prefix for connection authentication and signed address records.
    /// The prefix may be empty. Discovery appends a distinct suffix for each use.
    pub namespace: Vec<u8>,

    /// Address to listen on.
    pub listen: SocketAddr,

    /// Dialable ingress address of the peer.
    pub dialable: Ingress,

    /// Peers dialed without being discovered first ([Bootstrapper]).
    pub bootstrappers: Vec<Bootstrapper<U::Name, U::Suite>>,

    /// Whether or not to allow DNS-based ingress addresses.
    ///
    /// When dialing a DNS-based address, the hostname is resolved and a random IP
    /// is selected from the results (shuffled for each dial attempt).
    pub allow_dns: bool,

    /// Whether or not to allow connections with private IP addresses.
    pub allow_private_ips: bool,

    /// Maximum size allowed for an application payload passed to a sender.
    ///
    /// The largest supported value is [`crate::authenticated::max_size::<U>()`].
    ///
    /// Peer discovery messages share each connection with application payloads and fit the same
    /// limit. Nodes that set the same value therefore accept the same messages, whatever keys and
    /// peer-set capacities they configure. A reply with too many address records for one message
    /// carries a random selection.
    ///
    /// [`super::Network::new`] panics if this value is below [`min_message_size`], which fits one
    /// address record and one peer-set bit vector. Before any node registers a scheme with larger
    /// signatures, raise this value on every node.
    ///
    /// [`crate::max_message_size`] computes this value from the largest payload of each component
    /// that sends on the network. Output from wrappers such as codecs and multiplexers is part of
    /// the payload and counts toward this limit. Sending a larger payload panics, and a peer that
    /// sends a larger payload is disconnected.
    ///
    /// Framing and transport overhead are added after this size check and do not count toward
    /// the limit, so the resulting network message will be larger.
    pub max_message_size: u32,

    /// Maximum number of distinct identities at one peer-set index, including the local identity.
    ///
    /// This applies to the deduplicated union of a peer set's primary and secondary identities.
    /// The local identity counts even when omitted from the registered set. Configure only this
    /// per-set value; do not multiply it or add bootstrappers separately. The network derives its
    /// retained identity bound by multiplying it by [`Config::tracked_peer_sets`] and adding the
    /// distinct configured bootstrappers other than the local identity. Tracking an oversized peer
    /// set panics.
    ///
    /// The derived bound sizes every application channel's inbound mailbox and its contribution
    /// to the shared outbound router mailbox. It also limits primary peer-set bit vectors decoded
    /// from the network.
    ///
    /// Peers may use different values, but each value must cover the largest primary peer set any
    /// connected peer tracks. A peer gossips the sets it tracks even if the local node has not
    /// registered them yet, and a bit vector over the limit closes the connection. Before any peer
    /// registers a larger set, raise this value on every node.
    pub max_peers_per_set: NonZeroUsize,

    /// Capacity for internal actor mailboxes.
    ///
    /// This does not affect inbound application message capacity, which is derived from channel
    /// rate limits and [`Config::max_peers_per_set`].
    pub mailbox_size: NonZeroUsize,

    /// Maximum number of already-queued outbound messages passed to one
    /// [`commonware_stream::Sender::send_many`] call.
    ///
    /// Set this to `1` to disable batching.
    pub send_batch_size: NonZeroUsize,

    /// Maximum time into the future allowed for timestamps in discovery gossip.
    pub synchrony_bound: Duration,

    /// Maximum time to authenticate an established connection, including peer admission.
    ///
    /// This starts after dialing or accepting the transport connection and bounds how long an
    /// unauthenticated peer can hold it open.
    pub handshake_timeout: NonZeroDuration,

    /// Timeout for an outbound dial attempt.
    ///
    /// This bounds address resolution, connection establishment, and the handshake so a
    /// peer reservation cannot be held indefinitely.
    pub dial_timeout: NonZeroDuration,

    /// Minimum time between connection reservations for a single peer.
    ///
    /// Must be longer than the handshake rate limits of the peers
    /// ([Config::allowed_handshake_rate_per_ip] and [Config::allowed_handshake_rate_per_subnet])
    /// take to admit the same address again. Take into account that dials vary in the time
    /// they take to arrive. A slow dial followed by a fast one reaches the peer closer
    /// together than they were sent:
    ///
    /// ```text
    ///   sent       dial 1 |<--------------- cooldown --------------->| dial 2
    ///   travels           |-------- slow -------->                   |-> fast
    ///   arrives                            dial 1 |<------- gap ------>| dial 2
    /// ```
    pub peer_connection_cooldown: Duration,

    /// Maximum number of concurrent handshake attempts allowed.
    pub max_concurrent_handshakes: NonZeroU32,

    /// Quota for handshake attempts originating from a single IP address.
    ///
    /// To cap the number of handshakes concurrently attempted for a single
    /// IP, set this to [Config::handshake_timeout].
    pub allowed_handshake_rate_per_ip: Quota,

    /// Quota for handshake attempts originating from a single IP subnet.
    ///
    /// Only attempts within [Config::allowed_handshake_rate_per_ip] count against this quota.
    /// Attempts rejected by [Config::max_concurrent_handshakes] still consume both quotas.
    pub allowed_handshake_rate_per_subnet: Quota,

    /// Average frequency at which we make a single dial attempt across all peers.
    pub dial_frequency: NonZeroDuration,

    /// Times that dialing a given peer should fail before asking for updated peer information for
    /// that peer.
    pub dial_fail_limit: usize,

    /// Number of peer sets to track.
    ///
    /// We will attempt to maintain connections to peers stored
    /// across all peer sets, not just the most recent. This allows
    /// us to continue serving requests to peers that have recently
    /// been evicted and/or to communicate with peers in a future
    /// set (if we, for example, are trying to do a reshare of a threshold
    /// key).
    pub tracked_peer_sets: NonZeroUsize,

    /// Frequency we gossip about known peers.
    ///
    /// If there is no other network activity, this message is used as a ping
    /// and should be sent more often than the read_timeout.
    ///
    /// This also determines the rate limit for incoming BitVec messages and for incoming Peers
    /// and NamedPeers messages (one per half this frequency to account for jitter).
    pub gossip_bit_vec_frequency: NonZeroDuration,

    /// Maximum number of peers we will send or consider valid when receiving in a single message.
    ///
    /// This is used to prevent malicious peers from sending us a large number of peers at one time (each
    /// of which requires a signature verification). A message carries fewer peers if
    /// [`Config::max_message_size`] cannot fit this many.
    pub peer_gossip_max_count: NonZeroUsize,

    /// Duration after which a blocked peer is allowed to reconnect.
    pub block_duration: Duration,
}

impl<U: Upgrader> Config<U>
where
    U::Name: Array,
{
    /// Generates a configuration with reasonable defaults for usage in production.
    #[allow(clippy::too_many_arguments)]
    pub fn recommended(
        handshake: U,
        namespace: &[u8],
        listen: SocketAddr,
        dialable: impl Into<Ingress>,
        bootstrappers: Vec<Bootstrapper<U::Name, U::Suite>>,
        max_peers_per_set: NonZeroUsize,
        max_message_size: u32,
        mailbox_size: NonZeroUsize,
    ) -> Self {
        Self {
            handshake,
            namespace: namespace.to_vec(),
            listen,
            dialable: dialable.into(),
            bootstrappers,
            allow_dns: true,

            allow_private_ips: false,
            max_message_size,
            max_peers_per_set,
            mailbox_size,
            send_batch_size: NZUsize!(8),
            synchrony_bound: Duration::from_secs(5),
            handshake_timeout: NZDuration!(Duration::from_secs(5)),
            dial_timeout: NZDuration!(Duration::from_secs(15)),
            peer_connection_cooldown: Duration::from_secs(60),
            max_concurrent_handshakes: NZU32!(512),
            allowed_handshake_rate_per_ip: Quota::with_period(Duration::from_secs(5)).unwrap(), // 1 concurrent handshake per IP
            allowed_handshake_rate_per_subnet: Quota::per_second(NZU32!(64)),
            dial_frequency: NZDuration!(Duration::from_secs(1)),
            dial_fail_limit: 2,
            tracked_peer_sets: NZUsize!(4),
            gossip_bit_vec_frequency: NZDuration!(Duration::from_secs(50)),
            peer_gossip_max_count: NZUsize!(32),
            block_duration: Duration::from_hours(4),
        }
    }

    /// Generates a configuration that minimizes peer discovery latency. This
    /// can be useful when running local demos.
    ///
    /// # Warning
    ///
    /// It is not recommended to use this configuration in production.
    #[allow(clippy::too_many_arguments)]
    pub fn local(
        handshake: U,
        namespace: &[u8],
        listen: SocketAddr,
        dialable: impl Into<Ingress>,
        bootstrappers: Vec<Bootstrapper<U::Name, U::Suite>>,
        max_peers_per_set: NonZeroUsize,
        max_message_size: u32,
        mailbox_size: NonZeroUsize,
    ) -> Self {
        Self {
            handshake,
            namespace: namespace.to_vec(),
            listen,
            dialable: dialable.into(),
            bootstrappers,
            allow_dns: true,

            allow_private_ips: true,
            max_message_size,
            max_peers_per_set,
            mailbox_size,
            send_batch_size: NZUsize!(8),
            synchrony_bound: Duration::from_secs(5),
            handshake_timeout: NZDuration!(Duration::from_secs(5)),
            dial_timeout: NZDuration!(Duration::from_secs(15)),
            peer_connection_cooldown: Duration::from_secs(1),
            max_concurrent_handshakes: NZU32!(1_024),
            allowed_handshake_rate_per_ip: Quota::per_second(NZU32!(16)), // 80 concurrent handshakes per IP
            allowed_handshake_rate_per_subnet: Quota::per_second(NZU32!(128)),
            dial_frequency: NZDuration!(Duration::from_millis(500)),
            dial_fail_limit: 1,
            tracked_peer_sets: NZUsize!(4),
            gossip_bit_vec_frequency: NZDuration!(Duration::from_secs(5)),
            peer_gossip_max_count: NZUsize!(32),
            block_duration: Duration::from_hours(1),
        }
    }
}

#[cfg(test)]
impl<P: PublicKey> Config<SakeCups<P, ChaCha20Poly1305>> {
    pub fn test<C: Signer<PublicKey = P>>(
        signer: C,
        listen: SocketAddr,
        bootstrappers: Vec<(P, Ingress)>,
        max_message_size: u32,
    ) -> Self {
        let bootstrappers = bootstrappers
            .into_iter()
            .map(|(peer, ingress)| {
                (
                    peer,
                    ingress,
                    SakeCupsSuite::keyed::<P, _, Blake3>(
                        sake::X25519,
                        sake::KeyedVersion::V1,
                        cups::Version::V1,
                    ),
                )
            })
            .collect();
        let mut config = Self::local(
            test_upgrader(signer, Duration::from_secs(5), Duration::from_secs(10)),
            b"test_namespace",
            listen,
            listen,
            bootstrappers,
            NZUsize!(32),
            max_message_size,
            NZUsize!(1_000),
        );
        config.peer_connection_cooldown = Duration::from_millis(250);
        config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
        config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
        config.dial_frequency = NZDuration!(Duration::from_millis(200));
        config.gossip_bit_vec_frequency = NZDuration!(Duration::from_secs(1));
        config.block_duration = Duration::from_mins(1);
        config
    }
}
