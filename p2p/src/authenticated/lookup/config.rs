#[cfg(test)]
use crate::authenticated::stream::test_upgrader;
#[cfg(test)]
use commonware_cryptography::{ChaCha20Poly1305, PublicKey, Signer};
use commonware_runtime::Quota;
#[cfg(test)]
use commonware_stream::SakeCups;
use commonware_stream::Upgrader;
use commonware_utils::{NZDuration, NZU32, NZUsize, NonZeroDuration};
use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};

/// Configuration for the peer-to-peer instance.
///
/// # Warning
/// It is recommended to synchronize network and handshake settings across peers (with
/// the exception of local signing credentials, `listen`, `allow_private_ips`, `max_peers_per_set`, `mailbox_size`,
/// `send_batch_size`, and `dial_timeout`). If this is not synchronized, connections could
/// be unnecessarily dropped, messages could be parsed incorrectly, and/or peers will rate
/// limit each other during normal operation.
#[derive(Clone)]
pub struct Config<U: Upgrader> {
    /// Authenticates peers and establishes their message streams.
    pub handshake: U,

    /// Namespace used to isolate connections for this application.
    pub namespace: Vec<u8>,

    /// Address to listen on.
    pub listen: SocketAddr,

    /// Whether or not to allow connections with private IP addresses.
    pub allow_private_ips: bool,

    /// Whether or not to allow DNS-based ingress addresses.
    ///
    /// When dialing a DNS-based address, the hostname is resolved and a random IP
    /// is selected from the results (shuffled for each dial attempt).
    pub allow_dns: bool,

    /// Whether or not to skip IP verification for incoming connections
    /// (allows known peers to connect from unknown IPs).
    pub bypass_ip_check: bool,

    /// Maximum size allowed for an application payload passed to a sender.
    ///
    /// The largest supported value is [`crate::authenticated::max_size::<U>()`].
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
    /// per-set value; the network derives its retained identity bound by multiplying it by
    /// [`Config::tracked_peer_sets`]. Tracking an oversized peer set panics.
    ///
    /// The derived bound sizes every application channel's inbound mailbox and its contribution
    /// to the shared outbound router mailbox.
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
    /// Each address has its own quota, so a source that uses a new IPv6 address for each
    /// attempt has a full IP quota each time. Addresses in the same subnet share
    /// [Config::allowed_handshake_rate_per_subnet].
    ///
    /// To cap the number of handshakes concurrently attempted for a single
    /// IP, set this to [Config::handshake_timeout].
    pub allowed_handshake_rate_per_ip: Quota,

    /// Quota for handshake attempts originating from a single IP subnet (/24 for IPv4, /48 for
    /// IPv6). An IPv4-mapped IPv6 address uses its IPv4 /24.
    ///
    /// Only attempts within [Config::allowed_handshake_rate_per_ip] count against this quota.
    pub allowed_handshake_rate_per_subnet: Quota,

    /// Frequency at which we send ping messages to peers.
    ///
    /// This also determines the rate limit for incoming ping messages (one per half this
    /// frequency to account for jitter).
    pub ping_frequency: NonZeroDuration,

    /// Average frequency at which we make a single dial attempt across all peers.
    pub dial_frequency: NonZeroDuration,

    /// Number of peer sets to track.
    ///
    /// We will attempt to maintain connections to peers stored
    /// across all peer sets, not just the most recent. This allows
    /// us to continue serving requests to peers that have recently
    /// been evicted and/or to communicate with peers in a future
    /// set (if we, for example, are trying to do a reshare of a threshold
    /// key).
    pub tracked_peer_sets: NonZeroUsize,

    /// Duration after which a blocked peer is allowed to reconnect.
    pub block_duration: Duration,
}

impl<U: Upgrader> Config<U> {
    /// Generates a configuration with reasonable defaults for usage in production.
    pub fn recommended(
        handshake: U,
        namespace: &[u8],
        listen: SocketAddr,
        max_peers_per_set: NonZeroUsize,
        max_message_size: u32,
        mailbox_size: NonZeroUsize,
    ) -> Self {
        Self {
            handshake,
            namespace: namespace.to_vec(),
            listen,

            allow_private_ips: false,
            allow_dns: true,
            bypass_ip_check: false,
            max_message_size,
            max_peers_per_set,
            mailbox_size,
            send_batch_size: NZUsize!(8),
            handshake_timeout: NZDuration!(Duration::from_secs(5)),
            dial_timeout: NZDuration!(Duration::from_secs(15)),
            peer_connection_cooldown: Duration::from_secs(60),
            max_concurrent_handshakes: NZU32!(512),
            allowed_handshake_rate_per_ip: Quota::with_period(Duration::from_secs(5)).unwrap(), // 1 concurrent handshake per IP
            allowed_handshake_rate_per_subnet: Quota::per_second(NZU32!(64)),
            ping_frequency: NZDuration!(Duration::from_secs(50)),
            dial_frequency: NZDuration!(Duration::from_secs(1)),
            tracked_peer_sets: NZUsize!(4),
            block_duration: Duration::from_hours(4),
        }
    }

    /// Generates a configuration that minimizes peer discovery latency. This
    /// can be useful when running local demos.
    ///
    /// # Warning
    ///
    /// It is not recommended to use this configuration in production.
    pub fn local(
        handshake: U,
        namespace: &[u8],
        listen: SocketAddr,
        max_peers_per_set: NonZeroUsize,
        max_message_size: u32,
        mailbox_size: NonZeroUsize,
    ) -> Self {
        Self {
            handshake,
            namespace: namespace.to_vec(),
            listen,

            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_message_size,
            max_peers_per_set,
            mailbox_size,
            send_batch_size: NZUsize!(8),
            handshake_timeout: NZDuration!(Duration::from_secs(5)),
            dial_timeout: NZDuration!(Duration::from_secs(15)),
            peer_connection_cooldown: Duration::from_secs(1),
            max_concurrent_handshakes: NZU32!(1_024),
            allowed_handshake_rate_per_ip: Quota::per_second(NZU32!(16)), // 80 concurrent handshakes per IP
            allowed_handshake_rate_per_subnet: Quota::per_second(NZU32!(128)),
            ping_frequency: NZDuration!(Duration::from_secs(5)),
            dial_frequency: NZDuration!(Duration::from_millis(500)),
            tracked_peer_sets: NZUsize!(4),
            block_duration: Duration::from_hours(1),
        }
    }
}

#[cfg(test)]
impl<P: PublicKey> Config<SakeCups<P, ChaCha20Poly1305>> {
    pub fn test<C: Signer<PublicKey = P>>(
        signer: C,
        listen: SocketAddr,
        max_message_size: u32,
    ) -> Self {
        let mut config = Self::local(
            test_upgrader(signer, Duration::from_secs(5), Duration::from_secs(10)),
            b"test_namespace",
            listen,
            NZUsize!(32),
            max_message_size,
            NZUsize!(1_000),
        );
        config.peer_connection_cooldown = Duration::from_millis(250);
        config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
        config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
        config.ping_frequency = NZDuration!(Duration::from_secs(1));
        config.dial_frequency = NZDuration!(Duration::from_millis(200));
        config.block_duration = Duration::from_mins(1);
        config
    }
}
