//! Communicate with a fixed set of authenticated peers with known addresses.
//!
//! `lookup` provides multiplexed communication between fully-connected peers
//! identified by a developer-specified name, usually a public key (i.e. BLS, ed25519, etc.).
//! Unlike `discovery`, peers in `lookup` don't use a discovery mechanism to find each other;
//! each peer's address is supplied by the application layer.
//!
//! # Features
//!
//! - Configurable Cryptography Scheme for Peer Identities (BLS, ed25519, etc.)
//! - Multiplexing With Configurable Rate Limiting Per Channel and Send Prioritization
//!
//! # Design
//!
//! ## Authentication
//!
//! [`Config`] and [`Network`] are generic over [`commonware_stream::Upgrader`], which
//! authenticates peers and supplies their message streams. The upgrader defines the
//! type that names a peer and supplies the local identity.
//!
//! The application addresses a peer by name. The listener uses the dialer's claimed name
//! to look up the suites it accepts for that peer.
//!
//! ```text
//!   name --(tracked peer sets)--> address, suites --(upgrader)--> authenticated connection
//! ```
//!
//! `lookup` only compares, orders, and encodes a name, so any fixed-size byte string
//! ([`Array`](commonware_utils::Array)) can be one. With
//! [`SakeCups`](commonware_stream::SakeCups) the suite says which key the peer must hold. The
//! name is that key, or it is a label and the suite carries the key, so a peer can keep its name
//! while its key changes:
//!
//! ```text
//!   name    address          suite
//!   K       1.2.3.4:9000     keyed, versions
//!   N       1.2.3.4:9001     named, key K', scheme
//! ```
//!
//! The peer sets are the only source of the key for a label, so every peer must register the
//! same one. A listener accepts a dialer only under a suite that one of its tracked peer sets
//! gives the name the dialer claims.
//!
//! Peer sets may map several names to one key, and p2p does not check this. An application that
//! needs one name per key, or that takes keys from parties it does not trust, must check that keys
//! are unique and verify a proof of possession for each before it calls
//! [`track`](crate::AddressableManager::track).
//!
//! With [SAKE](commonware_stream::sake::Sake), V0 and V1 leave names out of the signed
//! transcript, so each peer's name must encode its signing key. SAKE V2 also commits both
//! names and the scheme byte, allowing either peer to use a label. See
//! [`sake::Suite`](commonware_stream::sake::Suite) for the matching rules and the
//! [legacy exception](commonware_stream::sake::Sake#limits) for convertible signatures.
//!
//! ## Discovery
//!
//! This module operates under the assumption that all peers are aware of and synchronized on
//! the composition of peer sets at specific, user-provided indices (`u64`). Each index maps peer
//! names (`Array`) to addresses (`Address`) and handshake suites
//! ([`Suite`](commonware_stream::Upgrader::Suite)).
//!
//! On startup, the application supplies the initial set of peers. [`Oracle`] implements
//! [`AddressableManager`](crate::AddressableManager) which provides two ways to update peers:
//!
//! - [`AddressableManager::track`](crate::AddressableManager::track): Track a new peer set at a
//!   monotonically increasing index, pairing each peer with its address and handshake suite. Use
//!   this when the peer set composition or suites change. This accepts either a map of primary
//!   peers or a [`TrackedPeers`](crate::TrackedPeers) value containing both primary and secondary
//!   peers, bound to one registry entry ([`Entry`](commonware_stream::Entry)) that makes the
//!   suite of each peer from the key the set gives it.
//! - [`AddressableManager::overwrite`](crate::AddressableManager::overwrite): Update multiple
//!   peers' addresses in-place without creating a new peer set. Each peer keeps its suites. Use
//!   this when only peer IPs change while the peer set composition stays the same. Peers not in
//!   the directory (or unchanged) are silently skipped.
//!
//! Each peer set registers a [`Suite`](commonware_stream::Upgrader::Suite) alongside the peer's
//! address, so two peers agree on how to connect without negotiating:
//!
//! ```text
//!   dialer                                   listener
//!     | pair = (own suite, suite of listener) |
//!     |-- claimed name ----------------------->| suites = tracked sets[claimed name]
//!     |<------- handshake under the pair ----->| finds the suites the dialer used
//! ```
//!
//! A peer set keeps the suite it registers for a peer until the set is evicted. A peer is
//! accepted under the suite of any tracked set, so two peers that register a new suite at
//! different times stay connected.
//!
//! ## Keys and Links
//!
//! When a network uses [registry entries](commonware_stream::Entry), each tracked set
//! uses one entry and gives each member one key. A node can start with several keys for
//! one entry. A later set can select another of those keys or move the peer to another
//! entry without a restart. A missing key affects only the handshakes that need it. The
//! network keeps no peer set across a restart, so the application must register its sets again.
//!
//! A link is identified by its pair: the own suite and the peer suite, the keys the two ends
//! authenticated under. A peer is dialed under its candidate pairs in order:
//!
//! ```text
//!   tracked sets    set 10: local a0, peer b0    set 11: local a1    set 12: peer b2
//!
//!   candidates      (a1, b2)   preferred: the peer's newest suite, the newest own suite
//!                   (a0, b0)   the pair of each tracked set that names both, newest first
//!
//!   no link         dial (a1, b2). A failed dial moves to (a0, b0), then wraps around
//!   link (a0, b0)   dial (a1, b2) to replace it. A connection returns to the first pair
//!   link (a1, b2)   nothing to dial
//! ```
//!
//! A node that is ahead of its peer reaches it under a pair the peer tracks, and a node that is
//! behind dials the pairs it knows, which the node ahead accepts while it tracks them. A pair that
//! several sets register is tried once. New sets that change the candidates return the next dial
//! to the preferred pair, and sets that leave them unchanged keep its place. Each try is an
//! ordinary dial, paced by `dial_frequency` and `peer_connection_cooldown`.
//!
//! ### Every Failed Dial Moves to the Next Pair
//!
//! A failed dial moves the next dial to the next pair, whatever made it fail. That includes a
//! dial that failed because the peer was dialing at the same moment:
//!
//! ```text
//!   A, candidates (a1, b1) (a0, b0)                B
//!     dial (a1, b1)  ------x      x--------------  dial     each end refuses the other while
//!                                                           its own dial is reserved
//!     dial (a0, b0)  --------------------------->           the next pair, not (a1, b1) again
//! ```
//!
//! The transport may report a dialer's claimed name before authenticating it. If that claim
//! could hold the dial order in place, anyone claiming the peer's name could prevent fallback.
//! Two nodes that dial each other at the same time may therefore connect under an older pair
//! first and then move to the preferred one.
//!
//! A replacement must rank ahead of the live link when chosen. If no tracked set names
//! a compatible local key, the link ranks at the newest set naming its peer suite.
//! Older shared sets become available again if the link closes.
//!
//! ```text
//!   candidates       (a2, b2)   (a1, b1)   (a0, b0)
//!
//!   link (a2, b2)    nothing to dial
//!   link (a1, b1)    one pair ahead: dial (a2, b2), and (a2, b2) again after each failed dial
//!   link (a0, b0)    two pairs ahead: dial (a2, b2), (a1, b1), (a2, b2), ... one step for
//!                    each failed dial, starting again at the newest
//! ```
//!
//! The next dial follows the pair tried last, not a count of failed dials. If the link closes
//! after the dial of (a2, b2) failed, the next dial runs under (a1, b1), the pair after it. A
//! registration that changes the pairs returns the next dial to the first, also when a dial that
//! was running then fails.
//!
//! A listener drops a handshake over `allowed_handshake_rate_per_ip` or
//! `allowed_handshake_rate_per_subnet` without an answer, and the dialer moves to the next pair
//! as after any failed dial. A node whose dials reach a peer sooner than the peer admits its
//! address again could have every dial of one pair dropped. So `peer_connection_cooldown`
//! must be longer than the quotas of the peers take to replenish one handshake. Take into
//! account that dials vary in the time they take to arrive. A slow dial followed by a fast one
//! reaches the peer closer together than they were sent:
//!
//! ```text
//!   sent       dial 1 |<--------------- cooldown --------------->| dial 2
//!   travels           |-------- slow -------->                   |-> fast
//!   arrives                            dial 1 |<------- gap ------>| dial 2
//! ```
//!
//! ### A Claim Writes No Tracker State
//!
//! The listener chooses which pairs to admit before replying. With no link, it admits every
//! suite a tracked set registers for the dialer, under any key it holds. With a link, it admits
//! exactly the candidates ahead of the link's pair, the pairs that would replace it, and nothing
//! during the cooldown or while a replacement is reserved. A dial it refuses never costs the
//! link.
//!
//! A node that no tracked set names under the entry of a peer's suite prefers no own key for
//! that suite. With a link, it admits each such suite ahead of the link's peer suite under any
//! key it holds, so a peer that has not learned the newest set yet still moves its link:
//!
//! ```text
//!   suites of P      v2   v1   v0       newest first, no tracked set names the local node
//!   link under v0    admits v2 and v1
//!   link under v1    admits v2
//! ```
//!
//! The tracker treats the dialer's claimed name as unverified. It returns the pairs it would
//! admit without changing any state. The listener keeps that decision until it reserves the
//! authenticated connection.
//!
//! ```text
//!   listener                               tracker
//!     claim of P  ----- acceptable ----->  decides, writes nothing
//!                 <---- decision --------
//!     handshake under an admitted pair
//!     reserve     ----- decision ------->  reserves under that decision
//! ```
//!
//! If a claim wrote tracker state, a party that only sends the name of a peer could keep the
//! real peer from connecting, or undo the decision taken for a handshake of that peer while it
//! runs.
//!
//! ### A Replacement Is Judged Once at Each End
//!
//! The dialer judges a replacement when it reserves the dial, and the listener before it answers
//! the handshake. Neither judges it again when the handshake completes, whatever sets were
//! registered meanwhile, so the dialer installs what it dialed:
//!
//! ```text
//!   dialer, link (a0, b0)                         listener, link (a0, b0)
//!     reserves (a1, b0): ahead of (a0, b0)
//!     ---------- handshake under (a1, b0) ------->  admits (a1, b0): ahead of (a0, b0)
//!                                                   installs (a1, b0), closes (a0, b0)
//!     installs (a1, b0), closes (a0, b0)
//! ```
//!
//! The listener switches to the replacement when the handshake completes, without hearing from
//! the dialer again. A dialer that judged the replacement again at that point, and dropped it
//! because a set registered meanwhile ranks it behind, would leave both ends without a link. If
//! the sets now prefer another pair, the node upgrades again as it does from any link: it dials
//! the pairs ahead of the one it has.
//!
//! A replacement connects while the old connection carries traffic:
//!
//! ```text
//!   link to P         (a0, b0)
//!   dial or accept    (a1, b0), a candidate ahead of (a0, b0)
//!   (a1, b0) up       each end installs it in its router, then its tracker closes (a0, b0)
//! ```
//!
//! Only eviction of the peer's suite closes a link. The own suite leaving the tracked sets never
//! does. When sets name compatible local keys, a pair outside the candidate list ranks
//! last. Peers never named together in a tracked set have no assurance of connecting.
//!
//! When a replacement takes over, this end's router has installed it before the tracker asks the
//! old connection to close. The tracker asks only if the replacement is still its pending
//! replacement when it learns of the installation. A replacement that the tracker refused or
//! withdrew before then, or that the listener refused before the handshake completed, leaves the
//! old connection open. This does not cover:
//!
//! - A replacement that ends on its own once installed, as when the far end dropped it right
//!   after the handshake because both peers dialed at once, or on an error. The old connection is
//!   still asked to close, and this end can be without a connection to P until the two connect
//!   again, after `peer_connection_cooldown`.
//! - The far end, which closes the old connection at its own step and can be first.
//! - A block, a peer suite that no tracked set registers any more, or a changed address, which
//!   close a connection at once, whatever the state of a replacement.
//!
//! Through a replacement, an end's router keeps a connection to P as long as the replacement stays
//! registered until the old connection is released. Messages queued on a connection when it
//! closes may be dropped.
//!
//! Secondary peers remain visible in [`PeerSetUpdate`](crate::PeerSetUpdate)
//! notifications, are accepted for inbound connections, and may receive
//! `Recipients::All` traffic on established connections, but outbound dialing
//! is restricted to primary peers.
//!
//! Any inbound connection attempts from an IP address that is not in the union of all registered
//! primary or secondary peers will be rejected.
//!
//! ## Suite Overlap
//!
//! A suite stays accepted for a peer while a tracked set registers it, whatever suites newer
//! sets register, and no timer ends this overlap. With `tracked_peer_sets = n`, a set is
//! evicted when the `n`-th set after it is tracked:
//!
//! ```text
//!   n = 2      tracked sets              accepted from P while P has no connection
//!   track 5    5: P -> A                 A
//!   track 6    5: P -> A    6: P -> B    B, A
//!   track 7    6: P -> B    7: P -> B    B
//! ```
//!
//! During the overlap:
//!
//! - A peer without a connection is accepted under every suite a tracked set registers for it,
//!   so its name is as strong as the weakest of those suites. Whoever can complete the handshake
//!   of an accepted old suite from an address the peer is accepted from can connect under the
//!   name while the peer has no connection.
//! - A party on the network path can keep two peers on the old suite by dropping the handshakes
//!   of the new one, which can differ in size. Once the old suite is evicted, the peers stay
//!   apart while it drops them.
//! - A node that is ahead reaches a node that is behind only under a pair that one of them
//!   dials and the other admits. A set both track always gives such a pair. Sets with different
//!   indexes that register the same entry and keys give one too, as a handshake carries no set
//!   index. Once the node ahead evicts every set that gives one, the two stay apart until the
//!   node behind tracks the newer sets. So register the next suite in a newer set while the
//!   set that carries the current suite is still tracked, and track enough sets to keep both
//!   until the nodes behind have caught up. The network keeps no peer set across a restart, so
//!   after a restart register the tracked sets again, including the one that gives the peer
//!   the next suite.
//!
//! All peers sharing a peer set index must agree on its membership and suites.
//! Each end uses the suites it registers for the other.
//!
//! ```text
//!   X dials Y      X runs the suite X registers for Y
//!                  Y accepts under a suite Y registers for X
//! ```
//!
//! With [`SakeCups`](commonware_stream::SakeCups), the upgrader type fixes the cipher.
//! Both ends must agree on the key type, KEM, SAKE version, V2 scheme byte if applicable,
//! and CUPS version. A listener cannot distinguish two suites that differ only in CUPS
//! version. To change the record version, also change the handshake suite, for example
//! by assigning a new V2 scheme byte. Configure the new suite on every peer before
//! registering a shared set that introduces it, using the overlap procedure above.
//!
//! A SAKE configuration mismatch can produce the same error as a wrong key.
//! An intermediary that can convert signatures between two legacy entries
//! over the same key can make the handshake succeed under different entries at each end
//! ([SAKE limits](commonware_stream::sake::Sake#limits)). Peers that differ only in CUPS
//! version complete the handshake and then fail to open each other's records.
//!
//! Both ends log handshake failures at debug level. The dialer logs the pair it tried.
//! The listener logs the claimed name and admission decision if it received a claim.
//!
//! ## Known Limits
//!
//! - Two legacy entries of the same SAKE version (V0 or V1) and key type cannot coexist when
//!   their KEMs have encapsulation keys of the same encoded length, so that their first
//!   handshake frames have the same length, or when they differ only in their record protocol.
//!   Their bytes are fixed and a listener cannot tell their handshakes apart. Such a change
//!   needs a SAKE V2 entry with its own scheme byte.
//! - A SAKE listener reads a first frame of up to the size of a V2 claim before it refuses one of
//!   any other length, even when it accepts only legacy suites. Valid V0 and V1 peers see no
//!   difference.
//! - Nothing checks that `peer_connection_cooldown` exceeds the replenish interval of the peers'
//!   handshake quotas. Where it does not, a peer with several pairs can have every dial of one
//!   pair dropped.
//!
//! ## Messages
//!
//! Application-level data is exchanged using the `Data` message type. This structure contains:
//! - `channel`: A `u32` identifier used to route the message to the correct application handler.
//! - `message`: The arbitrary application payload as `IoBuf`.
//!
//! Sending an application payload larger than the configured `max_message_size` panics.
//! Framing and transport overhead are added after this check and do not count toward the limit.
//! Messages can be sent with `priority`, allowing certain communications to potentially bypass
//! lower-priority messages waiting in send queues across all channels. Each registered logical
//! channel has one bounded inbound mailbox shared by all peer connections. Inbound rate limiting
//! is enforced independently for each peer. Authentication identifies the sender, but the network
//! does not inspect application payload semantics before adding a message to this mailbox.
//!
//! ## Compression
//!
//! Compression is not provided to avoid unintended information leakage
//! when the underlying stream is encrypted. Compressing secrets alongside attacker-controlled
//! data can reveal sensitive information through variations in encrypted message sizes
//! (as in BREACH and CRIME). Applications that choose to compress their payloads should
//! account for these risks, for example by keeping secrets and attacker-controlled data
//! in separate compression contexts.
//!
//! ## Batching
//!
//! Applications seeking higher performance should prefer batching messages
//! above `p2p`. Larger application-level batches amortize per-message
//! framing overhead and, if the application also compresses its payloads,
//! can improve compression ratio.
//!
//! ## Rate Limiting
//!
//! There are five primary rate limits:
//!
//! - `max_concurrent_handshakes`: The maximum number of concurrent handshake attempts allowed.
//! - `allowed_handshake_rate_per_ip`: The rate limit for handshake attempts originating from a single IP address.
//! - `allowed_handshake_rate_per_subnet`: The rate limit for handshake attempts originating from a single IP subnet.
//! - `peer_connection_cooldown`: The per-peer rate limit for inbound and outbound connection reservations, expressed as a minimum cooldown between attempts.
//! - `rate` (per channel): The same quota is enforced independently for inbound traffic on each
//!   connection and outbound traffic to each recipient. A peer has one connection, and two while
//!   one replaces the other, so its inbound traffic can use two quotas for that time. Aggregate
//!   inbound traffic can scale with the number of connected peers.
//!
//! _Users should consider these rate limits as best-effort protection against moderate abuse. Targeted abuse (e.g. DDoS)
//! must be mitigated with an external proxy (that limits inbound connection attempts to authorized IPs)._
//!
//! ## IP Poisoning
//!
//! A malicious peer can claim an ingress [std::net::SocketAddr] that collides with an honest
//! peer, drawing invalid dial attempts to
//! the honest peer (where we expect the malicious public key rather than the honest public key).
//!
//! Because we rate limit inbound connection attempts per IP/subnet, this poisoning can lead to us dropping legitimate
//! dial attempts (if quota was already exhausted on useless dial attempts). Recall, an honest dialer doesn't know which public
//! key actually resides at an address and must try all that collide.
//!
//! To mitigate this issue, we shuffle peer dial order on each dial queue refresh. This ensures we eventually dial a poisoned
//! IP with the correct public key before hitting the rate limit imposed by the listener at said IP.
//!
//! _Applications that wish to entirely prevent this class of attack can assert uniqueness of
//! ingress [std::net::SocketAddr] during
//! peer registration._
//!
//! ## Message Delivery
//!
//! Outgoing message submissions can be rejected when a peer's send buffer is full, preventing slow
//! peers from blocking sends to other peers. Incoming application messages are enqueued without
//! waiting. Each channel has one mailbox shared by all peers. Its capacity is derived from the
//! retained-peer bound `max_peers_per_set * tracked_peer_sets`, leaving room for one configured
//! quota burst from every remote peer. When it is full, the arriving message is dropped and queued
//! messages remain. This allows ping messages to continue flowing, but provides no per-peer
//! reservation or fairness. See [`Network::register`] for details.
//!
//! # Example
//!
//! ```rust
//! use commonware_p2p::{authenticated::lookup::{self, Network}, Address, AddressableManager, Sender, Recipients};
//! use commonware_cryptography::{ed25519, ChaCha20Poly1305, Signer, PrivateKey as _, PublicKey as _, };
//! use commonware_runtime::{deterministic, IoBuf, Metrics, Quota, Runner, Spawner, Supervisor};
//! use commonware_stream::{Entry as _, cups::{self, Cups}, sake::{self, Identity, Sake}};
//! use commonware_utils::{NZU32, NZUsize, ordered::Map};
//! use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, time::Duration};
//!
//! // Configure context
//! let runtime_cfg = deterministic::Config::default();
//! let runner = deterministic::Runner::new(runtime_cfg);
//!
//! // Generate identity
//! //
//! // In production, the signer should be generated from a secure source of entropy.
//! let signer = ed25519::PrivateKey::from_seed(0);
//! let my_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
//!
//! // Generate peers
//! //
//! // In production, peer identities will be provided by some external source of truth
//! // (like the staking set of a blockchain).
//! let peer1 = ed25519::PrivateKey::from_seed(1).public_key();
//! let peer1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3001);
//! let peer2 = ed25519::PrivateKey::from_seed(2).public_key();
//! let peer2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3002);
//! let peer3 = ed25519::PrivateKey::from_seed(3).public_key();
//! let peer3_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3003);
//!
//! // Configure namespace
//! //
//! // In production, use a unique application namespace to prevent cryptographic replay attacks.
//! let application_namespace = b"my-app-namespace";
//!
//! // Configure network
//! //
//! // In production, use a more conservative configuration like `Config::recommended`.
//! const MAX_MESSAGE_SIZE: u32 = 1_024; // 1KB
//! let max_peers_per_set = NZUsize!(4); // Local identity and three peers
//! let handshake = Cups::<_, ChaCha20Poly1305>::new(
//!     Sake::new(
//!         Identity::new(signer.public_key()).with(signer.clone(), sake::X25519),
//!         Duration::from_secs(5),
//!         Duration::from_secs(10),
//!     ),
//! );
//!
//! // Create the registry entries the handshake runs
//! //
//! // A legacy entry names each peer by its key. A named entry makes each name a label for the
//! // key a peer set gives it, at SAKE V2 with its scheme byte. Creating an entry the handshake
//! // holds no key for panics.
//! let legacy = handshake.keyed::<ed25519::PublicKey, _>(
//!     sake::X25519,
//!     sake::Legacy::V1,
//!     cups::Version::V1,
//! );
//! let named = handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
//! let p2p_cfg = lookup::Config::local(
//!     handshake,
//!     application_namespace,
//!     my_addr,
//!     max_peers_per_set,
//!     MAX_MESSAGE_SIZE,
//!     NZUsize!(1_000), // Internal actor mailbox capacity
//! );
//!
//! // Start context
//! runner.start(|context| async move {
//!     // Initialize network
//!     let (mut network, mut oracle) = Network::new(context.child("network"), p2p_cfg);
//!
//!     // Register authorized peers
//!     //
//!     // In production, this would be updated as new peer sets are created (like when
//!     // the composition of a validator set changes). Each set registers all of its peers
//!     // under one entry: addresses alone for the legacy entry, the address and key of each name
//!     // for a named one.
//!     let peers: Map<_, Address> = [
//!         (signer.public_key(), my_addr.into()),
//!         (peer1, peer1_addr.into()),
//!         (peer2, peer2_addr.into()),
//!         (peer3, peer3_addr.into()),
//!     ].try_into().unwrap();
//!     oracle.track(0, legacy.peers(peers.clone()));
//!     let keys = Map::from_iter_dedup(
//!         peers.into_iter().map(|(name, address)| (name.clone(), (address, name))),
//!     );
//!     oracle.track(1, named.peers(keys));
//!
//!     // Register a channel
//!     let (mut sender, receiver) = network.register(0, Quota::per_second(NZU32!(1)));
//!
//!     // Run network
//!     network.start();
//!
//!     // Example: Use sender
//!     let _ = sender.send(Recipients::All, IoBuf::from(b"hello"), false);
//!
//!     // Graceful shutdown (stops all spawned tasks)
//!     context.stop(0, None).await.unwrap();
//! });
//! ```

mod actors;
mod config;
mod metrics;
mod network;
mod types;

pub use crate::authenticated::{
    Suite,
    channels::{Error, Receiver, Sender},
    max_size,
};
pub use actors::tracker::Oracle;
pub use config::Config;
pub use network::Network;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Address, AddressableManager, Blocker as _, CheckedSender as _, Ingress, LimitedSender as _,
        Provider, Receiver, Recipients, Sender, TrackedPeers,
        authenticated::{
            MAX_PAYLOAD_OVERHEAD, channels,
            data::Data,
            relay::Relay,
            router::{Actor as RouterActor, Config as RouterConfig, Messenger as RouterMessenger},
            stream::test_upgrader,
            utils::{
                Attacks, assert_attacks, assert_closed_without_peer_payload, assert_mesh,
                assert_mesh_metrics, confirm_live_peer, dial_as, listen_as, probe_closed,
                slow_handshakes, stall_handshakes, stall_writer, wait_closed, wait_for_release,
            },
        },
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::Encode as _;
    use commonware_cryptography::{ChaCha20Poly1305, Signer, ed25519};
    use commonware_macros::{select, test_group, test_traced};
    use commonware_runtime::{
        Clock, IoBuf, IoBufs, Metrics, Network as RNetwork, Quota, Resolver, Runner, Sink, Spawner,
        Stream, Supervisor as _, deterministic,
        deterministic::network::{Behavior as NetBehavior, Link as NetLink},
        telemetry::metrics::{count_running_tasks, metric_samples, metric_sum},
        tokio,
    };
    use commonware_stream::{
        Admission, Entry as _, Peers, Receiver as StreamReceiver, SakeCups, SakeCupsSuite,
        Sender as StreamSender, Upgrader, cups, sake,
    };
    use commonware_utils::{
        Hostname, NZDuration, NZU32, NZUsize, NonZeroDuration, TryCollect,
        channel::{mpsc, oneshot},
        hostname,
        ordered::{Map, Set},
        sync::Mutex,
    };
    use rand_core::{CryptoRng, Rng};
    use std::{
        collections::{HashMap, HashSet},
        future::{Future, pending},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use thiserror::Error;

    #[derive(Copy, Clone)]
    enum Mode {
        All,
        Some,
        One,
    }

    const MAX_MESSAGE_SIZE: u32 = 1_024 * 1_024;

    /// Entry every peer runs under the upgrader of [Config::test]: peers named by their Ed25519
    /// keys at SAKE V1 and CUPS V1.
    type Legacy = cups::Entry<sake::Keyed<ed25519::PublicKey, sake::X25519>>;

    /// Returns the [Legacy] entry, from a handshake configured as [Config::test] configures
    /// every node.
    fn legacy() -> Legacy {
        let signer = ed25519::PrivateKey::from_seed(0);
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Config::test(signer, address, 0).handshake.keyed(
            sake::X25519,
            sake::Legacy::V1,
            cups::Version::V1,
        )
    }

    /// Binds every peer address in `peers` to the [Legacy] entry.
    fn keyed_peers<R>(peers: R) -> Peers<Legacy, TrackedPeers<Map<ed25519::PublicKey, Address>>>
    where
        R: Into<TrackedPeers<Map<ed25519::PublicKey, Address>>>,
    {
        legacy().peers(peers.into())
    }

    #[test]
    fn test_drop_before_start_closes_channels() {
        deterministic::Runner::default().start(|context| async move {
            // Register a channel without starting the network.
            let signer = ed25519::PrivateKey::from_seed(0);
            let config = Config::test(
                signer,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                MAX_MESSAGE_SIZE,
            );
            let (mut network, _oracle) = Network::new(context.child("network"), config);
            let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));

            // Drop the network while retaining its channel handles.
            drop(network);

            // Verify both send paths observe closure.
            let recipient = ed25519::PrivateKey::from_seed(1).public_key();
            let sent = sender.send(Recipients::One(recipient), IoBuf::from(b"message"), false);
            assert!(sent.is_empty());

            let recipient = ed25519::PrivateKey::from_seed(2).public_key();
            let feedback = sender
                .check(Recipients::One(recipient))
                .unwrap()
                .send(IoBuf::from(b"message"), false);
            assert_eq!(feedback, Unreliable::new(Feedback::Closed));

            // Verify the receiver observes closure.
            assert!(matches!(
                receiver.recv().await,
                Err(channels::Error::NetworkClosed)
            ));
        });
    }

    /// Ensure no message rate limiting occurred.
    ///
    /// Each connection registers its rate-limited counters at zero. A rate-limited
    /// message would be formatted as:
    ///
    /// ```text
    /// peer_network_spawner_messages_rate_limited_total{index="9",peer="e2e8aa145e1ec5cb01ebfaa40e10e12f0230c832fd8135470c001cb86d77de00",message="data_0"} 1
    /// peer_network_spawner_messages_rate_limited_total{index="9",peer="e2e8aa145e1ec5cb01ebfaa40e10e12f0230c832fd8135470c001cb86d77de00",message="ping"} 1
    /// ```
    fn assert_no_rate_limiting(metrics: &str) {
        let mut samples = metric_samples(metrics, "messages_rate_limited_total").peekable();
        assert!(
            samples.peek().is_some(),
            "rate-limited counters should be registered: {metrics}"
        );
        assert!(
            samples.all(|(_, value)| value == "0"),
            "no messages should be rate limited: {metrics}"
        );
    }

    /// Test connectivity between `n` peers.
    ///
    /// We set a unique `base_port` for each test to avoid "address already in use"
    /// errors when tests are run immediately after each other.
    async fn run_network(
        context: impl Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics,
        max_message_size: u32,
        base_port: u16,
        n: usize,
        mode: Mode,
    ) {
        // Create peers
        let mut nodes = Vec::new();
        for i in 0..n {
            let signer = ed25519::PrivateKey::from_seed(i as u64);
            let public_key = signer.public_key();
            let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
            nodes.push((signer, public_key, address));
        }
        let peers: Vec<(ed25519::PublicKey, Address)> = nodes
            .iter()
            .map(|(_, pub_key, addr)| (pub_key.clone(), (*addr).into()))
            .collect::<Vec<_>>();

        // Create networks
        let (complete_sender, mut complete_receiver) = mpsc::channel(peers.len());
        for (i, (signer, public_key, address)) in nodes.iter().enumerate() {
            let public_key = public_key.clone();

            // Create peer context
            let context = context.child("peer").with_attribute("index", i);

            // Create network
            let config = Config::test(signer.clone(), *address, max_message_size);
            let (mut network, mut oracle) = Network::new(context.child("network"), config);

            // Register peers
            oracle.track(0, keyed_peers(Map::try_from(peers.clone()).unwrap()));

            // Register basic application
            let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));

            // Wait to connect to all peers, and then send messages to everyone
            network.start();

            // Send/Receive messages
            context.child("agent").spawn({
                let complete_sender = complete_sender.clone();
                let peers = peers.clone();
                move |context| async move {
                    // Wait for all peers to send their identity
                    let receiver = context.child("receiver").spawn(move |_| async move {
                        // Wait for all peers to send their identity
                        let mut received = HashSet::new();
                        while received.len() < n - 1 {
                            // Ensure message equals sender identity
                            let (sender, message) = receiver.recv().await.unwrap();
                            assert_eq!(message, sender.as_ref());

                            // Add to received set
                            received.insert(sender);
                        }
                        complete_sender.send(()).await.unwrap();

                        // Drain messages until the network closes (or else sender loops could get stuck as a peer may drop)
                        while receiver.recv().await.is_ok() {}
                    });

                    // Send identity to all peers
                    let sender = context.child("sender").spawn(move |context| async move {
                        // Get all peers not including self
                        let mut recipients: Vec<_> = peers
                            .iter()
                            .enumerate()
                            .filter(|(j, _)| i != *j)
                            .map(|(_, (pk, _))| pk.clone())
                            .collect();
                        recipients.sort();

                        // Loop forever to account for unexpected message drops
                        loop {
                            match mode {
                                Mode::One => {
                                    for pub_key in &recipients {
                                        // Loop until success
                                        loop {
                                            let sent = sender.send(
                                                Recipients::One(pub_key.clone()),
                                                public_key.as_ref().to_vec(),
                                                true,
                                            );
                                            if sent.len() != 1 {
                                                context.sleep(Duration::from_millis(100)).await;
                                                continue;
                                            }
                                            break;
                                        }
                                    }
                                }
                                Mode::Some | Mode::All => {
                                    // Loop until all peer sends successful
                                    loop {
                                        let sent = sender.send(
                                            match mode {
                                                Mode::Some => Recipients::Some(recipients.clone()),
                                                Mode::All => Recipients::All,
                                                _ => unreachable!(),
                                            },
                                            public_key.as_ref().to_vec(),
                                            true,
                                        );
                                        if sent.len() != recipients.len() {
                                            context.sleep(Duration::from_millis(100)).await;
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            };

                            // Sleep to avoid busy loop
                            context.sleep(Duration::from_secs(10)).await;
                        }
                    });

                    // Neither task should exit
                    select! {
                        receiver = receiver => {
                            panic!("receiver exited: {receiver:?}");
                        },
                        sender = sender => {
                            panic!("sender exited: {sender:?}");
                        },
                    }
                }
            });
        }

        // Wait for all peers to finish
        for _ in 0..n {
            complete_receiver.recv().await.unwrap();
        }

        // Ensure no message rate limiting occurred
        assert_no_rate_limiting(&context.encode());
    }

    fn run_deterministic_test(seed: u64, mode: Mode) {
        // Configure test
        const NUM_PEERS: usize = 25;
        const BASE_PORT: u16 = 3000;

        // Run first instance
        let executor = deterministic::Runner::seeded(seed);
        let state = executor.start(|context| async move {
            run_network(
                context.child("network"),
                MAX_MESSAGE_SIZE,
                BASE_PORT,
                NUM_PEERS,
                mode,
            )
            .await;
            context.auditor().state()
        });

        // Compare result to second instance
        let executor = deterministic::Runner::seeded(seed);
        let state2 = executor.start(|context| async move {
            run_network(
                context.child("network"),
                MAX_MESSAGE_SIZE,
                BASE_PORT,
                NUM_PEERS,
                mode,
            )
            .await;
            context.auditor().state()
        });
        assert_eq!(state, state2);
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism_one() {
        for i in 0..10 {
            run_deterministic_test(i, Mode::One);
        }
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism_some() {
        for i in 0..10 {
            run_deterministic_test(i, Mode::Some);
        }
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_determinism_all() {
        for i in 0..10 {
            run_deterministic_test(i, Mode::All);
        }
    }

    #[test_traced]
    fn test_tokio_connectivity() {
        let executor = tokio::Runner::default();
        executor.start(|context| async move {
            let base_port = 4000;
            let n = 10;
            run_network(context, MAX_MESSAGE_SIZE, base_port, n, Mode::One).await;
        });
    }

    #[test_traced]
    fn test_multi_index_oracle() {
        // Configure test
        let base_port = 3000;
        let n: usize = 10;

        // Initialize context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let pk = signer.public_key();
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, pk, addr));
            }
            let peers = nodes
                .iter()
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .collect::<Vec<_>>();

            // Create networks
            let mut waiters = Vec::new();
            for (i, (signer, peer_pk, peer_addr)) in nodes.iter().enumerate() {
                // Create peer context
                let context = context.child("peer").with_attribute("index", i);

                // Create network
                let config = Config::test(
                    signer.clone(),
                    *peer_addr,
                    1_024 * 1_024, // 1MB
                );
                let (mut network, mut oracle) = Network::new(context.child("network"), config);

                // Register peers at separate indices
                oracle.track(0, keyed_peers(Map::try_from([peers[0].clone()]).unwrap()));
                oracle.track(
                    1,
                    keyed_peers(Map::try_from([peers[1].clone(), peers[2].clone()]).unwrap()),
                );
                oracle.track(
                    2,
                    keyed_peers(
                        peers
                            .iter()
                            .skip(2)
                            .cloned()
                            .try_collect::<Map<_, _>>()
                            .unwrap(),
                    ),
                );

                // Register basic application
                let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(10)));

                // Wait to connect to all peers, and then send messages to everyone
                network.start();

                // Send/Receive messages
                let msg = peer_pk.clone();
                let handler = context.child("agent").spawn(move |context| async move {
                    if i == 0 {
                        // Loop until success
                        loop {
                            if sender
                                .send(Recipients::All, msg.as_ref().to_vec(), true)
                                .len()
                                == n - 1
                            {
                                break;
                            }

                            // Sleep and try again (avoid busy loop)
                            context.sleep(Duration::from_millis(100)).await;
                        }
                    } else {
                        // Ensure message equals sender identity
                        let (sender, message) = receiver.recv().await.unwrap();
                        assert_eq!(message, sender.as_ref());
                    }
                });

                // Add to waiters
                waiters.push(handler);
            }

            // Wait for waiters to finish (receiver before sender)
            for waiter in waiters.into_iter().rev() {
                waiter.await.unwrap();
            }

            // Ensure no message rate limiting occurred
            assert_no_rate_limiting(&context.encode());
        });
    }

    #[test]
    #[should_panic(expected = "maximum message size exceeds stream limit")]
    fn test_max_message_size_exceeds_stream_limit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let config = Config::test(
                ed25519::PrivateKey::from_seed(0),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                u32::MAX,
            );
            let _ = Network::new(context.child("network"), config);
        });
    }

    #[test]
    fn test_max_message_size_stream_boundary() {
        let limit = max_size::<SakeCups<ed25519::PublicKey, ChaCha20Poly1305>>();
        for size in [0, limit] {
            deterministic::Runner::default().start(|context| async move {
                let config = Config::test(
                    ed25519::PrivateKey::from_seed(0),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    size,
                );
                let _ = Network::new(context.child("network"), config);
            });
        }
    }

    #[test]
    #[should_panic(expected = "maximum message size exceeds stream limit")]
    fn test_max_message_size_above_stream_boundary() {
        deterministic::Runner::default().start(|context| async move {
            let limit = max_size::<SakeCups<ed25519::PublicKey, ChaCha20Poly1305>>();
            let config = Config::test(
                ed25519::PrivateKey::from_seed(0),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                limit + 1,
            );
            let _ = Network::new(context.child("network"), config);
        });
    }

    #[test_traced]
    #[should_panic(expected = "message too large")]
    fn test_message_too_large() {
        // Configure test
        let base_port = 3000;
        let n: usize = 2;

        // Initialize context
        let executor = deterministic::Runner::seeded(0);
        executor.start(|mut context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let peer_pk = signer.public_key();
                let peer_addr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, peer_pk, peer_addr));
            }
            let peers: Map<_, _> = nodes
                .iter()
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();

            // Create network
            let (signer, _, addr) = nodes[0].clone();
            let config = Config::test(
                signer,
                addr,
                1_024 * 1_024, // 1MB
            );
            let (mut network, mut oracle) = Network::new(context.child("network"), config);

            // Register peers
            oracle.track(0, keyed_peers(peers.clone()));

            // Register basic application
            let (mut sender, _) = network.register(0, Quota::per_second(NZU32!(10)));

            // Wait to connect to all peers, and then send messages to everyone
            network.start();

            // Crate random message
            let mut msg = vec![0u8; 10 * 1024 * 1024]; // 10MB (greater than frame capacity)
            context.fill_bytes(&mut msg[..]);

            // Send message
            let recipient = Recipients::One(peers[1].clone());
            sender.send(recipient, msg, true);
        });
    }

    #[test_traced]
    fn test_rate_limiting() {
        // Configure test
        let base_port = 3000;
        let n: usize = 2;

        // Initialize context
        let executor = deterministic::Runner::seeded(0);
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let pk = signer.public_key();
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, pk, addr));
            }
            let peers: Map<_, _> = nodes
                .iter()
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();
            let (signer0, _, addr0) = nodes[0].clone();
            let (signer1, pk1, addr1) = nodes[1].clone();

            // Create network for peer 0
            let config0 = Config::test(signer0, addr0, 1_024 * 1_024); // 1MB
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            oracle0.track(0, keyed_peers(peers.clone()));
            let (mut sender0, _receiver0) = network0.register(0, Quota::per_minute(NZU32!(1)));
            network0.start();

            // Create network for peer 1
            let config1 = Config::test(signer1, addr1, 1_024 * 1_024); // 1MB
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            oracle1.track(0, keyed_peers(peers.clone()));
            let (_sender1, _receiver1) = network1.register(0, Quota::per_minute(NZU32!(1)));
            network1.start();

            // Send first message, which should be allowed and consume the quota.
            let msg = vec![0u8; 1024]; // 1KB
            loop {
                // Confirm message is sent to peer
                let checked = sender0.check(Recipients::All).unwrap();
                if !checked.recipients().is_empty() {
                    checked.send(msg.clone(), true);
                    break;
                }

                // Ensure we don't rate limit outbound sends while
                // waiting for peers to connect
                context.sleep(Duration::from_mins(1)).await
            }

            // Immediately send the second message to trigger the rate limit.
            let sent = sender0.send(Recipients::One(pk1), msg, true);
            assert!(sent.is_empty());

            // Give the metrics time to reflect the rate-limited message.
            for _ in 0..10 {
                assert_no_rate_limiting(&context.encode());
                context.sleep(Duration::from_millis(100)).await;
            }
        });
    }

    #[test_traced]
    fn test_unordered_peer_sets() {
        let (n, base_port) = (10, 3000);
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let pk = signer.public_key();
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, pk, addr));
            }
            let peer0 = nodes[0].clone();
            let config = Config::test(peer0.0, peer0.2, 1_024 * 1_024);
            let (network, mut oracle) = Network::new(context.child("network"), config);
            network.start();

            // Subscribe to peer sets
            let mut subscription = oracle.subscribe().await;

            // Register initial peer set
            let set10: Map<_, _> = nodes
                .iter()
                .take(2)
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();
            oracle.track(10, keyed_peers(set10.clone()));
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 10);
            assert_eq!(&update.latest.primary, set10.keys());
            assert!(update.latest.secondary.is_empty());
            assert_eq!(&update.all.primary, set10.keys());
            assert!(update.all.secondary.is_empty());

            // Register old peer sets (ignored)
            let set9: Map<_, _> = nodes
                .iter()
                .skip(2)
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();
            oracle.track(9, keyed_peers(set9.clone()));

            // Add new peer set
            let set11: Map<_, _> = nodes
                .iter()
                .skip(4)
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();
            oracle.track(11, keyed_peers(set11.clone()));
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 11);
            assert_eq!(&update.latest.primary, set11.keys());
            assert!(update.latest.secondary.is_empty());
            let all_keys: Set<_> = set10
                .into_keys()
                .into_iter()
                .chain(set11.into_keys().into_iter())
                .try_collect()
                .unwrap();
            assert_eq!(update.all.primary, all_keys);
            assert!(update.all.secondary.is_empty());
        });
    }

    #[test_traced]
    fn test_graceful_shutdown() {
        let base_port = 3000;
        let n: usize = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let pk = signer.public_key();
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, pk, addr));
            }
            let peers: Map<_, _> = nodes
                .iter()
                .map(|(_, pk, addr)| (pk.clone(), (*addr).into()))
                .try_collect()
                .unwrap();

            // Create networks for all peers
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, (signer, pk, addr)) in nodes.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);
                let config = Config::test(signer.clone(), *addr, 1_024 * 1_024);
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(peers.clone()));

                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));
                network.start();

                peer_context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    let pk = pk.clone();
                    move |context| async move {
                        // Wait to connect to at least one other peer
                        let expected_connections = if i == 0 { n - 1 } else { 1 };

                        // Send a message
                        loop {
                            let sent = sender.send(Recipients::All, pk.as_ref().to_vec(), true);
                            if sent.len() >= expected_connections {
                                break;
                            }
                            context.sleep(Duration::from_millis(100)).await;
                        }

                        // Signal that this peer is connected
                        complete_sender.send(()).await.unwrap();

                        // Keep receiving messages until shutdown
                        loop {
                            select! {
                                result = receiver.recv() => {
                                    if result.is_err() {
                                        // Channel closed due to shutdown
                                        break;
                                    }
                                },
                                _ = context.stopped() => {
                                    // Graceful shutdown signal received
                                    break;
                                },
                            }
                        }
                    }
                });
            }

            // Wait for all peers to establish connectivity
            for _ in 0..n {
                complete_receiver.recv().await.unwrap();
            }

            // Verify that network actors started for all peers
            let metrics_before = context.encode();
            let tasks_running = |metrics: &str, name: &str| -> Option<u64> {
                metrics.lines().find_map(|line| {
                    (line.starts_with("runtime_tasks_running{")
                        && line.contains(&format!("name=\"{name}\""))
                        && line.contains("kind=\"Task\""))
                    .then(|| {
                        line.split_whitespace()
                            .next_back()
                            .expect("metric line must have a value")
                            .parse::<u64>()
                            .expect("running task count must be an integer")
                    })
                })
            };

            for actor in ["tracker", "router", "spawner", "listener", "dialer"] {
                let name = format!("peer_network_{actor}");
                assert_eq!(
                    tasks_running(&metrics_before, &name),
                    Some(n as u64),
                    "{name} should have {n} running tasks before shutdown"
                );
            }

            // All peers are connected, so trigger graceful shutdown
            context.child("shutdown").spawn(move |context| async move {
                // Trigger graceful shutdown
                let result = context.stop(0, Some(Duration::from_secs(5))).await;

                // Shutdown should complete successfully without timeout
                assert!(
                    result.is_ok(),
                    "graceful shutdown should complete: {result:?}"
                );
            });

            // Wait for shutdown to complete
            context.stopped().await.unwrap();

            // Give the runtime a tick to process task completions and update metrics
            context.sleep(Duration::from_millis(100)).await;

            // Verify that all network actors stopped
            let metrics_after = context.encode();
            for actor in ["tracker", "router", "spawner", "listener", "dialer"] {
                let name = format!("peer_network_{actor}");
                assert_eq!(
                    tasks_running(&metrics_after, &name),
                    Some(0),
                    "{name} should be stopped"
                );
            }
        });
    }

    #[test_traced]
    fn test_subscription_includes_self_when_registered() {
        let base_port = 3000;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create self (peer0) and other peers
            let signer = ed25519::PrivateKey::from_seed(0);
            let self_pk = signer.public_key();
            let self_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);

            let other_pk = ed25519::PrivateKey::from_seed(1).public_key();
            let other_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Create network for peer0 (self)
            let config = Config::test(signer, self_addr, 1_024 * 1_024);
            let (network, mut oracle) = Network::new(context.child("network"), config);
            network.start();

            // Subscribe to peer sets
            let mut subscription = oracle.subscribe().await;

            // Register a peer set that does NOT include self
            let peer_set: Map<_, _> = [(other_pk.clone(), other_addr.into())].try_into().unwrap();
            oracle.track(1, keyed_peers(peer_set.clone()));

            // Receive subscription notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(update.latest.primary.len(), 1);
            assert_eq!(update.all.primary.len(), 1);
            assert!(update.all.secondary.is_empty());

            // Self should NOT be in the new set
            assert!(
                update.latest.primary.position(&self_pk).is_none(),
                "new set should not include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "new set should include other"
            );
            assert!(
                update.latest.secondary.is_empty(),
                "new secondary set should be empty"
            );

            // Self should NOT be in the peer set (not tracked)
            assert!(
                update.all.primary.position(&self_pk).is_none(),
                "peer set should not include self"
            );
            assert!(
                update.all.primary.position(&other_pk).is_some(),
                "peer set should include other"
            );

            // Now register a peer set that DOES include self
            let peer_set: Map<_, _> = [
                (self_pk.clone(), self_addr.into()),
                (other_pk.clone(), other_addr.into()),
            ]
            .try_into()
            .unwrap();
            oracle.track(2, keyed_peers(peer_set.clone()));

            // Receive subscription notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);
            assert_eq!(update.latest.primary.len(), 2);
            assert_eq!(update.all.primary.len(), 2);
            assert!(update.all.secondary.is_empty());

            // Both peers should be in the new set
            assert!(
                update.latest.primary.position(&self_pk).is_some(),
                "new set should include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "new set should include other"
            );
            assert!(
                update.latest.secondary.is_empty(),
                "new secondary set should be empty"
            );

            // Both peers should be in the peer set
            assert!(
                update.all.primary.position(&self_pk).is_some(),
                "peer set should include self"
            );
            assert!(
                update.all.primary.position(&other_pk).is_some(),
                "peer set should include other"
            );
        });
    }

    #[test_traced]
    fn test_dns_peer_addresses() {
        let base_port = 3200;
        let n: usize = 3;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let public_key = signer.public_key();
                let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                let host_str = format!("peer-{i}.local");
                let host = Hostname::new(&host_str).unwrap();
                nodes.push((signer, public_key, socket, host_str, host));
            }

            // Register DNS mappings for all peers
            for (_, _, socket, host_str, _) in &nodes {
                context.resolver_register(host_str.clone(), Some(vec![socket.ip()]));
            }

            // Create peer addresses with DNS ingress
            let peers: Vec<(_, Address)> = nodes
                .iter()
                .map(|(_, pk, socket, _, host)| {
                    (
                        pk.clone(),
                        Address::Asymmetric {
                            ingress: Ingress::Dns {
                                host: host.clone(),
                                port: socket.port(),
                            },
                            egress: *socket,
                        },
                    )
                })
                .collect();

            // Create networks
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, (signer, public_key, socket, _, _)) in nodes.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);

                // Create network
                let config = Config::test(signer.clone(), *socket, 1_024 * 1_024);
                let (mut network, mut oracle) = Network::new(context.child("network"), config);

                // Register peers with DNS addresses
                oracle.track(0, keyed_peers(Map::try_from(peers.clone()).unwrap()));

                // Register channel
                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));

                network.start();

                // Send/Receive messages
                let pk = public_key.clone();
                context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    let peers = peers.clone();
                    move |context| async move {
                        // Wait for messages from other peers
                        let receiver = context.child("receiver").spawn(move |_| async move {
                            let mut received = HashSet::new();
                            while received.len() < n - 1 {
                                let (sender, message) = receiver.recv().await.unwrap();
                                assert_eq!(message, sender.as_ref());
                                received.insert(sender);
                            }
                            complete_sender.send(()).await.unwrap();

                            while receiver.recv().await.is_ok() {}
                        });

                        // Send identity to all peers
                        let sender_task =
                            context.child("sender").spawn(move |context| async move {
                                loop {
                                    let mut recipients: Vec<_> = peers
                                        .iter()
                                        .filter(|(p, _)| p != &pk)
                                        .map(|(p, _)| p.clone())
                                        .collect();
                                    recipients.sort();

                                    loop {
                                        let mut sent = sender.send(
                                            Recipients::All,
                                            pk.as_ref().to_vec(),
                                            true,
                                        );
                                        if sent.len() != n - 1 {
                                            context.sleep(Duration::from_millis(100)).await;
                                            continue;
                                        }
                                        sent.sort();
                                        assert_eq!(sent, recipients);
                                        break;
                                    }

                                    context.sleep(Duration::from_secs(10)).await;
                                }
                            });

                        select! {
                            receiver = receiver => {
                                panic!("receiver exited: {receiver:?}")
                            },
                            sender = sender_task => {
                                panic!("sender exited: {sender:?}")
                            },
                        }
                    }
                });
            }

            // Wait for all peers to exchange messages
            for _ in 0..n {
                complete_receiver.recv().await.unwrap();
            }

            assert_no_rate_limiting(&context.encode());
        });
    }

    #[test_traced]
    fn test_mixed_socket_and_dns_addresses() {
        let base_port = 3300;
        let n: usize = 4;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut nodes = Vec::new();
            for i in 0..n {
                let signer = ed25519::PrivateKey::from_seed(i as u64);
                let public_key = signer.public_key();
                let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + i as u16);
                nodes.push((signer, public_key, socket));
            }

            // Register DNS mappings for peers 2 and 3 only
            for (i, (_, _, socket)) in nodes.iter().enumerate().skip(2) {
                context.resolver_register(format!("peer-{i}.local"), Some(vec![socket.ip()]));
            }

            // Peers 0 and 1 use Symmetric addresses, and peers 2 and 3 use DNS Asymmetric.
            let peers: Vec<(_, Address)> = nodes
                .iter()
                .enumerate()
                .map(|(i, (_, pk, socket))| {
                    let addr = if i < 2 {
                        // Peers 0, 1: Symmetric socket address
                        Address::Symmetric(*socket)
                    } else {
                        // Peers 2, 3: Asymmetric with DNS ingress
                        Address::Asymmetric {
                            ingress: Ingress::Dns {
                                host: hostname!(&format!("peer-{i}.local")),
                                port: socket.port(),
                            },
                            egress: *socket,
                        }
                    };
                    (pk.clone(), addr)
                })
                .collect();

            // Create networks
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, (signer, public_key, socket)) in nodes.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);

                // Create network
                let config = Config::test(signer.clone(), *socket, 1_024 * 1_024);
                let (mut network, mut oracle) = Network::new(context.child("network"), config);

                // Register peers with mixed addresses
                oracle.track(0, keyed_peers(Map::try_from(peers.clone()).unwrap()));

                // Register channel
                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));

                network.start();

                // Send/Receive messages
                let pk = public_key.clone();
                context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    let peers = peers.clone();
                    move |context| async move {
                        // Wait for messages from other peers
                        let receiver = context.child("receiver").spawn(move |_| async move {
                            let mut received = HashSet::new();
                            while received.len() < n - 1 {
                                let (sender, message) = receiver.recv().await.unwrap();
                                assert_eq!(message, sender.as_ref());
                                received.insert(sender);
                            }
                            complete_sender.send(()).await.unwrap();

                            while receiver.recv().await.is_ok() {}
                        });

                        // Send identity to all peers
                        let sender_task =
                            context.child("sender").spawn(move |context| async move {
                                loop {
                                    let mut recipients: Vec<_> = peers
                                        .iter()
                                        .filter(|(p, _)| p != &pk)
                                        .map(|(p, _)| p.clone())
                                        .collect();
                                    recipients.sort();

                                    loop {
                                        let mut sent = sender.send(
                                            Recipients::All,
                                            pk.as_ref().to_vec(),
                                            true,
                                        );
                                        if sent.len() != n - 1 {
                                            context.sleep(Duration::from_millis(100)).await;
                                            continue;
                                        }
                                        sent.sort();
                                        assert_eq!(sent, recipients);
                                        break;
                                    }

                                    context.sleep(Duration::from_secs(10)).await;
                                }
                            });

                        select! {
                            receiver = receiver => {
                                panic!("receiver exited: {receiver:?}")
                            },
                            sender = sender_task => {
                                panic!("sender exited: {sender:?}")
                            },
                        }
                    }
                });
            }

            // Wait for all peers to exchange messages
            for _ in 0..n {
                complete_receiver.recv().await.unwrap();
            }

            assert_no_rate_limiting(&context.encode());
        });
    }

    #[test_traced]
    fn test_dns_resolving_to_private_ip_not_dialed() {
        // Test that when allow_private_ips=false, DNS addresses that resolve
        // to private IPs are not dialed.
        let base_port = 4400;
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let signer1 = ed25519::PrivateKey::from_seed(1);

            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Register DNS mapping that resolves to localhost (private IP)
            context.resolver_register("peer-0.local".to_string(), Some(vec![socket0.ip()]));

            // Create peer 0 with allow_private_ips=true
            let mut config0 = Config::test(signer0.clone(), socket0, 1_024 * 1_024);
            config0.allow_private_ips = true;
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);

            // Peer 0 knows about peer 1 with a socket address
            let peers0: Vec<(_, Address)> = vec![
                (signer0.public_key(), Address::Symmetric(socket0)),
                (signer1.public_key(), Address::Symmetric(socket1)),
            ];
            oracle0.track(0, keyed_peers(Map::try_from(peers0).unwrap()));

            let (_sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Create peer 1 with allow_private_ips=false
            let mut config1 = Config::test(signer1.clone(), socket1, 1_024 * 1_024);
            config1.allow_private_ips = false; // This should prevent dialing the private IP
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);

            // Peer 1 knows about peer 0 with a DNS address that resolves to private IP
            let peers1: Vec<(_, Address)> = vec![
                (
                    signer0.public_key(),
                    Address::Asymmetric {
                        ingress: Ingress::Dns {
                            host: hostname!("peer-0.local"),
                            port: socket0.port(),
                        },
                        egress: socket0,
                    },
                ),
                (signer1.public_key(), Address::Symmetric(socket1)),
            ];
            oracle1.track(0, keyed_peers(Map::try_from(peers1).unwrap()));

            let (mut sender1, _receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            // Wait for a period during which peer 1 would normally connect
            context.sleep(Duration::from_secs(5)).await;

            // Sending from peer 1 should reach no one, since private IPs are blocked
            let sent = sender1.send(
                Recipients::All,
                signer1.public_key().as_ref().to_vec(),
                true,
            );
            assert!(
                sent.is_empty(),
                "peer 1 should not have connected to peer 0 (private IP)"
            );

            // Verify peer 0 received nothing from peer 1
            select! {
                msg = receiver0.recv() => {
                    panic!("peer 0 should not have received any message, got: {msg:?}");
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    // Expected: timeout with no message
                },
            }
        });
    }

    #[test_traced]
    fn test_dns_mixed_ips_connectivity() {
        // Test that peers can connect even when DNS resolves to multiple IPs
        // where most are unreachable. The dialer randomly picks an IP, so
        // eventually it should pick the reachable one.
        //
        // Run over 25 seeds to ensure we exercise the random IP selection.
        for seed in 0..25 {
            let base_port = 3500;

            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(120)));
            let executor = deterministic::Runner::new(cfg);
            executor.start(|context| async move {
                let signer0 = ed25519::PrivateKey::from_seed(0);
                let signer1 = ed25519::PrivateKey::from_seed(1);

                let good_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
                let socket0 = SocketAddr::new(good_ip, base_port);
                let socket1 = SocketAddr::new(good_ip, base_port + 1);

                // Register DNS mappings with 3 bad IPs and 1 good IP for both peers
                let mut all_ips0: Vec<IpAddr> = (1..=3)
                    .map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 0, 100 + i)))
                    .collect();
                all_ips0.push(good_ip);
                context.resolver_register("peer-0.local", Some(all_ips0));

                let mut all_ips1: Vec<IpAddr> = (1..=3)
                    .map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 0, 110 + i)))
                    .collect();
                all_ips1.push(good_ip);
                context.resolver_register("peer-1.local", Some(all_ips1));

                // Create peer addresses. Both peers use DNS with mixed IPs.
                let peers: Vec<(_, Address)> = vec![
                    (
                        signer0.public_key(),
                        Address::Asymmetric {
                            ingress: Ingress::Dns {
                                host: hostname!("peer-0.local"),
                                port: base_port,
                            },
                            egress: socket0,
                        },
                    ),
                    (
                        signer1.public_key(),
                        Address::Asymmetric {
                            ingress: Ingress::Dns {
                                host: hostname!("peer-1.local"),
                                port: base_port + 1,
                            },
                            egress: socket1,
                        },
                    ),
                ];

                // Create peer 0
                let config0 = Config::test(signer0.clone(), socket0, 1_024 * 1_024);
                let (mut network0, mut oracle0) =
                    Network::new(context.child("peer").with_attribute("index", 0), config0);
                oracle0.track(0, keyed_peers(Map::try_from(peers.clone()).unwrap()));
                let (_sender0, mut receiver0) =
                    network0.register(0, Quota::per_second(NZU32!(100)));
                network0.start();

                // Create peer 1
                let config1 = Config::test(signer1.clone(), socket1, 1_024 * 1_024);
                let (mut network1, mut oracle1) =
                    Network::new(context.child("peer").with_attribute("index", 1), config1);
                oracle1.track(0, keyed_peers(Map::try_from(peers.clone()).unwrap()));
                let (mut sender1, _receiver1) =
                    network1.register(0, Quota::per_second(NZU32!(100)));
                network1.start();

                // Send until peers connect (may take multiple attempts due to random IP selection).
                loop {
                    let checked = sender1.check(Recipients::All).unwrap();
                    if !checked.recipients().is_empty() {
                        checked.send(signer1.public_key().as_ref().to_vec(), true);
                    }

                    select! {
                        result = receiver0.recv() => {
                            let (sender, msg) = result.unwrap();
                            assert_eq!(sender, signer1.public_key());
                            assert_eq!(msg, signer1.public_key().as_ref());
                            break;
                        },
                        _ = context.sleep(Duration::from_millis(100)) => {},
                    }
                }
            });
        }
    }

    #[test_traced]
    fn test_many_peer_restart_with_new_address() {
        let base_port = 9500;
        let n = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let signers: Vec<_> = (0..n)
                .map(|i| ed25519::PrivateKey::from_seed(i as u64))
                .collect();
            let addresses: Vec<_> = signers.iter().map(|signer| signer.public_key()).collect();

            // Track senders/receivers/oracles/handles across restarts
            let mut senders: Vec<Option<channels::Sender<_, _>>> = (0..n).map(|_| None).collect();
            let mut receivers: Vec<Option<channels::Receiver<_>>> = (0..n).map(|_| None).collect();
            let mut oracles: Vec<Option<Oracle<ed25519::PublicKey, SakeCupsSuite>>> =
                (0..n).map(|_| None).collect();
            let mut handles: Vec<Option<commonware_runtime::Handle<()>>> =
                (0..n).map(|_| None).collect();

            // Track port allocations (updated on restart)
            let mut ports: Vec<u16> = (0..n).map(|i| base_port + i as u16).collect();

            // Create initial peer set with addresses
            let peer_set: Vec<(_, Address)> = addresses
                .iter()
                .enumerate()
                .map(|(i, pk)| {
                    (
                        pk.clone(),
                        Address::Symmetric(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            ports[i],
                        )),
                    )
                })
                .collect();

            // Create networks for all peers
            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);

                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[i]),
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Map::try_from(peer_set.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[i] = Some(sender);
                receivers[i] = Some(receiver);
                oracles[i] = Some(oracle);

                let handle = network.start();
                handles[i] = Some(handle);
            }

            // Wait for full connectivity (each peer can send to all others)
            for (i, sender) in senders.iter_mut().enumerate() {
                let sender = sender.as_mut().unwrap();
                loop {
                    let sent = sender.send(
                        Recipients::All,
                        signers[i].public_key().as_ref().to_vec(),
                        true,
                    );
                    if sent.len() == n - 1 {
                        break;
                    }
                    context.sleep(Duration::from_millis(100)).await;
                }
            }

            // Verify each peer can receive from all others
            for receiver in receivers.iter_mut() {
                let receiver = receiver.as_mut().unwrap();
                let mut received = HashSet::new();
                while received.len() < n - 1 {
                    let (sender, message): (ed25519::PublicKey, _) = receiver.recv().await.unwrap();
                    assert_eq!(message, sender.as_ref());
                    received.insert(sender);
                }
            }

            // Restart each non-first peer with a new port, multiple rounds
            let mut restart_counter = 0u16;
            for round in 0..3 {
                for restart_peer_idx in 1..n {
                    // Allocate a new unique port
                    restart_counter += 1;
                    let new_port = base_port + 100 + restart_counter;
                    ports[restart_peer_idx] = new_port;

                    // Abort the peer's network
                    if let Some(handle) = handles[restart_peer_idx].take() {
                        handle.abort();
                    }
                    senders[restart_peer_idx] = None;
                    receivers[restart_peer_idx] = None;
                    oracles[restart_peer_idx] = None;

                    // Create updated peer set with new port
                    let updated_peer_set: Vec<(_, Address)> = addresses
                        .iter()
                        .enumerate()
                        .map(|(i, pk)| {
                            (
                                pk.clone(),
                                Address::Symmetric(SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                                    ports[i],
                                )),
                            )
                        })
                        .collect();

                    // Update oracle on all running peers
                    for oracle in oracles.iter_mut().flatten() {
                        oracle.track(
                            (round * (n - 1) + restart_peer_idx) as u64,
                            keyed_peers(Map::try_from(updated_peer_set.clone()).unwrap()),
                        );
                    }

                    // Restart the peer with new port
                    let peer_context = context
                        .child("peer_round")
                        .with_attribute("index", restart_peer_idx)
                        .with_attribute("round", round);
                    let config = Config::test(
                        signers[restart_peer_idx].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), new_port),
                        MAX_MESSAGE_SIZE,
                    );
                    let (mut network, mut oracle) =
                        Network::new(peer_context.child("network"), config);

                    oracle.track(
                        (round * (n - 1) + restart_peer_idx) as u64,
                        keyed_peers(Map::try_from(updated_peer_set.clone()).unwrap()),
                    );

                    let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                    senders[restart_peer_idx] = Some(sender);
                    receivers[restart_peer_idx] = Some(receiver);
                    oracles[restart_peer_idx] = Some(oracle);

                    let handle = network.start();
                    handles[restart_peer_idx] = Some(handle);

                    // Wait for the restarted peer to reconnect to all others
                    let restarted_sender = senders[restart_peer_idx].as_mut().unwrap();
                    loop {
                        let sent = restarted_sender.send(
                            Recipients::All,
                            signers[restart_peer_idx].public_key().as_ref().to_vec(),
                            true,
                        );
                        if sent.len() == n - 1 {
                            break;
                        }
                        context.sleep(Duration::from_millis(100)).await;
                    }

                    // Verify all other peers can send to the restarted peer
                    for i in 0..n {
                        if i == restart_peer_idx {
                            continue;
                        }
                        let sender = senders[i].as_mut().unwrap();
                        loop {
                            let sent = sender.send(
                                Recipients::One(addresses[restart_peer_idx].clone()),
                                signers[i].public_key().as_ref().to_vec(),
                                true,
                            );
                            if sent.len() == 1 {
                                break;
                            }
                            context.sleep(Duration::from_millis(100)).await;
                        }
                    }

                    // Verify the restarted peer receives from all others
                    let restarted_receiver = receivers[restart_peer_idx].as_mut().unwrap();
                    let mut received = HashSet::new();
                    while received.len() < n - 1 {
                        let (sender, message): (ed25519::PublicKey, _) =
                            restarted_receiver.recv().await.unwrap();
                        assert_eq!(message, sender.as_ref());
                        received.insert(sender);
                    }
                }
            }

            assert_no_rate_limiting(&context.encode());
        });
    }

    #[test_traced]
    fn test_simultaneous_peer_restart() {
        let base_port = 9700;
        let n = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let signers: Vec<_> = (0..n)
                .map(|i| ed25519::PrivateKey::from_seed(i as u64))
                .collect();
            let addresses: Vec<_> = signers.iter().map(|signer| signer.public_key()).collect();

            // Track port allocations (updated on restart)
            let mut ports: Vec<u16> = (0..n).map(|i| base_port + i as u16).collect();

            // Create initial peer set with addresses
            let peer_set: Vec<(_, Address)> = addresses
                .iter()
                .enumerate()
                .map(|(i, pk)| {
                    (
                        pk.clone(),
                        Address::Symmetric(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            ports[i],
                        )),
                    )
                })
                .collect();

            // Track senders/receivers/oracles/handles across restarts
            let mut senders: Vec<Option<channels::Sender<_, _>>> = (0..n).map(|_| None).collect();
            let mut receivers: Vec<Option<channels::Receiver<_>>> = (0..n).map(|_| None).collect();
            let mut oracles: Vec<Option<Oracle<ed25519::PublicKey, SakeCupsSuite>>> =
                (0..n).map(|_| None).collect();
            let mut handles: Vec<Option<commonware_runtime::Handle<()>>> =
                (0..n).map(|_| None).collect();

            // Create networks for all peers
            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);

                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[i]),
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Map::try_from(peer_set.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[i] = Some(sender);
                receivers[i] = Some(receiver);
                oracles[i] = Some(oracle);

                let handle = network.start();
                handles[i] = Some(handle);
            }

            // Wait for full connectivity
            for (i, sender) in senders.iter_mut().enumerate() {
                let sender = sender.as_mut().unwrap();
                loop {
                    let sent = sender.send(
                        Recipients::All,
                        signers[i].public_key().as_ref().to_vec(),
                        true,
                    );
                    if sent.len() == n - 1 {
                        break;
                    }
                    context.sleep(Duration::from_millis(100)).await;
                }
            }

            // Verify each peer can receive from all others
            for receiver in receivers.iter_mut() {
                let receiver = receiver.as_mut().unwrap();
                let mut received = HashSet::new();
                while received.len() < n - 1 {
                    let (sender, message): (ed25519::PublicKey, _) = receiver.recv().await.unwrap();
                    assert_eq!(message, sender.as_ref());
                    received.insert(sender);
                }
            }

            // Shutdown all peers except peer 0 simultaneously.
            //
            // We keep peer 0 alive to exercise the case where multiple
            // peers churn at once.
            let restart_peers: Vec<usize> = (1..n).collect();
            for &idx in &restart_peers {
                if let Some(handle) = handles[idx].take() {
                    handle.abort();
                }
                senders[idx] = None;
                receivers[idx] = None;
                oracles[idx] = None;
                ports[idx] = base_port + 100 + idx as u16;
            }

            // Wait for connections to be detected as closed
            context.sleep(Duration::from_secs(2)).await;

            // Create updated peer set with new ports
            let updated_peer_set: Vec<(_, Address)> = addresses
                .iter()
                .enumerate()
                .map(|(i, pk)| {
                    (
                        pk.clone(),
                        Address::Symmetric(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            ports[i],
                        )),
                    )
                })
                .collect();

            // Update oracle on peer 0 (the only running peer)
            oracles[0].as_mut().unwrap().track(
                1,
                keyed_peers(Map::try_from(updated_peer_set.clone()).unwrap()),
            );

            // Restart all shutdown peers with new ports
            for &idx in &restart_peers {
                let peer_context = context.child("peer_restarted").with_attribute("index", idx);
                let config = Config::test(
                    signers[idx].clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[idx]),
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                oracle.track(
                    1,
                    keyed_peers(Map::try_from(updated_peer_set.clone()).unwrap()),
                );

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[idx] = Some(sender);
                receivers[idx] = Some(receiver);
                oracles[idx] = Some(oracle);

                let handle = network.start();
                handles[idx] = Some(handle);
            }

            // Wait for full connectivity after restart
            for (i, sender) in senders.iter_mut().enumerate() {
                let sender = sender.as_mut().unwrap();
                loop {
                    let sent = sender.send(
                        Recipients::All,
                        signers[i].public_key().as_ref().to_vec(),
                        true,
                    );
                    if sent.len() == n - 1 {
                        break;
                    }
                    context.sleep(Duration::from_millis(100)).await;
                }
            }

            // Verify all peers can receive from all others after restart
            for receiver in receivers.iter_mut() {
                let receiver = receiver.as_mut().unwrap();
                let mut received = HashSet::new();
                while received.len() < n - 1 {
                    let (sender, message): (ed25519::PublicKey, _) = receiver.recv().await.unwrap();
                    assert_eq!(message, sender.as_ref());
                    received.insert(sender);
                }
            }

            assert_no_rate_limiting(&context.encode());
        });
    }
    #[test_traced]
    fn test_operations_after_shutdown_do_not_panic() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = ed25519::PrivateKey::from_seed(0);
            let address = signer.public_key();

            let peer_context = context.child("peer");
            let config = Config::test(
                signer.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5200),
                MAX_MESSAGE_SIZE,
            );
            let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

            // Register channel and peer set
            let (mut sender, _receiver) = network.register(0, Quota::per_second(NZU32!(100)));
            let peer_addr =
                Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5200));
            let peers: Map<ed25519::PublicKey, Address> =
                vec![(address.clone(), peer_addr)].try_into().unwrap();
            oracle.track(0, keyed_peers(peers.clone()));

            // Start and immediately abort the network
            let handle = network.start();
            handle.abort();

            // Wait for shutdown to propagate
            context.sleep(Duration::from_millis(100)).await;

            // Oracle operations should not panic even after shutdown
            oracle.track(1, keyed_peers(peers.clone()));
            let _ = oracle.peer_set(0).await;
            let _ = oracle.subscribe().await;
            crate::block_peer(&mut oracle, address.clone());

            // Sender operations should not panic even after shutdown
            let sent = sender.send(Recipients::All, address.as_ref().to_vec(), true);
            assert!(sent.is_empty());
        });
    }

    fn clean_shutdown(seed: u64) {
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30)));
        let executor = deterministic::Runner::new(cfg);
        executor.start(|context| async move {
            let signer = ed25519::PrivateKey::from_seed(0);

            let peer_context = context.child("peer");
            let config = Config::test(
                signer.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5200),
                MAX_MESSAGE_SIZE,
            );
            let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

            // Register channel and peer set
            let (_, _) = network.register(0, Quota::per_second(NZU32!(100)));
            let peer_addr =
                Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5200));
            let peers: Map<ed25519::PublicKey, Address> =
                vec![(signer.public_key(), peer_addr)].try_into().unwrap();
            oracle.track(0, keyed_peers(peers));

            // Start the network
            let handle = network.start();

            // Allow tasks to start
            context.sleep(Duration::from_millis(100)).await;

            // Count running tasks under the network prefix
            let running_before = count_running_tasks(&context, "peer_network");
            assert!(
                running_before > 0,
                "at least one network task should be running"
            );

            // Abort the network
            handle.abort();
            let _ = handle.await;

            // Give the runtime a tick to process aborts
            context.sleep(Duration::from_millis(100)).await;

            // Verify all network tasks are stopped
            let running_after = count_running_tasks(&context, "peer_network");
            assert_eq!(
                running_after, 0,
                "all network tasks should be stopped, but {running_after} still running"
            );
        });
    }

    #[test_traced]
    fn test_clean_shutdown() {
        for seed in 0..25 {
            clean_shutdown(seed);
        }
    }

    fn duplicate_addresses_disconnected(seed: u64) {
        let base_port = 6000;
        let executor = deterministic::Runner::seeded(seed);
        executor.start(|context| async move {
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let wrong_socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 100);
            let signer1 = ed25519::PrivateKey::from_seed(1);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);
            let signer2 = ed25519::PrivateKey::from_seed(2);

            // Start peer 0
            let config0 = Config::test(signer0.clone(), socket0, MAX_MESSAGE_SIZE);
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            let (mut sender0, _receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Create peer set with an incorrect address for peer 2
            let peer_set0: Vec<(_, Address)> = vec![
                (signer0.public_key(), Address::Symmetric(socket0)),
                (signer1.public_key(), Address::Symmetric(socket1)),
                (signer2.public_key(), Address::Symmetric(socket1)),
            ];
            oracle0.track(0, keyed_peers(Map::try_from(peer_set0).unwrap()));

            // Wait for connections to be attempted
            context.sleep(Duration::from_secs(30)).await;

            // Peer 0 can't send to anyone
            let sent = sender0.send(
                Recipients::All,
                signer1.public_key().as_ref().to_vec(),
                true,
            );
            assert!(sent.is_empty());

            // Start peer 1 (has duplicate but correct address)
            let config1 = Config::test(signer1.clone(), socket1, MAX_MESSAGE_SIZE);
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            let (_sender1, mut receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            // Create peer set where peer 0 must dial peer 1 for connection
            let peer_set1: Vec<(_, Address)> = vec![
                (signer0.public_key(), Address::Symmetric(wrong_socket0)),
                (signer1.public_key(), Address::Symmetric(socket1)),
                (signer2.public_key(), Address::Symmetric(socket1)),
            ];
            oracle1.track(0, keyed_peers(Map::try_from(peer_set1).unwrap()));

            // Wait for connections to be made
            context.sleep(Duration::from_secs(30)).await;

            // Now peer 0 should connect to peer 1 at correct address
            loop {
                let sent = sender0.send(
                    Recipients::All,
                    signer0.public_key().as_ref().to_vec(),
                    true,
                );
                if sent.len() == 1 {
                    assert_eq!(sent[0], signer1.public_key());
                    break;
                }
                context.sleep(Duration::from_millis(100)).await;
            }
            let (sender, _) = receiver1.recv().await.unwrap();
            assert_eq!(sender, signer0.public_key());
        });
    }

    #[test_traced]
    fn test_duplicate_addresses_disconnected() {
        // Ensure different dial orders explored by running with different seeds
        for seed in 0..25 {
            duplicate_addresses_disconnected(seed);
        }
    }

    #[test_traced]
    fn test_duplicate_addresses_connected() {
        let base_port = 6000;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let wrong_socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 100);
            let signer1 = ed25519::PrivateKey::from_seed(1);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);
            let signer2 = ed25519::PrivateKey::from_seed(2);
            let socket2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 2);

            // Start peer 0
            let config0 = Config::test(signer0.clone(), socket0, MAX_MESSAGE_SIZE);
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            let (mut sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Start peer 2
            let config2 = Config::test(signer2.clone(), socket2, MAX_MESSAGE_SIZE);
            let (mut network2, mut oracle2) =
                Network::new(context.child("peer").with_attribute("index", 2), config2);
            let (_sender2, mut receiver2) = network2.register(0, Quota::per_second(NZU32!(100)));
            network2.start();

            // Create peer set with an incorrect address for peer 2
            let peer_set: Vec<(_, Address)> = vec![
                (signer0.public_key(), Address::Symmetric(socket0)),
                (signer1.public_key(), Address::Symmetric(socket1)),
                (signer2.public_key(), Address::Symmetric(socket1)),
            ];
            oracle0.track(0, keyed_peers(Map::try_from(peer_set.clone()).unwrap()));
            oracle2.track(0, keyed_peers(Map::try_from(peer_set).unwrap()));

            // Wait for connections to be made
            context.sleep(Duration::from_secs(30)).await;

            // Peer 0 can send to peer 2
            loop {
                let sent = sender0.send(
                    Recipients::All,
                    signer2.public_key().as_ref().to_vec(),
                    true,
                );
                if sent.len() == 1 {
                    assert_eq!(sent[0], signer2.public_key());
                    break;
                }
                context.sleep(Duration::from_millis(100)).await;
            }
            let (sender, _) = receiver2.recv().await.unwrap();
            assert_eq!(sender, signer0.public_key());

            // Start peer 1 (has duplicate but correct address)
            let config1 = Config::test(signer1.clone(), socket1, MAX_MESSAGE_SIZE);
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            let (mut sender1, _receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            // Create peer set where peer 0 must dial peer 1 for connection
            let peer_set1: Vec<(_, Address)> = vec![
                (signer0.public_key(), Address::Symmetric(wrong_socket0)),
                (signer1.public_key(), Address::Symmetric(socket1)),
                (signer2.public_key(), Address::Symmetric(socket1)),
            ];
            oracle1.track(0, keyed_peers(Map::try_from(peer_set1).unwrap()));

            // Wait for connections to be made
            context.sleep(Duration::from_secs(30)).await;

            // Now peer 0 should connect to peer 1 at correct address and peer 2 should dial peer 1
            loop {
                let sent = sender1.send(
                    Recipients::All,
                    signer1.public_key().as_ref().to_vec(),
                    true,
                );
                if sent.len() == 2 {
                    assert!(sent.contains(&signer0.public_key()));
                    assert!(sent.contains(&signer2.public_key()));
                    break;
                }
                context.sleep(Duration::from_millis(100)).await;
            }
            let mut received0 = false;
            while let Ok((sender, _)) = receiver0.recv().await {
                // May have some items around from the initial send
                if sender == signer1.public_key() {
                    received0 = true;
                    break;
                }
            }
            assert!(received0);
            let (sender, _) = receiver2.recv().await.unwrap();
            assert_eq!(sender, signer1.public_key());
        });
    }

    #[test]
    fn test_broadcast_slow_peer_no_blocking() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = RouterConfig {
                mailbox_size: NZUsize!(1),
            };
            let (router, mailbox) =
                RouterActor::<_, ed25519::PublicKey>::new(context.child("router"), cfg);
            let messenger = RouterMessenger::unbound();
            messenger.bind(mailbox.clone());

            let channels =
                channels::Channels::new(messenger.clone(), MAX_MESSAGE_SIZE, NZUsize!(2));
            let _handle = router.start(channels);

            let slow_peer = ed25519::PrivateKey::from_seed(0).public_key();
            let (slow_relay, _slow_receivers) =
                Relay::new(context.child("slow_relay"), NZUsize!(10));
            assert!(
                mailbox.ready(slow_peer, 0, slow_relay).await.is_some(),
                "Failed to register slow peer"
            );

            let fast_peer = ed25519::PrivateKey::from_seed(1).public_key();
            let (fast_relay, mut fast_receivers) =
                Relay::new(context.child("fast_relay"), NZUsize!(100));
            assert!(
                mailbox.ready(fast_peer, 0, fast_relay).await.is_some(),
                "Failed to register fast peer"
            );

            let message = IoBuf::from(vec![0u8; 100]);
            for i in 0..11 {
                let sent = messenger.content(Recipients::All, 0, message.clone().into(), false);
                assert_ne!(
                    sent,
                    Unreliable::new(Feedback::Closed),
                    "Broadcast {i} should be accepted"
                );

                assert!(fast_receivers.low.recv().await.is_some());
            }
        });
    }

    const CUSTOM_MAX_MESSAGE_SIZE: u32 = 1_024;
    const CUSTOM_MAX_FRAME_SIZE: u32 = CUSTOM_MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD;

    #[derive(Default)]
    struct Observations {
        dials: Mutex<Vec<ed25519::PublicKey>>,
        inbound: Mutex<Vec<ed25519::PublicKey>>,
        rejections: AtomicUsize,
        listens: AtomicUsize,
        pending: AtomicUsize,
        reject_inbound: AtomicBool,
        fail: AtomicBool,
        stall_next: AtomicBool,
        failures: AtomicUsize,
    }

    struct TestSender<T> {
        inner: T,
    }

    impl<T: StreamSender> StreamSender for TestSender<T> {
        type Error = T::Error;

        fn send(
            &mut self,
            bufs: impl Into<IoBufs> + Send,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            self.inner.send(bufs)
        }

        fn send_many<I>(&mut self, bufs: I) -> impl Future<Output = Result<(), Self::Error>> + Send
        where
            I: IntoIterator + Send,
            I::Item: Into<IoBufs> + Send,
            I::IntoIter: Send,
        {
            self.inner.send_many(bufs)
        }
    }

    struct TestReceiver<T> {
        inner: T,
    }

    impl<T: StreamReceiver> StreamReceiver for TestReceiver<T> {
        type Error = T::Error;

        fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send {
            self.inner.recv()
        }
    }

    #[derive(Clone)]
    struct TestHandshake<const MAX_SIZE: u32 = CUSTOM_MAX_FRAME_SIZE> {
        application_key: ed25519::PublicKey,
        transport_signer: ed25519::PrivateKey,
        transport_to_application: Arc<HashMap<ed25519::PublicKey, ed25519::PublicKey>>,
        observations: Arc<Observations>,
    }

    #[derive(Debug, Error)]
    enum TestHandshakeError {
        #[error("sake handshake failed: {0}")]
        Sake(#[from] sake::Error),
        #[error("unknown application identity")]
        UnknownApplicationIdentity,
        #[error("authentication failed")]
        Failed,
    }

    impl<const MAX_SIZE: u32> TestHandshake<MAX_SIZE> {
        async fn authenticate(&self) -> Result<(), TestHandshakeError> {
            // Consume the stall before waiting so other handshake attempts can progress.
            if self.observations.stall_next.swap(false, Ordering::Relaxed) {
                self.observations.pending.fetch_add(1, Ordering::Relaxed);
                pending::<()>().await;
            }
            if self.observations.fail.load(Ordering::Relaxed) {
                self.observations.failures.fetch_add(1, Ordering::Relaxed);
                return Err(TestHandshakeError::Failed);
            }
            Ok(())
        }
    }

    impl<const MAX_SIZE: u32> Upgrader for TestHandshake<MAX_SIZE> {
        const MAX_SIZE: u32 = MAX_SIZE;

        type Name = ed25519::PublicKey;
        type Suite = ();
        type Error = TestHandshakeError;
        type Sender<I: Stream, O: Sink> =
            TestSender<<SakeCups<ed25519::PublicKey, ChaCha20Poly1305> as Upgrader>::Sender<I, O>>;
        type Receiver<I: Stream, O: Sink> = TestReceiver<
            <SakeCups<ed25519::PublicKey, ChaCha20Poly1305> as Upgrader>::Receiver<I, O>,
        >;

        fn name(&self) -> Self::Name {
            self.application_key.clone()
        }

        fn pairs(_own: &Self::Suite, _peer: &Self::Suite) -> bool {
            true
        }

        async fn dial<C, I, O>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            expected_peer: ed25519::PublicKey,
            _suite: Self::Suite,
            _own: Option<Self::Suite>,
            stream: I,
            sink: O,
        ) -> Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink,
        {
            assert!(
                max_message_size <= Self::MAX_SIZE,
                "maximum message size exceeds stream limit"
            );
            self.observations.dials.lock().push(expected_peer.clone());

            let transport_peer = self
                .transport_to_application
                .iter()
                .find(|(_, application)| *application == &expected_peer)
                .map(|(transport, _)| transport.clone())
                .ok_or(TestHandshakeError::UnknownApplicationIdentity)?;
            self.authenticate().await?;
            let (_, sender, receiver) = test_upgrader(
                self.transport_signer,
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .dial(
                context,
                namespace,
                max_message_size,
                transport_peer.clone(),
                SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
                None,
                stream,
                sink,
            )
            .await?;

            Ok((
                (),
                TestSender { inner: sender },
                TestReceiver { inner: receiver },
            ))
        }

        async fn listen<C, I, O, B, F>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            bouncer: B,
            stream: I,
            sink: O,
        ) -> Result<
            (
                ed25519::PublicKey,
                Self::Suite,
                Self::Suite,
                Self::Sender<I, O>,
                Self::Receiver<I, O>,
            ),
            Self::Error,
        >
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(ed25519::PublicKey) -> F + Send,
            F: Future<Output = Admission<Self::Suite>> + Send,
        {
            assert!(
                max_message_size <= Self::MAX_SIZE,
                "maximum message size exceeds stream limit"
            );
            self.observations.listens.fetch_add(1, Ordering::Relaxed);
            let handshake = self.clone();
            let (transport_peer, _, _, sender, receiver) = test_upgrader(
                self.transport_signer.clone(),
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .listen(
                context,
                namespace,
                max_message_size,
                move |transport_peer| async move {
                    let Some(application_peer) =
                        handshake.transport_to_application.get(&transport_peer)
                    else {
                        return Vec::new().into();
                    };
                    let acceptable = bouncer(application_peer.clone()).await;
                    if acceptable.pairs.is_empty()
                        || handshake
                            .observations
                            .reject_inbound
                            .load(Ordering::Relaxed)
                    {
                        handshake
                            .observations
                            .rejections
                            .fetch_add(1, Ordering::Relaxed);
                        return Vec::new().into();
                    }
                    if handshake.authenticate().await.is_err() {
                        return Vec::new().into();
                    }
                    vec![SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                        sake::X25519,
                        sake::Legacy::V1,
                        cups::Version::V1,
                    )]
                    .into()
                },
                stream,
                sink,
            )
            .await?;

            // Observe every authenticated identity, including sessions p2p discards before delivery.
            let application_peer = self.transport_to_application[&transport_peer].clone();
            self.observations
                .inbound
                .lock()
                .push(application_peer.clone());

            Ok((
                application_peer,
                (),
                (),
                TestSender { inner: sender },
                TestReceiver { inner: receiver },
            ))
        }
    }

    fn handshakes<const MAX_SIZE: u32>() -> (
        TestHandshake<MAX_SIZE>,
        Arc<Observations>,
        TestHandshake<MAX_SIZE>,
        Arc<Observations>,
    ) {
        let mut handshakes = make_handshakes::<MAX_SIZE>(&[(0, 100), (1, 101)]).into_iter();
        let (handshake_0, observations_0) = handshakes.next().unwrap();
        let (handshake_1, observations_1) = handshakes.next().unwrap();
        (handshake_0, observations_0, handshake_1, observations_1)
    }

    fn make_handshakes<const MAX_SIZE: u32>(
        seeds: &[(u64, u64)],
    ) -> Vec<(TestHandshake<MAX_SIZE>, Arc<Observations>)> {
        // Distinct keys reveal when transport identities leak into application routing.
        let keys = seeds
            .iter()
            .map(|(transport, application)| {
                (
                    ed25519::PrivateKey::from_seed(*transport),
                    ed25519::PrivateKey::from_seed(*application).public_key(),
                )
            })
            .collect::<Vec<_>>();
        let transport_to_application: Arc<HashMap<_, _>> = Arc::new(
            keys.iter()
                .map(|(transport, application)| {
                    (Signer::public_key(transport), application.clone())
                })
                .collect(),
        );

        keys.into_iter()
            .map(|(transport_signer, application_key)| {
                let observations = Arc::new(Observations::default());
                (
                    TestHandshake {
                        application_key,
                        transport_signer,
                        transport_to_application: transport_to_application.clone(),
                        observations: observations.clone(),
                    },
                    observations,
                )
            })
            .collect()
    }

    fn config(handshake: TestHandshake, listen: SocketAddr) -> Config<TestHandshake> {
        let mut config = custom_config(handshake, listen, CUSTOM_MAX_MESSAGE_SIZE);

        // Recovery within the test deadline must come from the handshake timeout.
        config.handshake_timeout = NZDuration!(Duration::from_millis(50));
        config.dial_timeout = NZDuration!(Duration::from_secs(20));
        config.peer_connection_cooldown = Duration::from_millis(10);
        config.dial_frequency = NZDuration!(Duration::from_millis(5));
        config.max_concurrent_handshakes = NZU32!(2);
        config
    }

    fn custom_config<const MAX_SIZE: u32>(
        handshake: TestHandshake<MAX_SIZE>,
        listen: SocketAddr,
        max_message_size: u32,
    ) -> Config<TestHandshake<MAX_SIZE>> {
        Config::local(
            handshake,
            b"_COMMONWARE_P2P_CUSTOM_HANDSHAKE_TEST",
            listen,
            NZUsize!(2),
            max_message_size,
            NZUsize!(1_000),
        )
    }

    struct Pair {
        listener_key: ed25519::PublicKey,
        dialer_key: ed25519::PublicKey,
        listener_sender: super::Sender<ed25519::PublicKey, deterministic::Context>,
        listener_receiver: super::Receiver<ed25519::PublicKey>,
        dialer_sender: super::Sender<ed25519::PublicKey, deterministic::Context>,
        dialer_receiver: super::Receiver<ed25519::PublicKey>,
    }

    fn start_pair(
        context: &deterministic::Context,
        base_port: u16,
        listener_handshake: TestHandshake,
        dialer_handshake: TestHandshake,
    ) -> Pair {
        let listener_key = listener_handshake.name();
        let dialer_key = dialer_handshake.name();
        let listener_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
        let dialer_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);
        let (mut listener_network, mut listener_oracle) = Network::new(
            context.child("listener"),
            config(listener_handshake, listener_address),
        );
        let (listener_sender, listener_receiver) =
            listener_network.register(0, Quota::per_second(NZU32!(100)));
        let (mut dialer_network, mut dialer_oracle) = Network::new(
            context.child("dialer"),
            config(dialer_handshake, dialer_address),
        );
        let (dialer_sender, dialer_receiver) =
            dialer_network.register(0, Quota::per_second(NZU32!(100)));

        listener_oracle.track(
            0,
            TrackedPeers::new(
                Map::<_, Address>::try_from([(listener_key.clone(), listener_address.into())])
                    .unwrap(),
                Map::<_, Address>::try_from([(dialer_key.clone(), dialer_address.into())]).unwrap(),
            ),
        );
        dialer_oracle.track(
            0,
            Map::<_, Address>::try_from([
                (listener_key.clone(), listener_address.into()),
                (dialer_key.clone(), dialer_address.into()),
            ])
            .unwrap(),
        );
        listener_network.start();
        dialer_network.start();

        Pair {
            listener_key,
            dialer_key,
            listener_sender,
            listener_receiver,
            dialer_sender,
            dialer_receiver,
        }
    }

    fn repeat_send(
        context: &deterministic::Context,
        mut sender: super::Sender<ed25519::PublicKey, deterministic::Context>,
        recipient: ed25519::PublicKey,
        message: &'static [u8],
    ) {
        context.child("sender").spawn(move |context| async move {
            loop {
                sender.send(
                    Recipients::One(recipient.clone()),
                    IoBuf::from(message),
                    true,
                );
                context.sleep(Duration::from_millis(10)).await;
            }
        });
    }

    async fn wait_for_counter(context: &impl Clock, counter: &AtomicUsize) {
        while counter.load(Ordering::Relaxed) == 0 {
            context.sleep(Duration::from_millis(1)).await;
        }
    }

    #[test_traced]
    fn test_construction_enforces_handshake_message_limit() {
        deterministic::Runner::default().start(|context| async move {
            assert_eq!(max_size::<TestHandshake>(), CUSTOM_MAX_MESSAGE_SIZE);
            let (below, _, boundary, _) = handshakes::<CUSTOM_MAX_FRAME_SIZE>();
            Network::new(
                context.child("below_default_limit"),
                custom_config(
                    below,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_000),
                    CUSTOM_MAX_MESSAGE_SIZE - 1,
                ),
            );
            Network::new(
                context.child("at_default_limit"),
                custom_config(
                    boundary,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_001),
                    CUSTOM_MAX_MESSAGE_SIZE,
                ),
            );

            let (over, _, _, _) = handshakes::<CUSTOM_MAX_FRAME_SIZE>();
            let result = catch_unwind(AssertUnwindSafe(|| {
                Network::new(
                    context.child("over_default_limit"),
                    custom_config(
                        over,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_002),
                        CUSTOM_MAX_MESSAGE_SIZE + 1,
                    ),
                )
            }));
            assert_eq!(
                result.err().unwrap().downcast_ref::<&str>(),
                Some(&"maximum message size exceeds stream limit")
            );

            let (too_small, _, _, _) = handshakes::<{ MAX_PAYLOAD_OVERHEAD - 1 }>();
            let result = catch_unwind(AssertUnwindSafe(|| {
                Network::new(
                    context.child("smaller_than_framing_overhead"),
                    custom_config(
                        too_small,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_003),
                        0,
                    ),
                )
            }));
            assert_eq!(
                result
                    .err()
                    .unwrap()
                    .downcast_ref::<String>()
                    .map(String::as_str),
                Some("stream message limit too small for p2p framing")
            );

            let (zero_boundary, _, zero_over, _) = handshakes::<MAX_PAYLOAD_OVERHEAD>();
            assert_eq!(max_size::<TestHandshake<MAX_PAYLOAD_OVERHEAD>>(), 0);
            Network::new(
                context.child("zero_payload_boundary"),
                custom_config(
                    zero_boundary,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_004),
                    0,
                ),
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                Network::new(
                    context.child("over_zero_payload_boundary"),
                    custom_config(
                        zero_over,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_005),
                        1,
                    ),
                )
            }));
            assert_eq!(
                result.err().unwrap().downcast_ref::<&str>(),
                Some(&"maximum message size exceeds stream limit")
            );
        });
    }

    #[test_traced]
    fn test_custom_handshake_routes_application_identities_bidirectionally() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (handshake_0, observations_0, handshake_1, observations_1) =
                handshakes::<CUSTOM_MAX_FRAME_SIZE>();
            let mut pair = start_pair(&context, 5_100, handshake_0, handshake_1);

            repeat_send(
                &context,
                pair.dialer_sender,
                pair.listener_key.clone(),
                b"from dialer",
            );
            let (peer, message) = pair.listener_receiver.recv().await.unwrap();
            assert_eq!(peer, pair.dialer_key);
            assert_eq!(message.as_ref(), b"from dialer");

            repeat_send(
                &context,
                pair.listener_sender,
                pair.dialer_key.clone(),
                b"from listener",
            );
            let (peer, message) = pair.dialer_receiver.recv().await.unwrap();
            assert_eq!(peer, pair.listener_key);
            assert_eq!(message.as_ref(), b"from listener");

            let dials = observations_1.dials.lock();
            assert!(!dials.is_empty());
            assert!(dials.iter().all(|peer| peer == &pair.listener_key));
            let inbound = observations_0.inbound.lock();
            assert!(!inbound.is_empty());
            assert!(inbound.iter().all(|peer| peer == &pair.dialer_key));
        });
    }

    fn tracked_peers(
        local: (ed25519::PublicKey, SocketAddr),
        peers: impl IntoIterator<Item = (ed25519::PublicKey, SocketAddr)>,
        dial_peers: bool,
    ) -> TrackedPeers<Map<ed25519::PublicKey, Address>> {
        let peers = peers
            .into_iter()
            .map(|(key, address)| (key, address.into()))
            .collect::<Vec<_>>();
        let mut primary = vec![(local.0, local.1.into())];
        let secondary = if dial_peers {
            primary.extend(peers);
            Vec::new()
        } else {
            peers
        };
        TrackedPeers::new(
            Map::try_from(primary).unwrap(),
            Map::try_from(secondary).unwrap(),
        )
    }

    async fn assert_pending_authentication_does_not_block_peer(
        context: deterministic::Context,
        central_dials: bool,
    ) {
        const HANDSHAKE_TIMEOUT: NonZeroDuration = NZDuration!(Duration::from_secs(5));

        let mut handshakes =
            make_handshakes::<CUSTOM_MAX_FRAME_SIZE>(&[(10, 110), (11, 111), (12, 112)])
                .into_iter();
        let (central_handshake, central_observations) = handshakes.next().unwrap();
        let (blocked_handshake, blocked_observations) = handshakes.next().unwrap();
        let (healthy_handshake, healthy_observations) = handshakes.next().unwrap();
        central_observations
            .stall_next
            .store(true, Ordering::Relaxed);

        let central_key = central_handshake.name();
        let blocked_key = blocked_handshake.name();
        let healthy_key = healthy_handshake.name();
        let central_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_300);
        let blocked_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_301);
        let healthy_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_302);

        let mut central_config = config(central_handshake, central_address);
        central_config.handshake_timeout = HANDSHAKE_TIMEOUT;
        central_config.max_peers_per_set = NZUsize!(3);
        let (mut central_network, mut central_oracle) =
            Network::new(context.child("central"), central_config);
        let (central_sender, central_receiver) =
            central_network.register(0, Quota::per_second(NZU32!(100)));
        central_oracle.track(
            0,
            tracked_peers(
                (central_key.clone(), central_address),
                [
                    (blocked_key.clone(), blocked_address),
                    (healthy_key.clone(), healthy_address),
                ],
                central_dials,
            ),
        );

        let mut blocked_config = config(blocked_handshake, blocked_address);
        blocked_config.handshake_timeout = HANDSHAKE_TIMEOUT;
        let (mut blocked_network, mut blocked_oracle) =
            Network::new(context.child("blocked"), blocked_config);
        blocked_network.register(0, Quota::per_second(NZU32!(100)));
        blocked_oracle.track(
            0,
            tracked_peers(
                (blocked_key.clone(), blocked_address),
                [(central_key.clone(), central_address)],
                !central_dials,
            ),
        );

        let stalled_at = context.current();
        central_network.start();
        blocked_network.start();
        wait_for_counter(&context, &central_observations.pending).await;
        let blocked_listener = if central_dials {
            &blocked_observations.listens
        } else {
            &central_observations.listens
        };
        wait_for_counter(&context, blocked_listener).await;

        let mut healthy_config = config(healthy_handshake, healthy_address);
        healthy_config.handshake_timeout = HANDSHAKE_TIMEOUT;
        let (mut healthy_network, mut healthy_oracle) =
            Network::new(context.child("healthy"), healthy_config);
        let (healthy_sender, healthy_receiver) =
            healthy_network.register(0, Quota::per_second(NZU32!(100)));
        healthy_oracle.track(
            0,
            tracked_peers(
                (healthy_key.clone(), healthy_address),
                [(central_key.clone(), central_address)],
                !central_dials,
            ),
        );
        healthy_network.start();

        let (sender, mut receiver, recipient, expected_peer) = if central_dials {
            (
                central_sender,
                healthy_receiver,
                healthy_key.clone(),
                central_key.clone(),
            )
        } else {
            (
                healthy_sender,
                central_receiver,
                central_key.clone(),
                healthy_key.clone(),
            )
        };
        repeat_send(&context, sender, recipient, b"healthy peer progressed");
        let (peer, message) = receiver.recv().await.unwrap();
        assert_eq!(peer, expected_peer);
        assert_eq!(message.as_ref(), b"healthy peer progressed");
        assert!(context.current().duration_since(stalled_at).unwrap() < HANDSHAKE_TIMEOUT.get());
        assert_eq!(central_observations.pending.load(Ordering::Relaxed), 1);

        if central_dials {
            let dials = central_observations.dials.lock();
            assert!(dials.contains(&blocked_key));
            assert!(dials.contains(&healthy_key));
            assert!(healthy_observations.listens.load(Ordering::Relaxed) > 0);
        } else {
            assert!(central_observations.dials.lock().is_empty());
            assert!(central_observations.listens.load(Ordering::Relaxed) >= 2);
            assert!(blocked_observations.dials.lock().contains(&central_key));
            assert!(healthy_observations.dials.lock().contains(&central_key));
        }
    }

    #[test_traced]
    fn test_pending_authentication_does_not_block_another_peer() {
        for central_dials in [true, false] {
            deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
                assert_pending_authentication_does_not_block_peer(context, central_dials).await;
            });
        }
    }

    #[test_traced]
    fn test_custom_handshake_failures_release_for_retry() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (handshake_0, observations_0, handshake_1, observations_1) =
                handshakes::<CUSTOM_MAX_FRAME_SIZE>();
            observations_0.reject_inbound.store(true, Ordering::Relaxed);
            let mut pair = start_pair(&context, 5_200, handshake_0, handshake_1);

            wait_for_counter(&context, &observations_0.rejections).await;
            assert!(observations_0.inbound.lock().is_empty());
            observations_1.fail.store(true, Ordering::Relaxed);
            observations_0
                .reject_inbound
                .store(false, Ordering::Relaxed);
            wait_for_counter(&context, &observations_1.failures).await;

            let stalled_at = context.current();
            observations_1.stall_next.store(true, Ordering::Relaxed);
            observations_1.fail.store(false, Ordering::Relaxed);
            wait_for_counter(&context, &observations_1.pending).await;

            repeat_send(
                &context,
                pair.dialer_sender,
                pair.listener_key.clone(),
                b"accepted",
            );
            let (peer, message) = pair.listener_receiver.recv().await.unwrap();
            assert_eq!(peer, pair.dialer_key);
            assert_eq!(message.as_ref(), b"accepted");
            assert!(
                context.current().duration_since(stalled_at).unwrap() >= Duration::from_millis(50)
            );
        });
    }

    /// Runs real authenticated lookup peers on distinct deterministic hosts (same port, unique
    /// IPs) over the runtime's simulated network with link latency, bandwidth limits, partitions,
    /// and isolated per-host metrics.
    #[test_traced]
    fn test_multihead_simulated_network() {
        deterministic::Runner::timed(Duration::from_secs(60)).orchestrate(|world| async move {
            let ips = [
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            ];
            let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 8080)).collect();
            let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();

            // Configure full-mesh links with 20ms latency and a 100 KB/s cap on host 0.
            let oracle = world.network();
            let link = deterministic::network::Link::new(Duration::from_millis(20));
            for &from in &ips {
                for &to in &ips {
                    if from != to {
                        oracle.add_link(from, to, link).unwrap();
                    }
                }
            }
            oracle.limit_bandwidth(ips[0], Some(100_000), Some(100_000));

            // Start three lookup peers bound to the same port on distinct host IPs.
            let signers: Vec<_> = (0..3)
                .map(|i| ed25519::PrivateKey::from_seed(100 + i))
                .collect();
            let pks: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
            let peer_map = Map::from_iter_dedup(
                pks.iter()
                    .cloned()
                    .zip(addrs.iter().copied().map(Address::Symmetric)),
            );

            let mut senders = Vec::new();
            let mut receivers = Vec::new();
            for (i, (host, signer)) in hosts.iter().zip(signers.iter()).enumerate() {
                let config = Config::test(signer.clone(), addrs[i], MAX_MESSAGE_SIZE);
                let (mut network, mut peer_oracle) = Network::new(host.context(), config);
                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                peer_oracle.track(0, keyed_peers(peer_map.clone()));
                network.start();
                senders.push(sender);
                receivers.push(receiver);
            }

            // Wait for host 0 and host 1 to establish an authenticated connection.
            let mut s0 = senders.remove(0);
            let mut r1 = receivers.remove(1);
            loop {
                let _ = s0.send(Recipients::One(pks[1].clone()), b"warmup".as_slice(), false);
                select! {
                    msg = r1.recv() => {
                        let (from, payload) = msg.unwrap();
                        assert_eq!(from, pks[0]);
                        assert_eq!(payload.as_ref(), b"warmup");
                        break;
                    },
                    _ = world.sleep(Duration::from_millis(25)) => {},
                }
            }

            // Drain any duplicate warmup frames that were already in flight.
            loop {
                select! {
                    msg = r1.recv() => {
                        let (from, payload) = msg.unwrap();
                        assert_eq!(from, pks[0]);
                        assert_eq!(payload.as_ref(), b"warmup");
                    },
                    _ = world.sleep(Duration::from_millis(50)) => break,
                }
            }

            // Measure one-way delivery latency and bandwidth pacing (16 KB @ 100 KB/s >= 160ms + 20ms).
            let payload = vec![7u8; 16_000];
            let sent_at = world.current();
            let sent = s0.send(Recipients::One(pks[1].clone()), payload.clone(), false);
            assert_eq!(sent, vec![pks[1].clone()]);
            let (from, msg) = r1.recv().await.unwrap();
            assert_eq!(from, pks[0]);
            assert_eq!(msg.as_ref(), payload.as_slice());
            let elapsed = world.current().duration_since(sent_at).unwrap();
            assert!(
                elapsed >= Duration::from_millis(180),
                "expected at least 180ms (160ms tx + 20ms latency), got {elapsed:?}"
            );

            // Partition host 0 and host 1, verify traffic drops, then heal and verify recovery.
            oracle.partition(ips[0], ips[1]);
            world.sleep(Duration::from_millis(50)).await;
            let _ = s0.send(
                Recipients::One(pks[1].clone()),
                b"during-partition".as_slice(),
                false,
            );
            select! {
                msg = r1.recv() => panic!("unexpected message during partition: {msg:?}"),
                _ = world.sleep(Duration::from_millis(200)) => {},
            }

            oracle.heal(ips[0], ips[1]);
            loop {
                let _ = s0.send(Recipients::One(pks[1].clone()), b"healed".as_slice(), false);
                select! {
                    msg = r1.recv() => {
                        let (from, payload) = msg.unwrap();
                        assert_eq!(from, pks[0]);
                        assert_eq!(payload.as_ref(), b"healed");
                        break;
                    },
                    _ = world.sleep(Duration::from_millis(100)) => {},
                }
            }

            // Check socket activity and per-host visibility on the connected mesh.
            assert_mesh_metrics(&hosts[..2], &pks[..2]);
        });
    }

    /// Runs a multi-headed lookup mesh through shaky links (asymmetric failures, blackholes,
    /// partitions, offline flaps, latency/jitter spikes, tight bandwidth caps) and live host
    /// crashes/restarts, verifying full-mesh recovery and deterministic execution.
    #[test_traced]
    fn test_multihead_chaos_shaky_network_and_crash_recovery() {
        const N: usize = 5;
        const CH: u64 = 0;
        const PROBE_TAG: u8 = 0xEE;

        let run_chaos = |seed: u64| {
            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(180)));
            deterministic::Runner::new(cfg).orchestrate(|mut world| async move {
                let ips: Vec<IpAddr> = (1..=N)
                    .map(|i| IpAddr::V4(Ipv4Addr::new(10, 1, 0, i as u8)))
                    .collect();
                let addrs: Vec<SocketAddr> =
                    ips.iter().map(|&ip| SocketAddr::new(ip, 8080)).collect();
                let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
                let signers: Vec<_> = (0..N)
                    .map(|i| ed25519::PrivateKey::from_seed(1_000 + seed * 16 + i as u64))
                    .collect();
                let pks: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
                let full_map = Map::from_iter_dedup(
                    pks.iter()
                        .cloned()
                        .zip(addrs.iter().copied().map(Address::Symmetric)),
                );

                // Configure realistic jittery full-mesh links with asymmetric bandwidth caps.
                let net = world.network();
                net.set_default_link(None);
                let base_link =
                    NetLink::new(Duration::from_millis(25)).with_jitter(Duration::from_millis(15));
                for &from in &ips {
                    for &to in &ips {
                        if from != to {
                            net.add_link(from, to, base_link).unwrap();
                        }
                    }
                }
                for (i, &ip) in ips.iter().enumerate() {
                    let cap = 32_000 + (i * 16_000);
                    net.limit_bandwidth(ip, Some(cap), Some(cap));
                }

                let start_node =
                    |host_ctx: deterministic::Context,
                     i: usize,
                     set_idx: u64,
                     peers: Map<ed25519::PublicKey, Address>| {
                        let mut cfg = Config::test(signers[i].clone(), addrs[i], MAX_MESSAGE_SIZE);
                        cfg.handshake_timeout = NZDuration!(Duration::from_secs(1));
                        cfg.dial_timeout = NZDuration!(Duration::from_secs(2));
                        cfg.peer_connection_cooldown = Duration::from_millis(100);
                        cfg.ping_frequency = NZDuration!(Duration::from_millis(500));
                        cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                        let (mut network, mut oracle) =
                            Network::new(host_ctx.child("network"), cfg);
                        let (sender, receiver) =
                            network.register(CH, Quota::per_second(NZU32!(200)));
                        oracle.track(set_idx, keyed_peers(peers));
                        network.start();
                        (oracle, sender, receiver)
                    };

                let mut oracles = Vec::new();
                let mut senders = Vec::new();
                let mut receivers = Vec::new();
                for (i, host) in hosts.iter().enumerate() {
                    let (o, s, r) = start_node(host.context(), i, 0, full_map.clone());
                    oracles.push(o);
                    senders.push(s);
                    receivers.push(r);
                }

                // Shared state tracking which probes each host received, asserting payload integrity.
                let seen_probes: Vec<Arc<Mutex<HashSet<usize>>>> = (0..N)
                    .map(|_| Arc::new(Mutex::new(HashSet::new())))
                    .collect();
                let spawn_reader =
                    |host_ctx: deterministic::Context,
                     mut rx: super::Receiver<ed25519::PublicKey>,
                     pks: Vec<ed25519::PublicKey>,
                     probes: Arc<Mutex<HashSet<usize>>>| {
                        host_ctx.child("reader").spawn(move |_| async move {
                            while let Ok((from, payload)) = rx.recv().await {
                                let idx = pks
                                    .iter()
                                    .position(|pk| pk == &from)
                                    .expect("unexpected unknown sender");
                                let bytes = payload.as_ref();
                                assert!(bytes.len() >= 2, "corrupt short payload");
                                assert_eq!(bytes[1] as usize, idx, "sender/payload mismatch");
                                if bytes[0] == PROBE_TAG {
                                    probes.lock().insert(idx);
                                }
                            }
                        });
                    };
                for i in 0..N {
                    let rx = receivers.remove(0);
                    spawn_reader(hosts[i].context(), rx, pks.clone(), seen_probes[i].clone());
                }

                // Change links and peer sets while hosts crash and recover.
                let mut set_idx = 0u64;
                let mut active_partitions: Vec<(usize, usize)> = Vec::new();
                let mut offline_hosts: Vec<usize> = Vec::new();
                for round in 0..16u64 {
                    // Send mixed small + multi-KB frames across all hosts.
                    for (i, sender) in senders.iter_mut().enumerate() {
                        let mut small = vec![0x01, i as u8, round as u8];
                        small.extend_from_slice(&[i as u8; 32]);
                        let _ = sender.send(Recipients::All, small, round % 2 == 0);
                        let mut bulk = vec![0x02, i as u8, round as u8];
                        bulk.resize(4_096, (round as u8) ^ (i as u8));
                        let _ = sender.send(Recipients::All, bulk, false);
                    }

                    let a = (world.next_u32() as usize) % N;
                    let b = (a + 1 + ((world.next_u32() as usize) % (N - 1))) % N;
                    match world.next_u32() % 7 {
                        0 => {
                            // Asymmetric link failure (a -> b fails while b -> a still delivers).
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::ZERO.with_behavior(NetBehavior::Fail),
                            );
                        }
                        1 => {
                            // Transient blackhole on a -> b.
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::ZERO.with_behavior(NetBehavior::Blackhole),
                            );
                        }
                        2 => {
                            // Bidirectional partition.
                            net.partition(ips[a], ips[b]);
                            active_partitions.push((a, b));
                        }
                        3 => {
                            // Flip a host offline temporarily.
                            net.set_online(ips[a], false);
                            offline_hosts.push(a);
                        }
                        4 => {
                            // Extreme latency/jitter spike + bandwidth starvation.
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::new(Duration::from_millis(250))
                                    .with_jitter(Duration::from_millis(120)),
                            );
                            net.limit_bandwidth(ips[a], Some(2_048), Some(2_048));
                        }
                        5 => {
                            // Heal partitions, bring hosts online and omit one peer from the next set.
                            for (x, y) in active_partitions.drain(..) {
                                net.heal(ips[x], ips[y]);
                            }
                            for h in offline_hosts.drain(..) {
                                net.set_online(ips[h], true);
                            }
                            set_idx += 1;
                            let drop_idx = (round as usize) % N;
                            let subset = Map::from_iter_dedup(
                                pks.iter()
                                    .enumerate()
                                    .filter(|(j, _)| *j != drop_idx)
                                    .map(|(j, pk)| (pk.clone(), Address::Symmetric(addrs[j]))),
                            );
                            for oracle in &mut oracles {
                                oracle.track(set_idx, keyed_peers(subset.clone()));
                            }
                        }
                        _ => {
                            // Restore a previously degraded link back to Deliver.
                            let _ = net.update_link(ips[a], ips[b], base_link);
                            net.limit_bandwidth(ips[a], Some(64_000), Some(64_000));
                        }
                    }

                    // Crash and restart rotating hosts mid-chaos.
                    if round == 6 || round == 11 {
                        let victim = if round == 6 { 3 } else { 4 };
                        hosts[victim].crash();
                        world.sleep(Duration::from_millis(150)).await;
                        let restarted_ctx = hosts[victim].restart();
                        set_idx += 1;
                        let (o, s, r) =
                            start_node(restarted_ctx, victim, set_idx, full_map.clone());
                        oracles[victim] = o;
                        senders[victim] = s;
                        spawn_reader(
                            hosts[victim].context(),
                            r,
                            pks.clone(),
                            seen_probes[victim].clone(),
                        );
                        for (j, oracle) in oracles.iter_mut().enumerate() {
                            if j != victim {
                                oracle.track(set_idx, keyed_peers(full_map.clone()));
                            }
                        }
                    }

                    world.sleep(Duration::from_millis(250)).await;
                }

                // Heal the entire network and track the final full peer set on all hosts.
                for (x, y) in active_partitions.drain(..) {
                    net.heal(ips[x], ips[y]);
                }
                for h in offline_hosts.drain(..) {
                    net.set_online(ips[h], true);
                }
                for &from in &ips {
                    net.limit_bandwidth(from, Some(128_000), Some(128_000));
                    for &to in &ips {
                        if from != to {
                            net.update_link(from, to, base_link).unwrap();
                        }
                    }
                }
                set_idx += 1;
                for oracle in &mut oracles {
                    oracle.track(set_idx, keyed_peers(full_map.clone()));
                }

                // Require a fresh probe in each direction between every pair of honest peers.
                assert_mesh(
                    &world,
                    &mut senders,
                    &seen_probes,
                    (PROBE_TAG, Recipients::All),
                    Duration::from_millis(200),
                    Duration::from_secs(30),
                    &format!("lookup chaos (seed {seed})"),
                )
                .await;

                world.auditor().state()
            })
        };

        let digest_1 = run_chaos(1);
        assert_eq!(digest_1, run_chaos(1), "chaos run must be deterministic");
        let _ = run_chaos(2);
        let _ = run_chaos(3);
    }

    /// Exercise four honest hosts under incomplete handshakes, malformed length prefixes,
    /// empty claims, authenticated invalid payloads, ping floods and repeated reconnects.
    /// A slow reader keeps its connection open under a tight ingress cap.
    #[test_traced]
    fn test_multihead_byzantine_adversaries_and_slow_peers() {
        const HONEST: usize = 4;
        const CH: u64 = 0;
        const DURING: u8 = 0xDA;
        const AFTER: u8 = 0xDD;

        let cfg = deterministic::Config::default()
            .with_seed(77)
            .with_timeout(Some(Duration::from_secs(120)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let honest_ips: Vec<IpAddr> = (1..=HONEST)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 2, 0, i as u8)))
                .collect();
            let honest_addrs: Vec<SocketAddr> = honest_ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, 8080))
                .collect();
            let honest_hosts: Vec<_> = honest_ips.iter().map(|&ip| world.host(ip)).collect();

            // Use a distinct source IP for each adversary.
            let slowloris_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 10)));
            let garbage_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 11)));
            let byz_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 12));
            let slow_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 13));
            let byz_host = world.host(byz_ip);
            let slow_host = world.host(slow_ip);

            let net = world.network();
            let base_link =
                NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10));
            net.set_default_link(Some(base_link));

            // Choke the slow-reader's ingress to maximize outbound backpressure on honest senders.
            net.limit_bandwidth(slow_ip, Some(2_048), Some(2_048));

            let honest_signers: Vec<_> = (0..HONEST)
                .map(|i| ed25519::PrivateKey::from_seed(2_000 + i as u64))
                .collect();
            let byz_signer = ed25519::PrivateKey::from_seed(2_099);
            let slow_signer = ed25519::PrivateKey::from_seed(2_098);
            let honest_pks: Vec<_> = honest_signers.iter().map(|s| s.public_key()).collect();
            let byz_pk = byz_signer.public_key();
            let slow_pk = slow_signer.public_key();

            let mut entries: Vec<(ed25519::PublicKey, Address)> = honest_pks
                .iter()
                .cloned()
                .zip(honest_addrs.iter().copied().map(Address::Symmetric))
                .collect();
            entries.push((
                byz_pk.clone(),
                Address::Symmetric(SocketAddr::new(byz_ip, 8080)),
            ));

            // Keep honest dialers from reserving the slow reader's slot during
            // its single inbound handshake with each host.
            let inbound_only = Map::from_iter_dedup([(
                slow_pk.clone(),
                Address::Symmetric(SocketAddr::new(slow_ip, 8080)),
            )]);
            let peers = TrackedPeers::new(Map::from_iter_dedup(entries), inbound_only);

            let mut oracles = Vec::new();
            let mut senders = Vec::new();
            let during: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
            let after: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
            let byz_msgs_before_block = Arc::new(AtomicUsize::new(0));
            let byz_msgs_after_block = Arc::new(AtomicUsize::new(0));

            let byz_blocked = Arc::new(AtomicBool::new(false));

            for i in 0..HONEST {
                let mut cfg =
                    Config::test(honest_signers[i].clone(), honest_addrs[i], MAX_MESSAGE_SIZE);

                // Admit unauthenticated Slowloris and garbage hosts past the IP check so they
                // exercise the handshake parser and timeout paths. IP filtering is
                // exercised in test_multihead_byzantine_protocol_edge_cases.
                cfg.bypass_ip_check = true;
                cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
                cfg.dial_timeout = NZDuration!(Duration::from_secs(1));
                cfg.peer_connection_cooldown = Duration::from_millis(100);
                cfg.max_concurrent_handshakes = NZU32!(16);
                cfg.ping_frequency = NZDuration!(Duration::from_millis(500));
                cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                let host_ctx = honest_hosts[i].context();
                let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
                let (sender, mut receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
                oracle.track(0, keyed_peers(peers.clone()));
                network.start();
                oracles.push(oracle);
                senders.push(sender);

                let honest_pks_c = honest_pks.clone();
                let byz_pk_c = byz_pk.clone();
                let slow_pk_c = slow_pk.clone();
                let during = during[i].clone();
                let after = after[i].clone();
                let blocked_flag = byz_blocked.clone();
                let before_hits = byz_msgs_before_block.clone();
                let blocked_hits = byz_msgs_after_block.clone();
                host_ctx.child("reader").spawn(move |_| async move {
                    while let Ok((from, payload)) = receiver.recv().await {
                        if from == byz_pk_c {
                            if blocked_flag.load(Ordering::SeqCst) {
                                blocked_hits.fetch_add(1, Ordering::SeqCst);
                            } else {
                                before_hits.fetch_add(1, Ordering::SeqCst);
                            }
                            continue;
                        }
                        if from == slow_pk_c {
                            continue;
                        }
                        let idx = honest_pks_c
                            .iter()
                            .position(|pk| pk == &from)
                            .expect("untracked attacker delivered an application message");
                        let bytes = payload.as_ref();
                        assert!(bytes.len() >= 2 && bytes[1] as usize == idx);
                        match bytes[0] {
                            DURING => {
                                during.lock().insert(idx);
                            }
                            AFTER => {
                                after.lock().insert(idx);
                            }
                            _ => {}
                        }
                    }
                });
            }

            // Keep incomplete handshakes open while other clients send malformed frames.
            let attacks = Attacks::default();
            let sl_handle = slow_handshakes(&slowloris_host, honest_addrs.clone(), &attacks);

            // Mix malformed length prefixes with arbitrary wire data.
            let gb_targets = honest_addrs.clone();
            let gb_rounds = attacks.rounds(12);
            let gb_handle = garbage_host
                .context()
                .child("garbage")
                .spawn(move |ctx| async move {
                    for round in gb_rounds {
                        for &target in &gb_targets {
                            if let Ok((mut sink, _stream)) = ctx.dial(target).await {
                                let payload: Vec<u8> = match round % 3 {
                                    0 => vec![0xFF, 0xFF, 0xFF, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF],
                                    1 => vec![0x00, 0x00, 0x00, 0x40, 0x01, 0x02],
                                    _ => vec![0xAA; 64],
                                };
                                let _ = sink.send(IoBuf::from(payload)).await;
                            }
                        }
                        ctx.sleep(Duration::from_millis(120)).await;
                    }
                });

            // Alternate malformed frames with control floods on authenticated connections.
            let byz_targets = honest_addrs.clone();
            let byz_pks = honest_pks.clone();
            let byz_rounds = attacks.rounds(8);
            let byz_handle = byz_host
                .context()
                .child("byzantine")
                .spawn(move |ctx| async move {
                    for round in byz_rounds {
                        // Keep each receive half alive until replies to this round can arrive.
                        let mut readers = Vec::new();
                        for (i, &target) in byz_targets.iter().enumerate() {
                            let Some((mut tx, rx)) = dial_as(
                                ctx.child("dial"),
                                byz_signer.clone(),
                                target,
                                byz_pks[i].clone(),
                                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                            )
                            .await
                            else {
                                continue;
                            };
                            readers.push(rx);

                            match (round + i) % 5 {
                                0 => {
                                    // Invalid Message discriminant (forces DecodeFailed disconnect).
                                    let _ = tx.send(IoBuf::from(vec![0xFF, 0x01, 0x02])).await;
                                }
                                1 => {
                                    // Ping flood well above ping_frequency / 2.
                                    for _ in 0..10 {
                                        let _ = tx.send(types::Message::Ping.encode()).await;
                                    }
                                }
                                2 => {
                                    // Data on unregistered channel 999.
                                    let bad_ch = types::Message::Data(Data {
                                        channel: 999,
                                        message: IoBuf::from(b"bad-channel".as_slice()),
                                    });
                                    let _ = tx.send(bad_ch.encode()).await;
                                }
                                3 => {
                                    // Valid application frame on registered channel CH.
                                    let good_ch = types::Message::Data(Data {
                                        channel: CH,
                                        message: IoBuf::from(b"from-byz".as_slice()),
                                    });
                                    let _ = tx.send(good_ch.encode()).await;
                                }
                                _ => {
                                    // Close both halves immediately.
                                    drop((tx, readers.pop()));
                                }
                            }
                        }
                        ctx.sleep(Duration::from_millis(250)).await;
                    }
                });

            // Stop reading after authentication to fill the send windows.
            let slow_targets = honest_addrs.clone();
            let slow_pks = honest_pks.clone();
            let _slow_handle =
                slow_host
                    .context()
                    .child("slow_reader")
                    .spawn(move |ctx| async move {
                        let mut parked = Vec::new();
                        for (i, &target) in slow_targets.iter().enumerate() {
                            if let Some((tx, rx)) = dial_as(
                                ctx.child("dial"),
                                slow_signer.clone(),
                                target,
                                slow_pks[i].clone(),
                                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                            )
                            .await
                            {
                                parked.push((tx, rx));
                            }
                        }
                        pending::<()>().await;
                    });

            // Fill the slow reader's pipe while the other attacks run.
            for round in 0..12u8 {
                for (i, sender) in senders.iter_mut().enumerate() {
                    let mut bulk = vec![0x01, i as u8, round];
                    bulk.resize(8_192, round ^ (i as u8));
                    let _ = sender.send(Recipients::All, bulk, false);
                }

                if round == 4 {
                    // Require fresh delivery in every honest direction while all attackers run.
                    assert_mesh(
                        &world,
                        &mut senders,
                        &during,
                        (DURING, Recipients::Some(honest_pks.clone())),
                        Duration::from_millis(200),
                        Duration::from_secs(10),
                        "lookup under attack",
                    )
                    .await;

                    // Block the Byzantine peer on all honest hosts mid-attack, barrier on each
                    // tracker's FIFO mailbox, and wait past link latency for any pre-block
                    // in-flight frame to settle before arming the post-block assertion.
                    for oracle in &mut oracles {
                        crate::block_peer(oracle, byz_pk.clone());
                        let _ = oracle.peer_set(0).await;
                    }
                    world.sleep(Duration::from_millis(200)).await;
                    byz_blocked.store(true, Ordering::SeqCst);
                }
                world.sleep(Duration::from_millis(250)).await;
            }

            // A delayed probe from the attack cannot satisfy the recovery round.
            attacks.finish_probes();
            sl_handle.await.unwrap();
            gb_handle.await.unwrap();
            byz_handle.await.unwrap();
            assert_attacks(&honest_hosts, &byz_pk, "ping", &slow_pk);

            // Each honest peer must hear a fresh probe from every other honest peer.
            assert_mesh(
                &world,
                &mut senders,
                &after,
                (AFTER, Recipients::Some(honest_pks)),
                Duration::from_millis(200),
                Duration::from_secs(20),
                "lookup after attacks",
            )
            .await;
            assert!(
                byz_msgs_before_block.load(Ordering::SeqCst) > 0,
                "Byzantine peer never delivered a pre-block message"
            );
            assert_eq!(
                byz_msgs_after_block.load(Ordering::SeqCst),
                0,
                "blocked Byzantine peer delivered messages after block()"
            );
        });
    }

    /// Blocking a slow reader interrupts a pending write and releases its reservation.
    /// The old connection must stop delivering application frames by the time it is released.
    #[test_traced]
    fn test_multihead_block_kills_stalled_slow_reader() {
        let cfg = deterministic::Config::default()
            .with_seed(101)
            .with_timeout(Some(Duration::from_secs(30)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2));
            let addr_a = SocketAddr::new(ip_a, 8080);
            let addr_b = SocketAddr::new(ip_b, 8080);
            let host_a = world.host(ip_a);
            let host_b = world.host(ip_b);
            let net = world.network();

            let signer_a = ed25519::PrivateKey::from_seed(5001);
            let signer_b = ed25519::PrivateKey::from_seed(5002);
            let pk_a = signer_a.public_key();
            let pk_b = signer_b.public_key();

            let peer_map = Map::from_iter_dedup([
                (pk_a.clone(), Address::Symmetric(addr_a)),
                (pk_b.clone(), Address::Symmetric(addr_b)),
            ]);

            // Bind B synchronously before starting A so A dials B with zero readiness sleeps.
            let ctx_b = host_b.context();
            let mut listener_b = ctx_b.bind(addr_b).await.unwrap();

            let (armed_tx, armed_rx) = oneshot::channel();
            let (blocked_tx, blocked_rx) = oneshot::channel();
            let (closed_tx, closed_rx) = oneshot::channel::<()>();

            let pk_a_c = pk_a.clone();
            let _peer_b = ctx_b.child("slow_reader_b").spawn(move |ctx| async move {
                // Accept the initial connection before exchanging application frames.
                let (peer, mut tx_b, mut rx_b) = listen_as(
                    ctx.child("upgrade_1"),
                    &mut listener_b,
                    signer_b.clone(),
                    MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                )
                .await;
                assert_eq!(peer, pk_a_c);

                // Prove B->A and A->B are live, then stop reading rx_b completely.
                let hello = types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"before-block".as_slice()),
                });
                tx_b.send(hello.encode()).await.unwrap();
                let _ = rx_b.recv().await.unwrap();
                let _ = armed_tx.send(tx_b);

                // Wait for the controller to observe the old connection's release.
                let tx_b = blocked_rx.await.unwrap();
                let after = types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"after-block".as_slice()),
                });
                probe_closed(tx_b, rx_b, after, closed_tx).await;

                // After block_duration expires, A must be able to dial B again (proving the
                // reservation held by the killed peer task was released).
                let (peer, mut tx_b2, _rx_b2) = listen_as(
                    ctx.child("upgrade_2"),
                    &mut listener_b,
                    signer_b,
                    MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                )
                .await;
                assert_eq!(peer, pk_a_c);
                let after_unblock = types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"after-unblock".as_slice()),
                });
                tx_b2.send(after_unblock.encode()).await.unwrap();
                pending::<()>().await;
            });

            let mut cfg_a = Config::test(signer_a, addr_a, MAX_MESSAGE_SIZE);
            let block_duration = Duration::from_millis(500);
            cfg_a.block_duration = block_duration;
            cfg_a.peer_connection_cooldown = Duration::from_millis(50);
            cfg_a.dial_frequency = NZDuration!(Duration::from_millis(50));
            let (mut net_a, mut oracle_a) = Network::new(host_a.context().child("network"), cfg_a);
            let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(100)));
            oracle_a.track(0, keyed_peers(peer_map));
            net_a.start();

            // Confirm that both directions carry application data.
            let (from, payload) = receiver_a.recv().await.unwrap();
            assert_eq!(from, pk_b);
            assert_eq!(payload.as_ref(), b"before-block");
            let sent = sender_a.send(Recipients::One(pk_b.clone()), b"arm".as_slice(), true);
            assert_eq!(sent, vec![pk_b.clone()]);
            let mut tx_b = armed_rx.await.unwrap();

            // Hold one authenticated frame across the unread socket window.
            stall_writer(
                &net,
                &host_a,
                &mut sender_a,
                &pk_b,
                vec![0xAB; 96 * 1024],
                1,
            )
            .await;

            // The connection must still carry a fresh B-to-A frame after the window fills.
            confirm_live_peer(&mut tx_b, &mut receiver_a, &pk_b).await;

            // Subscribe after the block so the first snapshot confirms the tracker applied it.
            let block_time = world.current();
            crate::block_peer(&mut oracle_a, pk_b.clone());
            let mut blocked = oracle_a.blocked();
            assert!(blocked.recv().await.unwrap().position(&pk_b).is_some());

            // Check the old socket within the same 50 ms budget as the release.
            wait_for_release(&host_a, &pk_b, block_time).await;
            let _ = blocked_tx.send(tx_b);
            assert_closed_without_peer_payload(
                &world,
                &mut receiver_a,
                &pk_b,
                closed_rx,
                block_time,
                "lookup blocked slow-reader",
            )
            .await;

            // A can dial B again when the block expires.
            let (from, payload) = receiver_a.recv().await.unwrap();
            assert_eq!(from, pk_b);
            assert_eq!(payload.as_ref(), b"after-unblock");
            assert!(world.current() >= block_time + block_duration);
        });
    }

    /// Checks inbound admission, malformed frames, handshake timeouts and eviction of a
    /// stalled peer while the honest peers continue to exchange application messages.
    #[test_traced]
    fn test_multihead_byzantine_protocol_edge_cases() {
        const LIMIT: u32 = 1_024;

        let cfg = deterministic::Config::default()
            .with_seed(202)
            .with_timeout(Some(Duration::from_secs(60)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
            let ip_byz = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 10));
            let ip_spoof = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 11));
            let ip_sec = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 12));
            let addr_a = SocketAddr::new(ip_a, 8080);
            let addr_b = SocketAddr::new(ip_b, 8080);
            let addr_byz = SocketAddr::new(ip_byz, 8080);
            let addr_sec = SocketAddr::new(ip_sec, 8080);

            let host_a = world.host(ip_a);
            let host_b = world.host(ip_b);
            let host_byz = world.host(ip_byz);
            let host_spoof = world.host(ip_spoof);
            let host_sec = world.host(ip_sec);
            let net = world.network();

            let signer_a = ed25519::PrivateKey::from_seed(8001);
            let signer_b = ed25519::PrivateKey::from_seed(8002);
            let signer_byz = ed25519::PrivateKey::from_seed(8003);
            let signer_sec = ed25519::PrivateKey::from_seed(8004);
            let pk_a = signer_a.public_key();
            let pk_b = signer_b.public_key();
            let pk_byz = signer_byz.public_key();
            let pk_sec = signer_sec.public_key();

            // A accepts these identities inbound. Its dialer cannot race their admission checks.
            let inbound_only = Map::from_iter_dedup([
                (pk_byz.clone(), Address::Symmetric(addr_byz)),
                (pk_sec.clone(), Address::Symmetric(addr_sec)),
            ]);
            let honest_only_map = Map::from_iter_dedup([
                (pk_a.clone(), Address::Symmetric(addr_a)),
                (pk_b.clone(), Address::Symmetric(addr_b)),
            ]);

            let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr| {
                let mut c = Config::test(signer, addr, LIMIT);
                c.bypass_ip_check = false;
                c.tracked_peer_sets = NZUsize!(2);
                c.max_concurrent_handshakes = NZU32!(4);
                c.handshake_timeout = NZDuration!(Duration::from_millis(300));
                c.dial_timeout = NZDuration!(Duration::from_millis(400));
                c.peer_connection_cooldown = Duration::from_millis(50);
                c.dial_frequency = NZDuration!(Duration::from_millis(50));
                c.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(100));
                c.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(100));
                c
            };

            let (mut net_a, mut oracle_a) = Network::new(
                host_a.context().child("network"),
                make_cfg(signer_a.clone(), addr_a),
            );
            let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(500)));
            oracle_a.track(
                0,
                keyed_peers(TrackedPeers::new(honest_only_map.clone(), inbound_only)),
            );
            net_a.start();

            let (mut net_b, mut oracle_b) = Network::new(
                host_b.context().child("network"),
                make_cfg(signer_b.clone(), addr_b),
            );
            let (mut sender_b, mut receiver_b) = net_b.register(0, Quota::per_second(NZU32!(500)));
            oracle_b.track(0, keyed_peers(honest_only_map.clone()));
            net_b.start();

            // Wait for honest A <-> B to connect by exchanging an initial probe.
            let mut got_a_from_b = false;
            let mut got_b_from_a = false;
            while !(got_a_from_b && got_b_from_a) {
                if !got_b_from_a {
                    let _ = sender_a.send(Recipients::One(pk_b.clone()), b"hi-b".as_slice(), true);
                }
                if !got_a_from_b {
                    let _ = sender_b.send(Recipients::One(pk_a.clone()), b"hi-a".as_slice(), true);
                }
                select! {
                    msg = receiver_a.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_b && body.as_ref() == b"hi-a" {
                            got_a_from_b = true;
                        }
                    },
                    msg = receiver_b.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_a && body.as_ref() == b"hi-b" {
                            got_b_from_a = true;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(20)) => {},
                }
            }

            let ctx_spoof = host_spoof.context();
            let ctx_byz = host_byz.context();
            let ctx_sec = host_sec.context();

            // An unregistered IP is blocked by the listener before the key is considered.
            let server = host_a.context();
            let blocked = || metric_sum(&server.encode(), "handshakes_blocked_total", &[]);
            let before = blocked();
            assert!(
                dial_as(
                    ctx_spoof.child("spoof_byz"),
                    signer_byz.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .is_none(),
                "unregistered IP must be rejected when bypass_ip_check=false"
            );
            assert!(
                dial_as(
                    ctx_spoof.child("spoof_b"),
                    signer_b.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .is_none(),
                "unregistered IP spoofing honest peer must be rejected"
            );

            let after = blocked();
            assert_eq!(after, before + 2.0);

            // A registered IP claiming a disconnected peer must match its registered egress IP.
            assert!(
                dial_as(
                    ctx_byz.child("spoof_sec_from_reg"),
                    signer_sec.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .is_none(),
                "peer dialing with disconnected sec's key from Byz's IP must fail IP check"
            );
            assert_eq!(blocked(), after, "the listener blocked a registered IP");

            // From its registered IP, the secondary must deliver an empty application message.
            let (mut tx, mut rx) = dial_as(
                ctx_sec.child("sec_control"),
                signer_sec.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .expect("secondary handshake from its registered IP");
            tx.send(
                types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"".as_slice()),
                })
                .encode(),
            )
            .await
            .unwrap();

            // A failed reservation closes the socket. Only B's initial probes can precede delivery.
            let delivery = async {
                loop {
                    let (from, body) = receiver_a.recv().await.unwrap();
                    if from == pk_sec {
                        break body;
                    }
                    assert_eq!((from, body.as_ref()), (pk_b.clone(), b"hi-a".as_slice()));
                }
            };
            select! {
                body = delivery => assert!(body.is_empty()),
                _ = async { while rx.recv().await.is_ok() {} } => {
                    panic!("secondary disconnected before its message reached A");
                },
            }
            drop((tx, rx));

            // Only the disconnected secondary above isolates the source-IP check.
            // B is already connected, and the listener always rejects its own key.
            assert!(
                dial_as(
                    ctx_byz.child("spoof_b_from_reg"),
                    signer_b.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .is_none(),
                "a second session for B must be refused"
            );
            assert!(
                dial_as(
                    ctx_byz.child("spoof_self"),
                    signer_a.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .is_none(),
                "peer claiming A's own key must be rejected"
            );

            // A valid application probe proves admission on the connection under test.
            let admitted =
                async |label: &'static str, receiver: &mut super::Receiver<ed25519::PublicKey>| {
                    world.sleep(Duration::from_millis(60)).await;
                    let (mut tx, rx) = dial_as(
                        ctx_byz.child(label),
                        signer_byz.clone(),
                        addr_a,
                        pk_a.clone(),
                        LIMIT + MAX_PAYLOAD_OVERHEAD,
                    )
                    .await
                    .expect("attacker handshake");
                    tx.send(
                        types::Message::Data(Data {
                            channel: 0,
                            message: IoBuf::from(label.as_bytes()),
                        })
                        .encode(),
                    )
                    .await
                    .unwrap();
                    let (from, body) = receiver.recv().await.unwrap();
                    assert_eq!((from, body.as_ref()), (pk_byz.clone(), label.as_bytes()));
                    (tx, rx)
                };

            // Exact payload bounds use a client with enough headroom to send the oversized frame.
            let (mut tx, rx) = dial_as(
                ctx_byz.child("bounds"),
                signer_byz.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD + 64,
            )
            .await
            .expect("bounds handshake");

            // Exact max_message_size (1024 bytes).
            let exact = vec![0x42u8; LIMIT as usize];
            tx.send(
                types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(exact.clone()),
                })
                .encode(),
            )
            .await
            .unwrap();
            let (from, body) = receiver_a.recv().await.unwrap();
            assert_eq!(from, pk_byz);
            assert_eq!(body.as_ref(), exact.as_slice());

            // max_message_size + 1 (1025 bytes) must disconnect Byz and NOT deliver.
            let oversized = vec![0x43u8; LIMIT as usize + 1];
            tx.send(
                types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(oversized),
                })
                .encode(),
            )
            .await
            .unwrap();
            wait_closed(&world, rx, "oversized payload (LIMIT + 1)").await;
            drop(tx);

            // An unregistered channel ends the connection before the next message.
            let (mut tx, rx) = admitted("bad_chan", &mut receiver_a).await;
            tx.send(
                types::Message::Data(Data {
                    channel: u64::MAX,
                    message: IoBuf::from(b"bad-ch".as_slice()),
                })
                .encode(),
            )
            .await
            .unwrap();
            let _ = tx
                .send(
                    types::Message::Data(Data {
                        channel: 0,
                        message: IoBuf::from(b"never-deliver".as_slice()),
                    })
                    .encode(),
                )
                .await;
            wait_closed(&world, rx, "unregistered channel u64::MAX").await;
            drop(tx);

            // Empty frames and unknown discriminants terminate the connection.
            for (tag, bad_frame) in [
                ("empty decoded message frame", b"".as_slice()),
                ("invalid wire discriminant 0xFF", &[0xFFu8][..]),
            ] {
                let (mut tx, rx) = admitted("bad_disc", &mut receiver_a).await;
                tx.send(IoBuf::from(bad_frame)).await.unwrap();
                wait_closed(&world, rx, tag).await;
                drop(tx);
            }

            // Ten dials compete for four handshakes and one routed connection.
            world.sleep(Duration::from_millis(60)).await;
            let mut race_handles = Vec::new();
            for k in 0..10usize {
                let ctx_k = ctx_byz.child("race").with_attribute("k", k);
                let signer_k = signer_byz.clone();
                let pk_a_k = pk_a.clone();
                race_handles.push(ctx_k.spawn(move |c| {
                    dial_as(c, signer_k, addr_a, pk_a_k, LIMIT + MAX_PAYLOAD_OVERHEAD)
                }));
            }
            let mut race_conns = Vec::new();
            for h in race_handles {
                if let Some(conn) = h.await.unwrap() {
                    race_conns.push(conn);
                }
            }
            assert!(
                race_conns.len() >= 2,
                "duplicate handshakes must reach the reservation race"
            );

            // A second routed probe would precede the next admission marker on receiver_a.
            for (tx, _) in &mut race_conns {
                let _ = tx
                    .send(
                        types::Message::Data(Data {
                            channel: 0,
                            message: IoBuf::from(b"race-ok".as_slice()),
                        })
                        .encode(),
                    )
                    .await;
            }
            let (from, body) = receiver_a.recv().await.unwrap();
            assert_eq!(from, pk_byz);
            assert_eq!(body.as_ref(), b"race-ok");
            drop(race_conns);

            // All inbound slots must recover while the original clients keep their sockets.
            let slow_held = stall_handshakes(&host_a.context(), [&ctx_byz, &ctx_byz], addr_a).await;
            let sec_after_sl = dial_as(
                ctx_sec.child("sec_after_sl"),
                signer_sec.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .expect("inbound handshake after recovery");
            drop((sec_after_sl, slow_held));

            // Confirm the slow peer is routed before testing peer-set eviction.
            let (mut tx, mut rx) = admitted("evict_slow", &mut receiver_a).await;

            // Arm A->Byz, drain the single arm frame, then stop reading rx completely.
            assert_eq!(
                sender_a.send(Recipients::One(pk_byz.clone()), b"arm".as_slice(), true),
                vec![pk_byz.clone()]
            );
            let _ = rx.recv().await.unwrap();

            stall_writer(
                &net,
                &host_a,
                &mut sender_a,
                &pk_byz,
                vec![0x77; LIMIT as usize],
                100,
            )
            .await;

            confirm_live_peer(&mut tx, &mut receiver_a, &pk_byz).await;

            // Two new sets evict the last set that contains the slow peer.
            let evict_time = world.current();
            oracle_a.track(1, keyed_peers(honest_only_map.clone()));
            oracle_a.track(2, keyed_peers(honest_only_map));
            assert!(oracle_a.peer_set(2).await.is_some());

            // Check the old socket within the same 50 ms budget as the release.
            wait_for_release(&host_a, &pk_byz, evict_time).await;
            let (closed_tx, closed_rx) = oneshot::channel::<()>();
            let _evict_probe = ctx_byz.child("evict_probe").spawn(move |_| async move {
                let after = types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"after-evict".as_slice()),
                });
                probe_closed(tx, rx, after, closed_tx).await;
            });
            assert_closed_without_peer_payload(
                &world,
                &mut receiver_a,
                &pk_byz,
                closed_rx,
                evict_time,
                "lookup evicted slow-reader",
            )
            .await;

            // Require fresh messages in both directions between A and B.
            assert_eq!(
                sender_a.send(Recipients::One(pk_b.clone()), b"honest-a".as_slice(), true),
                vec![pk_b.clone()]
            );
            assert_eq!(
                sender_b.send(Recipients::One(pk_a.clone()), b"honest-b".as_slice(), true),
                vec![pk_a.clone()]
            );
            loop {
                let (from_b, body_b) = receiver_b.recv().await.unwrap();
                if from_b == pk_a && body_b.as_ref() == b"hi-b" {
                    continue;
                }
                assert_eq!((from_b, body_b.as_ref()), (pk_a, b"honest-a".as_slice()));
                break;
            }
            loop {
                let (from_a, body_a) = receiver_a.recv().await.unwrap();
                if from_a == pk_b && body_a.as_ref() == b"hi-a" {
                    continue;
                }
                assert_eq!((from_a, body_a.as_ref()), (pk_b, b"honest-b".as_slice()));
                break;
            }
        });
    }
}
