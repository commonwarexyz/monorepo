//! Communicate with a fixed set of authenticated peers without known addresses.
//!
//! `discovery` provides multiplexed communication between fully-connected peers
//! identified by developer-specified names. A name is a public key or a label for the key
//! that tracked peer sets give the peer.
//! Peer discovery occurs automatically using ordered bit vectors (sorted by authorized
//! cryptographic identities) to efficiently communicate knowledge of dialable peers.
//!
//! # Features
//!
//! - Configurable Cryptography Scheme for Peer Identities (BLS, ed25519, etc.)
//! - Automatic Peer Discovery Using Bit Vectors (Also Used as Ping Messages)
//! - Multiplexing With Configurable Rate Limiting Per Channel and Send Prioritization
//!
//! # Design
//!
//! ## Authentication
//!
//! [`Config`] and [`Network`] are generic over [`commonware_stream::Upgrader`], which
//! authenticates peers and supplies their message streams. [`Network`] also requires this
//! module's [`Upgrader`]. Its [identity](HasIdentity) signs and verifies address records
//! with the same keys used to authenticate connections.
//!
//! The identity selects the key. The network uses [`Config::namespace`] as the prefix below.
//! The transport binds the stream namespace to each authenticated connection.
//!
//! ```text
//!   Identity               Namespace
//!      +-- Handshake       <prefix>_STREAM
//!      +-- Discovery       <prefix>_TRACKER_IP for keyed records
//!                          <prefix>_TRACKER_IP_NAMED for named records
//! ```
//!
//! Each peer set registers a [`Suite`](commonware_stream::Upgrader::Suite) for every peer
//! through [`Manager::track`](crate::Manager::track), so two peers agree on how to connect without
//! negotiating. A set registers all of its peers under one registry entry
//! ([`Entry`](commonware_stream::Entry)), which makes the suite of each peer from the key the set
//! gives it. A peer set keeps the suite it registers for a peer until the set is evicted.
//!
//! ## Keys and Links
//!
//! Links work as in [lookup](crate::authenticated::lookup#keys-and-links), whose documentation
//! draws the link and the order of dials:
//!
//! - A node can start with several keys for one entry. A later set can select a different
//!   key under the same entry without restarting the node.
//! - A link is identified by its pair of suites: the own suite the local node authenticates
//!   under and the suite of the peer.
//! - A node dials a peer under its candidate pairs in order. The preferred pair is the peer's
//!   newest suite with the node's newest own suite that pairs with it. Then comes the pair of
//!   each tracked set that names both, newest set first. So a node that is ahead of its peer
//!   still reaches it under a pair the peer tracks.
//! - A pair that several sets register is tried once. New sets that change the candidates
//!   return the next dial to the preferred pair, and sets that leave them unchanged keep its
//!   place. Each try is an ordinary dial, paced by `dial_frequency` and
//!   `peer_connection_cooldown`.
//! - Before answering a dial, a listener with a link admits only pairs ahead of that link.
//!   Without a link, it admits any accepted peer suite with any compatible key it holds.
//!   Refusing a dial leaves the link intact.
//! - A node that no tracked set names under the entry of a peer's suite, as a bootstrapper,
//!   prefers no own key for that suite. With a link, it admits each such suite ahead of the
//!   link's peer suite under any key it holds, so a validator that has not learned the newest
//!   set yet still moves its link to the newest key it knows.
//! - Only eviction of the peer's suite closes a link. The own suite never does.
//! - A key the node does not hold fails only the handshakes that need it.
//! - Peers that no tracked set names together have no assurance of connecting.
//! - The network keeps no peer set across a restart. After a restart, the application registers
//!   the sets it tracks again.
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
//! the handshake. A new set can change the order of the pairs during the handshake.
//! Neither end ranks the replacement again at installation.
//!
//! ```text
//!   dialer, link (a0, b0)                         listener, link (a0, b0)
//!     reserves (a1, b0): ahead of (a0, b0)
//!     ---------- handshake under (a1, b0) ------->  admits (a1, b0): ahead of (a0, b0)
//!                                                   installs (a1, b0), closes (a0, b0)
//!     installs (a1, b0), closes (a0, b0)
//! ```
//!
//! After the handshake the listener can install the replacement without hearing from the
//! dialer again. If the dialer drops it just because a new set ranks it lower, both ends
//! could lose their link. Instead each end dials any pairs now ahead of the one it has.
//!
//! When a replacement takes over, this end's router has installed it before the tracker asks the
//! old connection to close, and the tracker asks only if the replacement is still pending then. A
//! replacement that the tracker refused or withdrew before then, or that the listener refused
//! before answering, leaves the old connection open. This does not cover a replacement that
//! ends on its own once installed, the far end closing the old connection first, or a block or a
//! peer suite no tracked set registers any more, which close a connection at once. Through a
//! replacement, an end's router keeps a connection to the peer as long as the replacement stays
//! registered until the old connection is released. Messages queued on a closing link can
//! be lost, including sends routed to a withdrawn replacement before the router removes it.
//!
//! Each entry in [`Config::bootstrappers`] names one suite for its bootstrapper. The suite of a
//! bootstrapper follows three rules:
//!
//! 1. A bootstrapper that no tracked set names is reached under its configured suite.
//! 2. A tracked set that names it gives its suite.
//! 3. Once no tracked set names it any more, it keeps the suite of the latest set that named it
//!    and never goes back to the configured one.
//!
//! No set disconnects a bootstrapper: a link to it is never closed on account of its suite. A
//! link under a suite the bootstrapper no longer has carries traffic until a link under its
//! current suite is up, and then closes. This holds for the configured suite a set replaces and
//! for a suite whose set was evicted. Such a suite admits no new connection once no tracked set
//! registers it, and it is forgotten once that link is gone:
//!
//! ```text
//!   bootstrapper suite     links              dialed
//!   b0, configured         (a, b0)            nothing
//!   b1, a set names it     (a, b0)            (a, b1). b0 admits no new connection
//!   b1                     (a, b0) (a, b1)    (a, b1) is installed, then (a, b0) closes
//!   b1                     (a, b1)            nothing
//! ```
//!
//! If the bootstrapper cannot answer under its current suite yet, the old link stays
//! ([Known Limits](#known-limits)).
//!
//! A bootstrapper that no tracked set names listens under any key it holds, so dialers may
//! reach it under different keys, and it never dials a peer on account of its own key.
//! To verify a peer's record, configure its entry and register its public key. Signing
//! a local record also requires the private key that the local suite names.
//!
//! ## Records
//!
//! A peer's name is a label, and an address record is valid relative to a suite: its signature
//! must verify under the key that suite gives the peer, as the handshake would authenticate it.
//! A node signs its own record with the key an own suite names:
//!
//! ```text
//!   record                              signed with
//!   greeting on a connection            the key the connection authenticated the node with
//!   gossip for tracked set i            the key set i gives the node, skipped if not held
//! ```
//!
//! The node signs once per own suite, on first use, and keeps the signature.
//! [`Network::new`] reads [`Records::signatures`] once to size frames and decode records.
//! A keyed `Peers` reply carries neither a set index nor a signature length, so the
//! receiver uses the same fixed width for every keyed suite.
//!
//! [`Records::scheme`] selects the record format for each suite. With `None`, the node
//! signs an `Info` and the receiver verifies it under the peer's name. Keep the name type
//! unchanged while peers still exchange keyed records.
//!
//! With `Some(scheme)`, the node signs a `NamedInfo` carrying the scheme byte and a
//! length-prefixed signature over the peer name, address, timestamp, and scheme byte in a
//! separate namespace. The byte identifies the registry entry. A later peer set may give
//! the peer a new key under the same byte.
//!
//! A greeting must match the connection's suite. A keyed suite uses `Greeting`. A named
//! suite uses `NamedGreeting` with its scheme byte. The self-delimited gossip encoding lets a
//! receiver decode named entries without consulting peer sets. A `NamedPeers` message carries the
//! index of the peer set it answers and named records only, and the receiver verifies each one
//! under the suite that set registers for the record's peer. A message for a set the receiver does
//! not track is skipped as a whole, so peer-set skew closes nothing. A record whose peer that set
//! does not register under a suite with a scheme byte is not covered by the set and closes the
//! connection, as a bad signature does. A record is held under the suite it verified under, so two
//! suites of one peer that share a byte and differ in key hold separate records.
//!
//! Peer sets may map several names to one key, and p2p does not check this. An application that
//! needs one name per key, or that takes keys from parties it does not trust, must check that keys
//! are unique and verify a proof of possession for each before it calls
//! [`track`](crate::Manager::track).
//!
//! ## Discovery
//!
//! Peer discovery operates under the assumption that all peers are aware of and synchronized on
//! the composition and suites of peer sets at specific, user-provided indices (`u64`). Based on
//! this shared knowledge, each peer can construct a sorted bit vector message (`BitVec`)
//! representing its knowledge of the dialable addresses ([`Ingress`](crate::Ingress)) for the
//! peers in that set. Registration happens via [`Manager::track`](crate::Manager::track), which
//! binds the peers to one registry entry that gives each its handshake suite and accepts either
//! primary peers or a
//! [`TrackedPeers`](crate::TrackedPeers) value containing both primary and secondary peers.
//! The `BitVec` message contains:
//! - `index`: The `u64` index the bit vector applies to.
//! - `bits`: The bit vector itself, where a '1' says the sender holds an `Info` of the
//!   corresponding peer in the sorted list for that index verified under the suite that set
//!   registers for the peer (or needs none, for itself). A peer whose `Info` is held only under
//!   another suite is marked '0', so each tracked set gathers `Info` under its own suite.
//!
//! After `dial_fail_limit` failed dials to a disconnected peer, the node clears that peer's
//! bit to ask other peers for an updated address. Failed attempts to replace a live link
//! do not count toward this limit.
//!
//! _Warning: If peers are not synchronized on the peer set composition at a given index,
//! discovery messages can be misinterpreted. A peer might associate a bit vector index with the
//! wrong peer or fail to parse the vector if its length doesn't match the expected set size.
//! Peers that share a set index must also agree on the suite (both the key and the scheme byte)
//! the set gives each primary peer so greetings and bit-vector replies carry records the
//! requester tracks. The application layer is responsible for ensuring peer set synchronization._
//!
//! Due to their small size, these `BitVec` messages are exchanged periodically (configured by
//! `gossip_bit_vec_frequency` in the [Config]) between connected peers. This serves as both a
//! peer discovery mechanism and a keep-alive "ping" message to maintain the underlying
//! connection, especially during periods of low application-level traffic. The protocol supports
//! tracking multiple peer sets concurrently (up to `tracked_peer_sets`), each identified by its
//! `index`. This is useful, for instance, during transitions like distributed key generation
//! (DKG) where connections to both old and new peer sets are needed simultaneously.
//! Secondary peers remain visible in [`PeerSetUpdate`](crate::PeerSetUpdate) notifications and can
//! use established connections, including discovery gossip. Nodes dial primary peers and
//! configured bootstrappers, but only primary peers have a bit in a set's `BitVec`.
//!
//! Upon receiving a `BitVec` message, a peer compares it against its own knowledge for the same
//! index. If the receiving peer knows addresses that the sender marked as '0' (unknown), it
//! selects a random subset of these known records (up to `peer_gossip_max_count`) and sends them
//! back in a `Payload::Peers` or `Payload::NamedPeers` message. To save bandwidth, peers will only
//! gossip records for peers that they currently have a connection with. This prevents them from
//! repeatedly sending records that they cannot verify are still valid. A peer shares its own
//! record without that condition, signed with the key the set gives it. It shares none for a set
//! that gives it a key it does not hold, and still shares it for the other sets.
//!
//! A node signs the same address and startup timestamp under each of its suites. A relay may
//! learn of a restart under just one suite, for example from a greeting. Even if the address
//! matches, another peer may have seen an intervening move and reject the older record.
//!
//! ```text
//!   P's address             X at 100  ->  Y at 200  ->  X at 300
//!   relay learned           old key                     new key
//!   lagging peer learned                  old key
//!
//!   relay -> P              BitVec for the old set with P's bit clear
//!   P -> relay              X at 300 signed with the old key
//!   relay -> lagging peer   X at 300 in a reply for the old set
//! ```
//!
//! In the `BitVec` sent to P, the relay clears P's bit if the record for that set is older than
//! the newest record it holds for P under any accepted suite. Only P receives this request.
//! P can answer while it tracks the set and holds the key. The relay keeps sharing the record
//! it has until a newer one arrives. A bootstrapper's greeting can also
//! [prompt a refresh](#refreshing-a-bootstrapper-address).
//!
//! Each keyed `Info` has four fields.
//!
//! - `ingress`: The [`Ingress`](crate::Ingress) of the peer, a socket address or a DNS name.
//! - `timestamp`: A `u64` timestamp indicating when the address was attested.
//! - `name`: The peer's name.
//! - `signature`: Fixed-width signature over `(ingress, timestamp)` read from the name's key type.
//!
//! A `NamedInfo` adds a 1-byte `scheme` tag and carries a length-prefixed `signature` over
//! `(name, ingress, timestamp, scheme)` in a domain-separated namespace.
//!
//! If the receiver doesn't know any addresses the sender is unaware of, it sends no response. The
//! received `BitVec` implicitly acts as a "pong".
//!
//! A peer shares a record for set `i` only if it holds it under the suite set `i` registers for
//! its peer. A set registers all of its peers under one entry, so every record of a reply has one
//! format, and the reply comes in one of two messages:
//!
//! ```text
//!   node                                      peer
//!     |-- BitVec { index: i } ------------------->|
//!     |<---------------------------------- Peers --|   set i has a keyed entry (no scheme byte)
//!     |<---------------- NamedPeers { index: i } --|   set i has an entry with a scheme byte
//! ```
//!
//! - `Payload::Peers` holds keyed `Info` records. Each signature must verify under the peer's
//!   name. A bad signature closes the connection, whichever peer it names. A valid record is
//!   kept under every keyed suite accepted for that peer and dropped if there is none.
//! - `Payload::NamedPeers` holds the index `i` of the set it answers and self-delimited named
//!   records, nothing else. The whole message is skipped if the receiver does not track set `i`.
//!   Otherwise each record must be covered by set `i`: that set registers a suite with a scheme
//!   byte for its peer, the record carries that byte, and it verifies under that suite. Any other
//!   record closes the connection. If set `i` registers a keyed suite, even a message with
//!   zero records closes the connection.
//!
//! A network that registers no suites with a scheme byte answers with `Payload::Peers` alone and
//! exchanges the bytes it always has.
//!
//! A node replaces a signed address record only when it receives a strictly newer one under
//! the same suite, either in a greeting or through gossip. It shares that record for sets
//! that register the suite. For dialing, it chooses the newest record across accepted suites
//! and tries the [candidate pairs](#keys-and-links) at that address. The failed dial count
//! resets when the chosen address changes or its timestamp increases. When a suite retires,
//! the node drops its record and chooses again. If no records remain, the last address stays
//! until a record under an accepted suite arrives.
//!
//! ```text
//!   records held for P        P is dialed at
//!   suite 1: Y, time 200      Y, the newest
//!   suite 2: X, time 100
//!
//!   suite 2: X, time 100      X, once suite 1 is evicted
//!
//!   none                      the last address, until a record under an accepted suite arrives
//! ```
//!
//! Each peer attests its own address upon startup, with one address
//! and timestamp for the life of the process, so a higher timestamp means a later start. It signs
//! that address once per own suite, on first use. Immediately after establishing a connection
//! (following the cryptographic handshake) it sends that record signed with the key the
//! connection authenticated it with, and the peer checks it under the suite it authenticated the
//! node under. If a peer connects using an outdated address record, the greeting of the peer being
//! dialed corrects it promptly, provided no record with a newer timestamp is held for the peer
//! under another accepted suite.
//!
//! To initiate the discovery process, a peer needs a list of `bootstrappers` (defined in
//! [Config]): known peer names, their ingress addresses, and the suite used to reach each one
//! until a tracked peer set first names it. The peer attempts to dial these bootstrappers,
//! performs the handshake, sends its own `Info`, and then sends a `BitVec` for the relevant peer
//! set(s) (initially only knowing its own address, marked as '1'). It then waits for responses,
//! learning about other peers through the `Payload::Peers` and `Payload::NamedPeers` messages
//! received. Bootstrapper information is persisted, and connections to them are maintained even if
//! they aren't part of any tracked peer sets, under the suite of the latest set that named them (or
//! their configured suite if no set has named them yet). Different peers can have different
//! bootstrapper lists.
//!
//! _Note: If a peer (listener) receives a connection request from another peer (dialer) that
//! belongs to a newer tracked peer set, the listener accepts the connection as long as at least
//! one set the listener tracks registers the dialer's name under the suite the dialer dials under.
//! A dialer that is ahead falls back to the pair of an older set the listener tracks
//! ([Keys and Links](#keys-and-links))._
//!
//! ### Refreshing a Bootstrapper Address
//!
//! Node A can stay connected to bootstrapper B at Y yet keep dialing B's old address X.
//! B restarted at Y with keys `k0` and `k1`. Both nodes track set 42, which lists B as a
//! primary peer under `k1`. On A, tracking set 42 evicts the last set naming B under `k0`.
//!
//! ```text
//!   A                                                      B at Y
//!   |<-- k0 greeting, Y at 200 ---------------------------------|
//!   |    A retires k0 but keeps the link                        |
//!   |    A relay forwards B's old k1 record, X at 100           |
//!   |    A dials X under k1 and fails                           |
//!   |--- over k0, BitVec for set 42 with B's bit clear -------->|
//!   |<-- over k0, Y at 200 signed with k1 ----------------------|
//!   |--- connect to Y under k1 -------------------------------->|
//! ```
//!
//! A drops the `k0` record, so X is the only address signed under an accepted key. A still
//! has a live link to B, so failed replacement dials do not trigger rediscovery.
//!
//! The record for X predates the startup time in B's verified greeting (`100 < 200`).
//! A clears B's bit only in the copy sent to B over that link. Once A verifies Y at 200
//! under `k1`, the times match and A stops asking. Forwarded records cannot set the
//! greeting time, and it expires with the link.
//!
//! ## Known Limits
//!
//! - The [lookup limits](crate::authenticated::lookup#known-limits) on handshake quotas
//!   apply here too. With SAKE, so do its limits on keyed entries and the first frame.
//! - With SAKE, a keyed entry must use the peer name type as its public key type.
//!   Otherwise the handshake can succeed but the node cannot sign its keyed greeting,
//!   so discovery drops the connection.
//! - A `NamedPeers` message for an untracked set is skipped. A tracked set with no members
//!   registers no suites, so it accepts only an empty reply. A nonempty keyed set rejects
//!   every `NamedPeers` reply.
//! - A gossip record verified just before its set is evicted is dropped if its suite is no
//!   longer accepted when the tracker applies it.
//! - While no tracked set names an ordinary peer, the node refuses new records for it. A
//!   connection or reservation can keep the peer and its existing records through this gap.
//!   A newer record must arrive again once a set names the peer. A bootstrapper keeps the
//!   suite of the last set that named it and can still update its record under that suite.
//! - A link to a bootstrapper under a suite it no longer has, whether a set replaced its
//!   configured suite or the set of that suite was evicted, has no time bound. It stays for as
//!   long as the bootstrapper cannot answer under its current suite.
//!
//! ## Messages
//!
//! Application-level data is exchanged using the `Payload::Data` message type, which wraps an
//! internal `Data` structure. This structure contains:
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
//! A malicious peer can claim an ingress [std::net::SocketAddr] that collides with an honest peer, drawing invalid dial attempts to
//! the honest peer (where we expect the malicious public key rather than the honest public key).
//!
//! Because we rate limit inbound connection attempts per IP/subnet, this poisoning can lead to us dropping legitimate
//! dial attempts (if quota was already exhausted on useless dial attempts). Recall, an honest dialer doesn't know which public
//! key actually resides at an address and must try all that collide.
//!
//! To mitigate this issue, we shuffle peer dial order on each dial queue refresh. This ensures we eventually dial a poisoned
//! IP with the correct public key before hitting the rate limit imposed by the listener at said IP.
//!
//! _If you want to entirely prevent this class of attack, consider migrating to [crate::authenticated::lookup]._
//!
//! ## Message Delivery
//!
//! Outgoing message submissions can be rejected when a peer's send buffer is full, preventing slow
//! peers from blocking sends to other peers. Incoming application messages are enqueued without
//! waiting. Each channel has one mailbox shared by all peers and sized from the retained-peer bound
//! `max_peers_per_set * tracked_peer_sets + remote_bootstrappers`, where remote bootstrappers are
//! deduplicated and exclude the local identity. This leaves room for one configured quota burst
//! from every remote peer. When it is full, the arriving message is dropped and queued messages
//! remain. This allows discovery gossip to continue flowing, but provides no per-peer reservation
//! or fairness. See [`Network::register`] for details.
//!
//! # Example
//!
//! ```rust
//! use commonware_p2p::{authenticated::discovery::{self, Network}, Ingress, Manager, Sender, Recipients};
//! use commonware_cryptography::{
//!     Blake3, ChaCha20Poly1305, PrivateKey as _, PublicKey as _, Signer, ed25519,
//! };
//! use commonware_runtime::{deterministic, IoBuf, Metrics, Quota, Runner, Spawner, Supervisor};
//! use commonware_stream::{Entry as _, cups::{self, Cups}, sake::{self, Identity, Sake}};
//! use commonware_utils::{ordered::{Map, Set}, NZU32, NZUsize};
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
//!
//! // Generate peers
//! //
//! // In production, peer identities will be provided by some external source of truth
//! // (like the staking set of a blockchain).
//! let peer1 = ed25519::PrivateKey::from_seed(1).public_key();
//! let peer2 = ed25519::PrivateKey::from_seed(2).public_key();
//! let peer3 = ed25519::PrivateKey::from_seed(3).public_key();
//!
//! // Configure the handshake and the registry entries it runs
//! //
//! // A keyed entry names each peer by its key. A named entry makes each name a label for the
//! // key a peer set gives it, at SAKE V2 with its scheme byte. Creating an entry the handshake
//! // holds no key for panics.
//! let handshake = Cups::<_, ChaCha20Poly1305>::new(
//!     Sake::new(
//!         Identity::new(signer.public_key()).with::<Blake3>(signer.clone(), sake::X25519),
//!         Duration::from_secs(5),
//!         Duration::from_secs(10),
//!     ),
//! );
//! let keyed: cups::Entry<sake::Keyed<ed25519::PublicKey, _>> =
//!     handshake.keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1);
//! let named: cups::Entry<sake::Named<ed25519::PublicKey, _>> =
//!     handshake.named(sake::X25519, 1, cups::Version::V1);
//!
//! // Configure bootstrappers
//! //
//! // In production, it is likely that the address of bootstrappers will be some public address.
//! let bootstrapper_addr: Ingress = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3001).into();
//! let bootstrappers = vec![(peer1.clone(), bootstrapper_addr, keyed.suite(&()))];
//!
//! // Configure namespace
//! //
//! // In production, use a unique application namespace to prevent cryptographic replay attacks.
//! let application_namespace = b"my-app-namespace";
//!
//! // Configure network
//! //
//! // In production, use a more conservative configuration like `Config::recommended`.
//! //
//! // This limit covers application payloads alone. The network also sizes its frames for the
//! // peer discovery message bound.
//! const MAX_MESSAGE_SIZE: u32 = 16 * 1_024; // 16KB
//! let max_peers_per_set = NZUsize!(4); // Local identity and three peers
//! let p2p_cfg = discovery::Config::local(
//!     handshake,
//!     application_namespace,
//!     SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3000),
//!     SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000), // Use a specific dialable addr
//!     bootstrappers,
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
//!     // under one entry. A keyed entry takes names. A named entry takes a key for each name.
//!     let names = Set::try_from([signer.public_key(), peer1, peer2, peer3]).unwrap();
//!     oracle.track(0, keyed.peers(names.clone()));
//!     let keys = Map::from_iter_dedup(names.into_iter().map(|name| (name.clone(), name)));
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

#[commonware_macros::stability(ALPHA)]
use commonware_cryptography::handshake::sake::signing::Keys;
use commonware_runtime::IoBuf;
#[commonware_macros::stability(ALPHA)]
use commonware_stream::signed::{Material, SakeSigned};
use commonware_stream::{
    Upgrader as StreamUpgrader,
    cups::Cups,
    sake::{self, Identity, Sake},
};
use commonware_utils::{Array, NonEmptyBytes};
use std::sync::Arc;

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
pub use config::{Bootstrapper, Config};
pub use network::Network;

/// Signature formats configured at startup. Each peer set can use any supported format.
#[derive(Clone)]
pub enum Signatures<N> {
    /// Accept only named records. Reject keyed `Greeting` and `Peers` messages at decode time.
    NamedOnly {
        /// Maximum encoded signature size in bytes for named records.
        max_named_size: usize,
    },
    /// Accept both named and keyed records.
    Both {
        /// Maximum encoded signature size in bytes for named records.
        max_named_size: usize,
        /// Fixed signature width in bytes shared by all keyed suites.
        keyed_size: usize,
        /// Verifies a keyed record using the peer's name as its public key.
        verify_keyed: Arc<VerifyKeyed<N>>,
    },
}

impl<N> Signatures<N> {
    fn max_size(&self) -> usize {
        self.max_named_size().max(self.keyed_size().unwrap_or(0))
    }

    const fn max_named_size(&self) -> usize {
        match self {
            Self::NamedOnly { max_named_size } | Self::Both { max_named_size, .. } => {
                *max_named_size
            }
        }
    }

    const fn keyed_size(&self) -> Option<usize> {
        match self {
            Self::NamedOnly { .. } => None,
            Self::Both { keyed_size, .. } => Some(*keyed_size),
        }
    }
}

/// Verifies a keyed record under the peer's name. Arguments are the name, namespace,
/// signed message and encoded signature. Invalid names and signatures must return false.
pub type VerifyKeyed<N> = dyn Fn(&N, NonEmptyBytes<'_>, &[u8], &[u8]) -> bool + Send + Sync;

/// Signs and verifies discovery address records under the key a suite `S` gives a peer `N`.
///
/// Discovery uses nonempty namespaces. Implementations must keep record signatures separate
/// from any signatures used to authenticate connections.
pub trait Records<N: Array, S>: Send + Sync + 'static {
    /// Returns the signature formats of all configured suites, including those a later
    /// peer set may use. [Network::new] reads this once before tracking any sets.
    fn signatures(&self) -> Signatures<N>;

    /// Signs `message` in `namespace` with the key the own suite `own` names for the local
    /// name, returning the encoded signature bytes.
    ///
    /// `own` is a suite that peers hold for the local node: the one a peer set registers for
    /// it, or the one a connection authenticated it under. Returns `None` if the local node
    /// does not hold that key.
    fn sign(&self, own: &S, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf>;

    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite`
    /// gives the peer named `name`.
    ///
    /// Returns `false` if the suite gives no key for that name.
    fn verify(
        &self,
        name: &N,
        suite: &S,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Returns the scheme byte for named records. A suite that returns `None` uses
    /// the keyed format in [`Self::signatures`].
    fn scheme(&self, suite: &S) -> Option<u8>;
}

/// Provides the identity that authenticates this node's connections.
///
/// Discovery uses this identity for both the greeting and relayed records. It must
/// select the same key as the handshake for each local suite.
pub trait HasIdentity {
    /// The local name and its registered keys.
    type Identity: Clone;

    /// Returns the identity configured for this transport.
    fn identity(&self) -> &Self::Identity;
}

/// A transport whose identity also signs and verifies discovery records.
pub trait Upgrader:
    StreamUpgrader<Name: Array> + HasIdentity<Identity: Records<Self::Name, Self::Suite>>
{
}

impl<U> Upgrader for U where
    U: StreamUpgrader<Name: Array> + HasIdentity<Identity: Records<U::Name, U::Suite>>
{
}

impl<N: Clone> HasIdentity for Sake<N> {
    type Identity = Identity<N>;

    fn identity(&self) -> &Self::Identity {
        Self::identity(self)
    }
}

impl<H: HasIdentity, C> HasIdentity for Cups<H, C> {
    type Identity = H::Identity;

    fn identity(&self) -> &Self::Identity {
        self.handshake.identity()
    }
}

#[commonware_macros::stability(ALPHA)]
impl<N: Clone, C, R: Keys> HasIdentity for SakeSigned<N, C, R> {
    type Identity = Identity<N, Material<R>>;

    fn identity(&self) -> &Self::Identity {
        self.handshake.identity()
    }
}

/// The handshake suite selects the identity key, whatever records follow the handshake.
impl<N: Array, S: AsRef<sake::Suite>, M: 'static> Records<N, S> for Identity<N, M> {
    fn signatures(&self) -> Signatures<N> {
        let max_named_size = self.max_signature_size();
        let Some(keyed_size) = self.keyed_signature_size() else {
            return Signatures::NamedOnly { max_named_size };
        };
        let identity = self.clone();
        Signatures::Both {
            max_named_size,
            keyed_size,
            verify_keyed: Arc::new(move |name, namespace, message, signature| {
                identity.verify_keyed(name, namespace, message, signature)
            }),
        }
    }

    fn sign(&self, own: &S, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf> {
        self.sign(own.as_ref(), namespace, message)
    }

    fn verify(
        &self,
        name: &N,
        suite: &S,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.verify(name, suite.as_ref(), namespace, message, signature)
    }

    fn scheme(&self, suite: &S) -> Option<u8> {
        suite.as_ref().scheme()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Blocker as _, CheckedSender as _, Ingress, LimitedSender as _, Manager, PeerSet, Provider,
        Receiver, Recipients, Sender, TrackedPeers,
        authenticated::{
            MAX_PAYLOAD_OVERHEAD, channels,
            data::Data,
            relay::Relay,
            router::{Actor as RouterActor, Config as RouterConfig, Messenger as RouterMessenger},
            utils::{
                Attacks, arm_slow_reader, assert_attacks, assert_closed_without_peer_payload,
                assert_mesh, assert_mesh_metrics, confirm_live_peer, dial_as, listen_as,
                slow_handshakes, spawn_probe_reader, stall_handshakes, stall_writer, wait_closed,
            },
        },
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::{Decode as _, DecodeExt as _, Encode as _, FixedSize as _};
    use commonware_cryptography::{
        Blake3, ChaCha20Poly1305, Signer, ed25519,
        handshake::sake::signing::Signing,
        secp256r1::standard,
        transcript::{Transcript, Version as Framing},
    };
    use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
    use commonware_macros::{select, select_loop, test_group, test_traced};
    use commonware_runtime::{
        Clock, Handle, IoBuf, Metrics, Network as RNetwork, Quota, Resolver, Runner, Sink as _,
        Spawner, Supervisor as _, deterministic,
        deterministic::network::{Behavior as NetBehavior, Link as NetLink},
        telemetry::metrics::{count_running_tasks, metric_samples},
        tokio,
    };
    use commonware_stream::{Entry as _, Peers, SakeCups, SakeCupsSuite, cups, signed};
    use commonware_stream_wots_c::Chains;
    use commonware_utils::{
        NZDuration, NZU32, NZUsize, SystemTimeExt as _, TryCollect, Widen,
        bitmap::BitMap,
        channel::mpsc,
        hostname,
        ordered::{Map, Set},
        sequence::FixedBytes,
        sync::Mutex,
        union,
    };
    use rand_core::{CryptoRng, Rng};
    use std::{
        collections::HashSet,
        future::pending,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
        time::Duration,
    };

    #[derive(Copy, Clone)]
    enum Mode {
        All,
        Some,
        One,
    }

    const MAX_MESSAGE_SIZE: u32 = 1_024 * 1_024;

    /// Ensure no message rate limiting occurred.
    ///
    /// Each connection registers its rate-limited counters at zero. A rate-limited
    /// message would be formatted as:
    ///
    /// ```text
    /// peer_network_spawner_messages_rate_limited_total{index="9",peer="e2e8aa145e1ec5cb01ebfaa40e10e12f0230c832fd8135470c001cb86d77de00",message="data_0"} 1
    /// peer_network_spawner_messages_rate_limited_total{index="9",peer="e2e8aa145e1ec5cb01ebfaa40e10e12f0230c832fd8135470c001cb86d77de00",message="bit_vec"} 1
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

    /// Returns the suite [Config::test] gives a peer named by its Ed25519 key.
    fn keyed_suite() -> SakeCupsSuite {
        SakeCupsSuite::keyed::<ed25519::PublicKey, _, Blake3>(
            sake::X25519,
            sake::KeyedVersion::V1,
            cups::Version::V1,
        )
    }

    /// Entry of the protocol [Config::test] runs: peers named by their Ed25519 keys at SAKE V1
    /// and CUPS V1.
    type KeyedEntry = cups::Entry<sake::Keyed<ed25519::PublicKey, sake::X25519>>;

    /// Returns the entry that makes [keyed_suite], from a handshake configured as
    /// [Config::test] configures every node.
    fn keyed_entry() -> KeyedEntry {
        let signer = ed25519::PrivateKey::from_seed(0);
        Config::test(signer, local_address(0), Vec::new(), 0)
            .handshake
            .keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1)
    }

    /// Binds every peer in peers to the entry of [keyed_suite].
    fn keyed_peers<R>(peers: R) -> Peers<KeyedEntry, TrackedPeers<Set<ed25519::PublicKey>>>
    where
        R: Into<TrackedPeers<Set<ed25519::PublicKey>>>,
    {
        keyed_entry().peers(peers.into())
    }

    #[test]
    fn test_pre_start_send_is_accepted() {
        deterministic::Runner::default().start(|context| async move {
            let signer = ed25519::PrivateKey::from_seed(0);
            let config = Config::test(
                signer,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Vec::new(),
                MAX_MESSAGE_SIZE,
            );
            let (mut network, _oracle) = Network::new(context.child("network"), config);
            let (mut sender, _receiver) = network.register(0, Quota::per_second(NZU32!(100)));
            let recipient = ed25519::PrivateKey::from_seed(1).public_key();

            let feedback = sender
                .check(Recipients::One(recipient))
                .unwrap()
                .send(IoBuf::from(b"message"), false);
            assert_eq!(feedback, Unreliable::new(Feedback::Ok));
        });
    }

    #[test]
    fn test_drop_before_start_closes_channels() {
        deterministic::Runner::default().start(|context| async move {
            // Register a channel without starting the network.
            let signer = ed25519::PrivateKey::from_seed(0);
            let config = Config::test(
                signer,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Vec::new(),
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
        let mut signers = Vec::new();
        for i in 0..n {
            signers.push(ed25519::PrivateKey::from_seed(i as u64));
        }
        let addresses = signers
            .iter()
            .map(|signer| signer.public_key())
            .collect::<Vec<_>>();

        // Create networks
        let (complete_sender, mut complete_receiver) = mpsc::channel(signers.len());
        for (i, signer) in signers.iter().enumerate() {
            // Create peer context
            let context = context.child("peer").with_attribute("index", i);

            // Derive port
            let port = base_port + i as u16;

            // Create bootstrappers
            let mut bootstrappers = Vec::new();
            if i > 0 {
                bootstrappers.push((
                    addresses[0].clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port).into(),
                ));
            }

            // Create network
            let signer = signer.clone();
            let config = Config::test(
                signer.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                bootstrappers,
                max_message_size,
            );
            let (mut network, mut oracle) = Network::new(context.child("network"), config);

            // Register peers
            oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

            // Register basic application
            let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));

            // Wait to connect to all peers, and then send messages to everyone
            network.start();

            // Send/Receive messages
            context.child("agent").spawn({
                let complete_sender = complete_sender.clone();
                let addresses = addresses.clone();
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
                    let msg = signer.public_key();
                    let sender = context.child("sender").spawn(move |context| async move {
                        // Get all peers not including self
                        let mut recipients = addresses.clone();
                        recipients.remove(i);
                        recipients.sort();

                        // Loop forever to account for unexpected message drops
                        loop {
                            match mode {
                                Mode::One => {
                                    for recipient in &recipients {
                                        // Loop until success
                                        loop {
                                            let sent = sender.send(
                                                Recipients::One(recipient.clone()),
                                                msg.as_ref().to_vec(),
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
                                            msg.as_ref().to_vec(),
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
            let base_port = 3000;
            let n = 10;
            run_network(context, MAX_MESSAGE_SIZE, base_port, n, Mode::One).await;
        });
    }

    #[test_traced]
    fn test_multi_index_oracle() {
        // Configure test
        let base_port = 3000;
        let n: usize = 100;

        // Initialize context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses = signers
                .iter()
                .map(|signer| signer.public_key())
                .collect::<Vec<_>>();

            // Create networks
            let mut waiters = Vec::new();
            for (i, signer) in signers.iter().enumerate() {
                // Create peer context
                let context = context.child("peer").with_attribute("index", i);

                // Derive port
                let port = base_port + i as u16;

                // Create bootstrappers
                let mut bootstrappers = Vec::new();
                if i > 0 {
                    bootstrappers.push((
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port).into(),
                    ));
                }

                // Create network
                let signer = signer.clone();
                let mut config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    bootstrappers,
                    1_024 * 1_024, // 1MB
                );
                config.max_peers_per_set = NonZeroUsize::new((n - 1).max(2)).unwrap();
                let (mut network, mut oracle) = Network::new(context.child("network"), config);

                // Register peers at separate indices
                oracle.track(
                    0,
                    keyed_peers(Set::try_from([addresses[0].clone()]).unwrap()),
                );
                oracle.track(
                    1,
                    keyed_peers(
                        Set::try_from([addresses[1].clone(), addresses[2].clone()]).unwrap(),
                    ),
                );
                oracle.track(
                    2,
                    keyed_peers(
                        addresses
                            .iter()
                            .skip(2)
                            .cloned()
                            .try_collect::<Set<_>>()
                            .unwrap(),
                    ),
                );

                // Register basic application
                let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(10)));

                // Wait to connect to all peers, and then send messages to everyone
                network.start();

                // Send/Receive messages
                let handler = context.child("agent").spawn(move |context| async move {
                    if i == 0 {
                        // Loop until success
                        let msg = signer.public_key();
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
                Vec::new(),
                u32::MAX,
            );
            let _ = Network::new(context.child("network"), config);
        });
    }

    #[test]
    fn test_max_message_size_stream_boundary() {
        let limit = max_size::<SakeCups<ed25519::PublicKey, ChaCha20Poly1305>>();
        let make_config = |size| {
            Config::test(
                ed25519::PrivateKey::from_seed(0),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Vec::new(),
                size,
            )
        };
        for size in [0, limit] {
            deterministic::Runner::default().start(|context| async move {
                let _ = Network::new(context.child("network"), make_config(size));
            });
        }
    }

    #[test_traced]
    fn test_discovery_below_max_gossip_size() {
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|context| async move {
            // The payload limit fits only the public keys the peers send each other and sits below
            // the gossip message bound, so discovery converges only because frames are sized for
            // gossip.
            let max_message_size = u32::try_from(ed25519::PublicKey::SIZE).unwrap();
            run_network(
                context.child("network"),
                max_message_size,
                3000,
                25,
                Mode::One,
            )
            .await;
        });
    }

    /// A peer never delivers a payload above its own `max_message_size`, even when its frame,
    /// sized for peer gossip, carries it.
    #[test_traced]
    fn test_message_too_large_not_delivered() {
        const LIMIT: u32 = 64;
        let base_port = 3000;
        let executor = deterministic::Runner::timed(Duration::from_secs(60));
        executor.start(|context| async move {
            // Two peers on loopback track a peer set holding both identities.
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let signer1 = ed25519::PrivateKey::from_seed(1);
            let pk0 = signer0.public_key();
            let pk1 = signer1.public_key();
            let addresses = Set::try_from(vec![pk0.clone(), pk1.clone()]).unwrap();
            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Peer 1 admits payloads up to a limit whose data frame is smaller than its gossip
            // message bound, and peer 0 admits larger ones.
            let config0 = Config::test(signer0, socket0, Vec::new(), MAX_MESSAGE_SIZE);
            let config1 =
                Config::test(signer1, socket1, vec![(pk0.clone(), socket0.into())], LIMIT);
            let data_frame: usize = Widen::widen(LIMIT + MAX_PAYLOAD_OVERHEAD);
            assert!(data_frame < config1.max_gossip_size(ed25519::Signature::SIZE));
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            oracle0.track(0, keyed_peers(addresses.clone()));
            oracle1.track(0, keyed_peers(addresses));
            let (mut sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            let (mut sender1, mut receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network0.start();
            network1.start();

            // Wait until peer 0 receives a payload at peer 1's limit.
            let payload = vec![1u8; Widen::<usize>::widen(LIMIT)];
            loop {
                sender1.send(Recipients::One(pk0.clone()), payload.clone(), true);
                select! {
                    message = receiver0.recv() => {
                        let (from, bytes) = message.unwrap();
                        assert_eq!(from, pk1);
                        assert_eq!(bytes, payload.as_slice());
                        break;
                    },
                    _ = context.sleep(Duration::from_millis(100)) => {},
                }
            }

            // A payload one byte above peer 1's limit still fits peer 1's frame, but peer 1 never
            // delivers it.
            let payload = vec![2u8; Widen::<usize>::widen(LIMIT) + 1];
            let deadline = context.current() + Duration::from_secs(5);
            while context.current() < deadline {
                sender0.send(Recipients::One(pk1.clone()), payload.clone(), true);
                select! {
                    message = receiver1.recv() => {
                        let size = message.map(|(_, bytes)| bytes.len());
                        panic!("peer 1 must not deliver a payload above its limit: {size:?}");
                    },
                    _ = context.sleep(Duration::from_millis(100)) => {},
                }
            }
        });
    }

    #[test]
    #[should_panic(expected = "maximum message size exceeds stream limit")]
    fn test_max_message_size_above_stream_boundary() {
        deterministic::Runner::default().start(|context| async move {
            let limit = max_size::<SakeCups<ed25519::PublicKey, ChaCha20Poly1305>>();
            let config = Config::test(
                ed25519::PrivateKey::from_seed(0),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Vec::new(),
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
        let max_message_size: u32 = 64;

        // Initialize context
        let executor = deterministic::Runner::seeded(0);
        executor.start(|mut context| async move {
            // Create peers
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses: Set<_> = signers
                .iter()
                .map(|signer| signer.public_key())
                .try_collect()
                .unwrap();

            // Create network
            let signer = signers[0].clone();
            let config = Config::test(
                signer,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port),
                Vec::new(),
                max_message_size,
            );
            let data_frame: usize = Widen::widen(max_message_size + MAX_PAYLOAD_OVERHEAD);
            assert!(data_frame < config.max_gossip_size(ed25519::Signature::SIZE));
            let (mut network, mut oracle) = Network::new(context.child("network"), config);

            // Register peers
            oracle.track(0, keyed_peers(addresses.clone()));

            // Register basic application
            let (mut sender, _) = network.register(0, Quota::per_second(NZU32!(10)));

            // Wait to connect to all peers, and then send messages to everyone
            network.start();

            // Create a random message above the limit that fits the frame sized for peer gossip
            let mut msg = vec![0u8; Widen::<usize>::widen(max_message_size) + 1];
            context.fill_bytes(&mut msg[..]);

            // Send message
            let recipient = Recipients::One(addresses[1].clone());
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
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses = signers
                .iter()
                .map(|signer| signer.public_key())
                .collect::<Vec<_>>();
            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Create network for peer 0
            let signer0 = signers[0].clone();
            let config0 = Config::test(
                signer0.clone(),
                socket0,
                vec![(signers[1].public_key(), socket1.into())],
                1_024 * 1_024, // 1MB
            );
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            let (mut sender0, _receiver0) = network0.register(0, Quota::per_minute(NZU32!(1)));
            network0.start();

            // Create network for peer 1
            let signer1 = signers[1].clone();
            let config1 = Config::test(
                signer1.clone(),
                socket1,
                vec![(signers[0].public_key(), socket0.into())],
                1_024 * 1_024, // 1MB
            );
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            oracle1.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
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
            let sent = sender0.send(Recipients::One(addresses[1].clone()), msg, true);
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
            let config = Config::test(
                peer0.0,
                peer0.2,
                vec![(peer0.1.clone(), peer0.2.into())],
                1_024 * 1_024,
            );
            let (network, mut oracle) = Network::new(context.child("network"), config);
            network.start();

            // Subscribe to peer sets
            let mut subscription = oracle.subscribe().await;

            // Register initial peer set
            let set10: Set<_> = nodes
                .iter()
                .take(2)
                .map(|(_, pk, _)| pk.clone())
                .try_collect()
                .unwrap();
            oracle.track(10, keyed_peers(set10.clone()));
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 10);
            assert_eq!(update.latest.primary, set10);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary, set10);
            assert!(update.all.secondary.is_empty());

            // Register old peer sets (ignored)
            let set9: Set<_> = nodes
                .iter()
                .skip(2)
                .map(|(_, pk, _)| pk.clone())
                .try_collect()
                .unwrap();
            oracle.track(9, keyed_peers(set9.clone()));

            // Add new peer set
            let set11: Set<_> = nodes
                .iter()
                .skip(4)
                .map(|(_, pk, _)| pk.clone())
                .try_collect()
                .unwrap();
            oracle.track(11, keyed_peers(set11.clone()));
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 11);
            assert_eq!(update.latest.primary, set11);
            assert!(update.latest.secondary.is_empty());
            let all_keys: Set<_> = set10
                .into_iter()
                .chain(set11.into_iter())
                .try_collect()
                .unwrap();
            assert_eq!(update.all.primary, all_keys);
            assert!(update.all.secondary.is_empty());
        });
    }

    /// Stopping a connected network shuts down both halves of its live peers.
    #[test_traced]
    fn test_graceful_shutdown() {
        let base_port = 3000;
        let n: usize = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses = signers
                .iter()
                .map(|signer| signer.public_key())
                .collect::<Vec<_>>();

            // Create networks for all peers
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);
                let port = base_port + i as u16;

                // Create bootstrappers (everyone connects to peer 0)
                let mut bootstrappers = Vec::new();
                if i > 0 {
                    bootstrappers.push((
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port).into(),
                    ));
                }

                let signer = signer.clone();
                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    bootstrappers,
                    1_024 * 1_024, // 1MB
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));
                network.start();

                peer_context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    move |context| async move {
                        // Wait to connect to at least one other peer (except for peer 0 which is the bootstrapper)
                        let expected_connections = if i == 0 { n - 1 } else { 1 };

                        // Send a message
                        let msg = signer.public_key();
                        loop {
                            let sent = sender.send(Recipients::All, msg.as_ref().to_vec(), true);
                            if sent.len() >= expected_connections {
                                break;
                            }
                            context.sleep(Duration::from_millis(100)).await;
                        }

                        // Signal that this peer is connected
                        complete_sender.send(()).await.unwrap();

                        // Keep receiving messages until shutdown
                        select_loop! {
                            context,
                            on_stopped => {},
                            Ok(_) = receiver.recv() else break => {},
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

            // Exercise shutdown with live connections in both directions.
            for half in ["sender", "receiver"] {
                let name = format!("peer_network_spawner_peer_{half}");
                assert!(tasks_running(&metrics_before, &name).is_some_and(|n| n > 0));
            }

            // Trigger graceful shutdown.
            context.child("shutdown").spawn(move |context| async move {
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

            // Include the peer tasks and their children in the shutdown check.
            assert_eq!(count_running_tasks(&context, "peer_network"), 0);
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

            // Create network for peer0 (self)
            let config = Config::test(
                signer,
                self_addr,
                vec![], // No bootstrappers
                1_024 * 1_024,
            );
            let (network, mut oracle) = Network::new(context.child("network"), config);
            network.start();

            // Subscribe to peer sets
            let mut subscription = oracle.subscribe().await;

            // Register a peer set that does NOT include self
            let peer_set: Set<_> = [other_pk.clone()].try_into().unwrap();
            oracle.track(1, keyed_peers(peer_set.clone()));

            // Receive subscription notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(update.latest.primary.len(), 1);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary.len(), 1);
            assert!(update.all.secondary.is_empty());

            // Self should NOT be in the latest set
            assert!(
                update.latest.primary.position(&self_pk).is_none(),
                "latest set should not include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "latest set should include other"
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
            let peer_set: Set<_> = [self_pk.clone(), other_pk.clone()].try_into().unwrap();
            oracle.track(2, keyed_peers(peer_set.clone()));

            // Receive subscription notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);
            assert_eq!(update.latest.primary.len(), 2);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary.len(), 2);
            assert!(update.all.secondary.is_empty());

            // Both peers should be in the latest set
            assert!(
                update.latest.primary.position(&self_pk).is_some(),
                "latest set should include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "latest set should include other"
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
    fn test_dns_bootstrapper_resolution() {
        let base_port = 3000;
        let n: usize = 3;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses = signers
                .iter()
                .map(|signer| signer.public_key())
                .collect::<Vec<_>>();

            // Register DNS mapping for the bootstrapper (peer 0)
            let bootstrapper_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            context.resolver_register("boot.local", Some(vec![bootstrapper_ip]));

            // Create networks
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, signer) in signers.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);
                let port = base_port + i as u16;

                // Create bootstrappers, using DNS for non-zero peers
                let bootstrappers = if i > 0 {
                    vec![(
                        addresses[0].clone(),
                        Ingress::Dns {
                            host: hostname!("boot.local"),
                            port: base_port,
                        },
                    )]
                } else {
                    vec![]
                };

                // Create network
                let signer = signer.clone();
                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    bootstrappers,
                    1_024 * 1_024,
                );
                let (mut network, mut oracle) = Network::new(context.child("network"), config);

                // Register peers
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                // Register channel
                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));

                network.start();

                // Send/Receive messages
                context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    let addresses = addresses.clone();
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
                        let msg = signer.public_key();
                        let sender = context.child("sender").spawn(move |context| async move {
                            loop {
                                let mut recipients = addresses.clone();
                                recipients.remove(i);
                                recipients.sort();

                                loop {
                                    let mut sent =
                                        sender.send(Recipients::All, msg.as_ref().to_vec(), true);
                                    if sent.len() != recipients.len() {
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
                            sender = sender => {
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
    fn test_dns_resolution_failure_then_success() {
        let base_port = 3100;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create 2 peers
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let signer1 = ed25519::PrivateKey::from_seed(1);
            let addresses = vec![signer0.public_key(), signer1.public_key()];

            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Do not register the DNS mapping yet, so peer 1 fails to resolve

            // Create network for peer 0 (bootstrapper, no DNS)
            let config0 = Config::test(signer0.clone(), socket0, vec![], 1_024 * 1_024);
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            let (mut sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Create network for peer 1 with DNS bootstrapper
            let config1 = Config::test(
                signer1.clone(),
                socket1,
                vec![(
                    signer0.public_key(),
                    Ingress::Dns {
                        host: hostname!("boot.local"),
                        port: base_port,
                    },
                )],
                1_024 * 1_024,
            );
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            oracle1.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            let (mut sender1, mut receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            // Wait a bit. Peer 1 should fail to connect because DNS is not registered.
            context.sleep(Duration::from_secs(2)).await;

            // Verify peer 0 cannot send to peer 1 yet
            let checked = sender0.check(Recipients::All).unwrap();
            assert!(
                checked.recipients().is_empty(),
                "should not be connected yet"
            );

            // Now register the DNS mapping
            context.resolver_register("boot.local", Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));

            // Wait for peer 1 to connect via DNS resolution
            let pk0 = signer0.public_key();
            let pk1 = signer1.public_key();
            let msg0 = pk0.to_vec();
            let msg1 = pk1.to_vec();

            // Spawn receiver tasks
            let (done_sender, mut done_receiver) = mpsc::channel::<()>(2);
            let done0 = done_sender.clone();
            let pk1_clone = pk1.clone();
            context
                .child("recv")
                .with_attribute("index", 0)
                .spawn(move |_| async move {
                    let (sender, message) = receiver0.recv().await.unwrap();
                    assert_eq!(sender, pk1_clone);
                    assert_eq!(message, msg1.as_slice());
                    done0.send(()).await.unwrap();
                });
            let done1 = done_sender.clone();
            let pk0_clone = pk0.clone();
            context
                .child("recv")
                .with_attribute("index", 1)
                .spawn(move |_| async move {
                    let (sender, message) = receiver1.recv().await.unwrap();
                    assert_eq!(sender, pk0_clone);
                    assert_eq!(message, msg0.as_slice());
                    done1.send(()).await.unwrap();
                });

            let mut received = 0;
            while received < 2 {
                let sent0 = sender0.send(Recipients::One(pk1.clone()), pk0.as_ref().to_vec(), true);
                let sent1 = sender1.send(Recipients::One(pk0.clone()), pk1.as_ref().to_vec(), true);
                assert!(!sent0.is_empty());
                assert!(!sent1.is_empty());

                select! {
                    done = done_receiver.recv() => {
                        done.expect("receiver task stopped");
                        received += 1;
                    },
                    _ = context.sleep(Duration::from_millis(100)) => {},
                }
            }
        });
    }

    /// Helper to run DNS connectivity test with a specific seed and return auditor state.
    fn run_dns_connectivity(seed: u64) -> String {
        let base_port = 3400;
        let n: usize = 3;

        let executor = deterministic::Runner::seeded(seed);
        executor.start(|context| async move {
            // Create peers
            let mut signers = Vec::new();
            for i in 0..n {
                signers.push(ed25519::PrivateKey::from_seed(i as u64));
            }
            let addresses = signers
                .iter()
                .map(|signer| signer.public_key())
                .collect::<Vec<_>>();

            // Register DNS mappings
            let bootstrapper_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            context.resolver_register("boot.local", Some(vec![bootstrapper_ip]));

            // Create networks
            let (complete_sender, mut complete_receiver) = mpsc::channel(n);
            for (i, signer) in signers.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);
                let port = base_port + i as u16;

                // Use DNS for bootstrapper
                let bootstrappers = if i > 0 {
                    vec![(
                        addresses[0].clone(),
                        Ingress::Dns {
                            host: hostname!("boot.local"),
                            port: base_port,
                        },
                    )]
                } else {
                    vec![]
                };

                let signer = signer.clone();
                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    bootstrappers,
                    1_024 * 1_024,
                );
                let (mut network, mut oracle) = Network::new(context.child("network"), config);
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
                let (mut sender, mut receiver) =
                    network.register(0, Quota::per_second(NZU32!(100)));
                network.start();

                context.child("agent").spawn({
                    let complete_sender = complete_sender.clone();
                    let addresses = addresses.clone();
                    move |context| async move {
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

                        let msg = signer.public_key();
                        let sender = context.child("sender").spawn(move |context| async move {
                            loop {
                                let mut recipients = addresses.clone();
                                recipients.remove(i);
                                recipients.sort();

                                loop {
                                    let mut sent =
                                        sender.send(Recipients::All, msg.as_ref().to_vec(), true);
                                    if sent.len() != recipients.len() {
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
                            sender = sender => {
                                panic!("sender exited: {sender:?}")
                            },
                        }
                    }
                });
            }

            for _ in 0..n {
                complete_receiver.recv().await.unwrap();
            }

            context.auditor().state()
        })
    }

    #[test_traced]
    fn test_dns_resolution_determinism() {
        // Run same test twice with same seed
        let state1 = run_dns_connectivity(42);
        let state2 = run_dns_connectivity(42);
        assert_eq!(state1, state2, "DNS resolution should be deterministic");
    }

    #[test_traced]
    fn test_dns_resolving_to_private_ip_not_dialed() {
        // Test that when allow_private_ips=false, DNS addresses that resolve
        // to private IPs are not dialed.
        let base_port = 3300;
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer0 = ed25519::PrivateKey::from_seed(0);
            let signer1 = ed25519::PrivateKey::from_seed(1);

            let socket0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);
            let socket1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port + 1);

            // Register DNS mapping that resolves to localhost (private IP)
            context.resolver_register("boot.local".to_string(), Some(vec![socket0.ip()]));

            let addresses: Vec<_> = vec![signer0.public_key(), signer1.public_key()];

            // Create peer 0 (bootstrapper) with allow_private_ips=true
            let mut config0 = Config::test(signer0.clone(), socket0, vec![], 1_024 * 1_024);
            config0.allow_private_ips = true;
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            let (_sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Create peer 1 with allow_private_ips=false using DNS bootstrapper
            let bootstrappers = vec![(
                signer0.public_key(),
                Ingress::Dns {
                    host: hostname!("boot.local"),
                    port: base_port,
                },
            )];
            let mut config1 = Config::test(signer1.clone(), socket1, bootstrappers, 1_024 * 1_024);
            config1.allow_private_ips = false; // This should prevent dialing the private IP
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            oracle1.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            let (mut sender1, _receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            // Wait for a period during which peer 1 would normally connect
            context.sleep(Duration::from_secs(5)).await;

            // Sending from peer 1 should reach no one, since private IPs are blocked
            let checked = sender1.check(Recipients::All).unwrap();
            assert!(
                checked.recipients().is_empty(),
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
            let base_port = 3400;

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

                let addresses: Vec<_> = vec![signer0.public_key(), signer1.public_key()];

                // Create peer 0 with peer 1 as DNS bootstrapper
                let bootstrappers0 = vec![(
                    signer1.public_key(),
                    Ingress::Dns {
                        host: hostname!("peer-1.local"),
                        port: base_port + 1,
                    },
                )];
                let config0 = Config::test(signer0.clone(), socket0, bootstrappers0, 1_024 * 1_024);
                let (mut network0, mut oracle0) =
                    Network::new(context.child("peer").with_attribute("index", 0), config0);
                oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
                let (_sender0, mut receiver0) =
                    network0.register(0, Quota::per_second(NZU32!(100)));
                network0.start();

                // Create peer 1 with peer 0 as DNS bootstrapper
                let bootstrappers1 = vec![(
                    signer0.public_key(),
                    Ingress::Dns {
                        host: hostname!("peer-0.local"),
                        port: base_port,
                    },
                )];
                let config1 = Config::test(signer1.clone(), socket1, bootstrappers1, 1_024 * 1_024);
                let (mut network1, mut oracle1) =
                    Network::new(context.child("peer").with_attribute("index", 1), config1);
                oracle1.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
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

    /// Waits until peer `to` has received a message from every other peer. Each other peer sends
    /// its key to `to` at once and again every 100 ms until its message arrives, because a message
    /// sent on a connection that closes right after, as when two peers dial each other at once,
    /// may be dropped.
    async fn receive_from_all(
        context: &deterministic::Context,
        signers: &[ed25519::PrivateKey],
        senders: &mut [Option<channels::Sender<ed25519::PublicKey, deterministic::Context>>],
        receiver: &mut channels::Receiver<ed25519::PublicKey>,
        to: usize,
    ) {
        let mut received = HashSet::new();
        let mut retry = context.current();
        while received.len() < signers.len() - 1 {
            if context.current() >= retry {
                for (i, sender) in senders.iter_mut().enumerate() {
                    let key = signers[i].public_key();
                    if i == to || received.contains(&key) {
                        continue;
                    }
                    let _ = sender.as_mut().unwrap().send(
                        Recipients::One(signers[to].public_key()),
                        key.as_ref().to_vec(),
                        true,
                    );
                }
                retry = context.current() + Duration::from_millis(100);
            }
            select! {
                message = receiver.recv() => {
                    let (sender, message): (ed25519::PublicKey, _) = message.unwrap();
                    assert_eq!(message, sender.as_ref());
                    received.insert(sender);
                },
                _ = context.sleep_until(retry) => {},
            }
        }
    }

    #[test_traced]
    fn test_many_peer_restart_with_new_address() {
        let base_port = 7500;
        let n = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let signers: Vec<_> = (0..n)
                .map(|i| ed25519::PrivateKey::from_seed(i as u64))
                .collect();
            let addresses: Vec<_> = signers.iter().map(|signer| signer.public_key()).collect();

            // Track senders/receivers/handles across restarts
            let mut senders: Vec<Option<channels::Sender<_, _>>> = (0..n).map(|_| None).collect();
            let mut receivers: Vec<Option<channels::Receiver<_>>> = (0..n).map(|_| None).collect();
            let mut handles: Vec<Option<Handle<()>>> = (0..n).map(|_| None).collect();

            // Track port allocations (updated on restart)
            let mut ports: Vec<u16> = (0..n).map(|i| base_port + i as u16).collect();

            // Create networks for all peers (peer 0 is bootstrapper)
            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);

                // Non-bootstrapper peers point to peer 0
                let mut bootstrappers = Vec::new();
                if i > 0 {
                    bootstrappers.push((
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
                    ));
                }

                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[i]),
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[i] = Some(sender);
                receivers[i] = Some(receiver);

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
            for (to, receiver) in receivers.iter_mut().enumerate() {
                let receiver = receiver.as_mut().unwrap();
                receive_from_all(&context, &signers, &mut senders, receiver, to).await;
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

                    // Restart the peer with new port (uses bootstrapper for discovery)
                    let peer_context = context
                        .child("peer_round")
                        .with_attribute("index", restart_peer_idx)
                        .with_attribute("round", round);
                    let bootstrappers = vec![(
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
                    )];
                    let config = Config::test(
                        signers[restart_peer_idx].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), new_port),
                        bootstrappers,
                        MAX_MESSAGE_SIZE,
                    );
                    let (mut network, mut oracle) =
                        Network::new(peer_context.child("network"), config);

                    // Register peer set
                    oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                    let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                    senders[restart_peer_idx] = Some(sender);
                    receivers[restart_peer_idx] = Some(receiver);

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

                    // Verify the restarted peer receives messages from all others
                    let receiver = receivers[restart_peer_idx].as_mut().unwrap();
                    receive_from_all(&context, &signers, &mut senders, receiver, restart_peer_idx)
                        .await;
                }
            }

            assert_no_rate_limiting(&context.encode());
        });
    }

    #[test_traced]
    fn test_simultaneous_peer_restart() {
        let base_port = 7700;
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

            // Track senders/receivers/handles across restarts
            let mut senders: Vec<Option<channels::Sender<_, _>>> = (0..n).map(|_| None).collect();
            let mut receivers: Vec<Option<channels::Receiver<_>>> = (0..n).map(|_| None).collect();
            let mut handles: Vec<Option<Handle<()>>> = (0..n).map(|_| None).collect();

            // Create networks for all peers (peer 0 is bootstrapper)
            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);

                // Non-bootstrapper peers point to peer 0
                let mut bootstrappers = Vec::new();
                if i > 0 {
                    bootstrappers.push((
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
                    ));
                }

                let config = Config::test(
                    signer.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[i]),
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[i] = Some(sender);
                receivers[i] = Some(receiver);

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

            // Shutdown all non-bootstrapper peers simultaneously.
            //
            // We keep the bootstrapper (peer 0) alive to exercise the case
            // where multiple peers churn at once.
            let restart_peers: Vec<usize> = (1..n).collect();
            for &idx in &restart_peers {
                if let Some(handle) = handles[idx].take() {
                    handle.abort();
                }
                senders[idx] = None;
                receivers[idx] = None;
                // Allocate new ports for restarted peers
                ports[idx] = base_port + 100 + idx as u16;
            }

            // Wait for connections to be detected as closed
            context.sleep(Duration::from_secs(2)).await;

            // Restart all peers with new ports (uses bootstrapper for discovery)
            for &idx in &restart_peers {
                let peer_context = context.child("peer_restarted").with_attribute("index", idx);
                let bootstrappers = vec![(
                    addresses[0].clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
                )];
                let config = Config::test(
                    signers[idx].clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[idx]),
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                // Register peer set
                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[idx] = Some(sender);
                receivers[idx] = Some(receiver);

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

            // Verify each peer can receive from all others after restart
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
    fn test_peer_restart_with_new_address_must_dial() {
        let base_port = 3600;
        let n: usize = 5;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let signers: Vec<_> = (0..n)
                .map(|i| ed25519::PrivateKey::from_seed(i as u64))
                .collect();
            let addresses: Vec<_> = signers.iter().map(|signer| signer.public_key()).collect();

            // Track all senders/receivers/handles across restarts
            let mut senders: Vec<Option<channels::Sender<_, _>>> = (0..n).map(|_| None).collect();
            let mut receivers: Vec<Option<channels::Receiver<_>>> = (0..n).map(|_| None).collect();
            let mut handles: Vec<Option<Handle<()>>> = (0..n).map(|_| None).collect();

            // Track port allocations for each peer (updated on restart)
            let mut ports: Vec<u16> = (0..n).map(|i| base_port + i as u16).collect();

            // Peer 2 will advertise a WRONG dialable address (unreachable IP)
            // All other peers advertise correct addresses
            // This means when peer 1 restarts, it CANNOT dial peer 2 (wrong address)
            // Peer 2 must dial peer 1 to reconnect
            let wrong_ip = IpAddr::V4(Ipv4Addr::new(10, 255, 255, 1)); // Unreachable IP
            let wrong_address_peer_idx = 2;

            for (i, signer) in signers.iter().enumerate() {
                let peer_context = context.child("peer").with_attribute("index", i);
                let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[i]);

                // Peer 2 advertises wrong IP, others advertise correct addresses
                let dialable_addr: Ingress = if i == wrong_address_peer_idx {
                    SocketAddr::new(wrong_ip, ports[i]).into()
                } else {
                    listen_addr.into()
                };

                // Create bootstrappers (everyone connects to peer 0)
                let mut bootstrappers = Vec::new();
                if i > 0 {
                    bootstrappers.push((
                        addresses[0].clone(),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
                    ));
                }

                let mut config =
                    Config::test(signer.clone(), listen_addr, bootstrappers, 1_024 * 1_024);
                config.dialable = dialable_addr;

                let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

                oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

                let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
                senders[i] = Some(sender);
                receivers[i] = Some(receiver);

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
                    let (sender, message) = receiver.recv().await.unwrap();
                    assert_eq!(message, sender.as_ref());
                    received.insert(sender);
                }
            }

            // Restart peer 1 with a new port
            // After restart, peer 1 can dial peers 0, 3, 4 (correct addresses)
            // but CANNOT dial peer 2 (wrong address).
            // Peer 2 must dial peer 1 to reconnect (after learning peer 1's new address
            // through gossip from the bootstrapper).
            let restart_peer_idx = 1;
            let new_port = base_port + 100;
            ports[restart_peer_idx] = new_port;

            // Abort the peer's network
            if let Some(handle) = handles[restart_peer_idx].take() {
                handle.abort();
            }
            senders[restart_peer_idx] = None;
            receivers[restart_peer_idx] = None;

            // Restart the peer with a NEW port and CORRECT dialable address
            let peer_context = context
                .child("peer_restarted")
                .with_attribute("index", restart_peer_idx);
            let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), new_port);
            let bootstrappers = vec![(
                addresses[0].clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]).into(),
            )];

            let config = Config::test(
                signers[restart_peer_idx].clone(),
                listen_addr,
                bootstrappers,
                1_024 * 1_024,
            );

            let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

            oracle.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

            let (sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
            senders[restart_peer_idx] = Some(sender);
            receivers[restart_peer_idx] = Some(receiver);

            let handle = network.start();
            handles[restart_peer_idx] = Some(handle);

            // Wait for the restarted peer to reconnect to all other peers
            // For peer 2 (wrong address), this MUST happen via:
            // 1. Restarted peer dials peer 0 (bootstrapper)
            // 2. Peer 0 gossips restarted peer's new address to peer 2
            // 3. Peer 2 dials the restarted peer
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
                let (sender, message) = restarted_receiver.recv().await.unwrap();
                assert_eq!(message, sender.as_ref());
                received.insert(sender);
            }

            assert_no_rate_limiting(&context.encode());
        });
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
            let addresses: Vec<_> = vec![
                signer0.public_key(),
                signer1.public_key(),
                signer2.public_key(),
            ];

            // Start peer 0 with duplicate bootstrapper addresses.
            // Both peer 1 (honest) and peer 2 (spoofed) advertise socket1.
            let config0 = Config::test(
                signer0.clone(),
                socket0,
                vec![
                    (signer1.public_key(), socket1.into()),
                    (signer2.public_key(), socket1.into()),
                ],
                MAX_MESSAGE_SIZE,
            );
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            let (mut sender0, _receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

            // Wait for connection attempts.
            context.sleep(Duration::from_secs(30)).await;

            // Peer 0 can't send to anyone yet.
            let checked = sender0.check(Recipients::All).unwrap();
            assert!(checked.recipients().is_empty());

            // Start peer 1 with a wrong bootstrapper address for peer 0 so peer 0 must dial peer 1.
            let config1 = Config::test(
                signer1.clone(),
                socket1,
                vec![(signer0.public_key(), wrong_socket0.into())],
                MAX_MESSAGE_SIZE,
            );
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            let (_sender1, mut receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            oracle1.track(0, keyed_peers(Set::try_from(addresses).unwrap()));

            // Wait for connections to be made.
            context.sleep(Duration::from_secs(30)).await;

            // Peer 0 should eventually connect to the honest peer 1 at socket1.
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
        // Ensure different dial orders are explored by running with different seeds.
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
            let addresses: Vec<_> = vec![
                signer0.public_key(),
                signer1.public_key(),
                signer2.public_key(),
            ];

            // Start peer 0 with duplicate bootstrapper addresses.
            // Both peer 1 (honest) and peer 2 (spoofed) advertise socket1.
            let config0 = Config::test(
                signer0.clone(),
                socket0,
                vec![
                    (signer1.public_key(), socket1.into()),
                    (signer2.public_key(), socket1.into()),
                ],
                MAX_MESSAGE_SIZE,
            );
            let (mut network0, mut oracle0) =
                Network::new(context.child("peer").with_attribute("index", 0), config0);
            let (mut sender0, mut receiver0) = network0.register(0, Quota::per_second(NZU32!(100)));
            network0.start();

            // Start peer 2 with a spoofed advertised address (socket1) but listening on socket2.
            // This keeps peer 0 and peer 2 connected while preserving the duplicate-address condition.
            let mut config2 = Config::test(
                signer2.clone(),
                socket2,
                vec![(signer0.public_key(), socket0.into())],
                MAX_MESSAGE_SIZE,
            );
            config2.dialable = socket1.into();
            let (mut network2, mut oracle2) =
                Network::new(context.child("peer").with_attribute("index", 2), config2);
            let (_sender2, mut receiver2) = network2.register(0, Quota::per_second(NZU32!(100)));
            network2.start();

            oracle0.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));
            oracle2.track(0, keyed_peers(Set::try_from(addresses.clone()).unwrap()));

            // Wait for initial connections.
            context.sleep(Duration::from_secs(30)).await;

            // Peer 0 can send to peer 2.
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

            // Start peer 1 (honest peer on the duplicated address).
            // Use a wrong bootstrapper for peer 0 so peer 1 doesn't connect first.
            let config1 = Config::test(
                signer1.clone(),
                socket1,
                vec![(signer0.public_key(), wrong_socket0.into())],
                MAX_MESSAGE_SIZE,
            );
            let (mut network1, mut oracle1) =
                Network::new(context.child("peer").with_attribute("index", 1), config1);
            let (mut sender1, _receiver1) = network1.register(0, Quota::per_second(NZU32!(100)));
            network1.start();

            oracle1.track(0, keyed_peers(Set::try_from(addresses).unwrap()));

            // Wait for full connectivity to peer 1.
            context.sleep(Duration::from_secs(30)).await;

            // Peer 1 should eventually connect to both peer 0 and peer 2.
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
                // May have buffered messages from the initial connectivity check.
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

    #[test_traced]
    fn test_operations_after_shutdown_do_not_panic() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = ed25519::PrivateKey::from_seed(0);
            let address = signer.public_key();

            let peer_context = context.child("peer");
            let config = Config::test(
                signer.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000),
                vec![],
                MAX_MESSAGE_SIZE,
            );
            let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

            // Register channel and peer set
            let (mut sender, _receiver) = network.register(0, Quota::per_second(NZU32!(100)));
            let peers: Set<ed25519::PublicKey> = vec![address.clone()].try_into().unwrap();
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
            let _ = sender.send(Recipients::All, address.as_ref().to_vec(), true);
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
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000),
                vec![],
                MAX_MESSAGE_SIZE,
            );
            let (mut network, mut oracle) = Network::new(peer_context.child("network"), config);

            // Register channel and peer set
            let (_, _) = network.register(0, Quota::per_second(NZU32!(100)));
            let peers: Set<ed25519::PublicKey> = vec![signer.public_key()].try_into().unwrap();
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

    #[test]
    fn test_broadcast_slow_peer_no_blocking() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create router
            let cfg = RouterConfig {
                mailbox_size: NZUsize!(1),
            };
            let (router, mailbox) =
                RouterActor::<_, ed25519::PublicKey>::new(context.child("router"), cfg);
            let messenger = RouterMessenger::unbound();
            messenger.bind(mailbox.clone());

            // Create channels for the router
            let channels =
                channels::Channels::new(messenger.clone(), MAX_MESSAGE_SIZE, NZUsize!(2));
            let _handle = router.start(channels);

            // Register peer 1 with a small relay buffer and keep the receivers
            // alive without draining them.
            let slow_peer = ed25519::PrivateKey::from_seed(0).public_key();
            let (slow_relay, _slow_receivers) =
                Relay::new(context.child("slow_relay"), NZUsize!(10));
            assert!(
                mailbox
                    .ready(slow_peer.clone(), 0, slow_relay)
                    .await
                    .is_some(),
                "Failed to register slow peer"
            );

            // Register peer 2 with large buffer
            let fast_peer = ed25519::PrivateKey::from_seed(1).public_key();
            let (fast_relay, mut fast_receivers) =
                Relay::new(context.child("fast_relay"), NZUsize!(100));
            assert!(
                mailbox
                    .ready(fast_peer.clone(), 0, fast_relay)
                    .await
                    .is_some(),
                "Failed to register fast peer"
            );

            let message = IoBuf::from(vec![0u8; 100]);

            // Send enough messages to fill slow_peer's buffer and then force
            // one slow-peer drop. The fast peer should still receive every
            // broadcast.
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

    const GOSSIP_NAMESPACE: NonEmptyBytes<'_> = NonEmptyBytes!(b"gossip");
    const GOSSIP_MESSAGE: &[u8] = b"message";

    /// A keyed suite verifies under the name itself. A named suite verifies under the key
    /// it assigns to that name.
    #[test]
    fn test_identity_verifies_under_the_suite_key() {
        // Give one public key both a keyed suite and a named suite.
        let signer = ed25519::PrivateKey::from_seed(0);
        let key = signer.public_key();
        let keyed = SakeCupsSuite::keyed::<ed25519::PublicKey, _, Blake3>(
            sake::X25519,
            sake::KeyedVersion::V1,
            cups::Version::V1,
        );
        let labeled =
            SakeCupsSuite::named::<_, _, Blake3>(key.clone(), sake::X25519, 0, cups::Version::V1);
        let other = SakeCupsSuite::named::<_, _, Blake3>(
            ed25519::PrivateKey::from_seed(1).public_key(),
            sake::X25519,
            0,
            cups::Version::V1,
        );

        // A peer named by its key verifies under a keyed suite.
        let identity: Identity<_> =
            Identity::new(key.clone()).with::<Blake3>(signer.clone(), sake::X25519);
        let signature = Records::sign(&identity, &keyed, GOSSIP_NAMESPACE, GOSSIP_MESSAGE).unwrap();
        let verify = |name, suite| {
            Records::verify(
                &identity,
                name,
                suite,
                GOSSIP_NAMESPACE,
                GOSSIP_MESSAGE,
                signature.as_ref(),
            )
        };
        assert!(verify(&key, &keyed));

        // A label verifies under the key its suite carries and under no other, and never under
        // the key the label encodes.
        let label = ed25519::PrivateKey::from_seed(2).public_key();
        assert!(!verify(&label, &keyed));
        assert!(verify(&label, &labeled));
        assert!(!verify(&label, &other));

        // A handshake signature cannot verify as an address record signature.
        let summary = Transcript::<Blake3>::new(GOSSIP_NAMESPACE.get(), Framing::V1).summarize();
        let signature = summary.sign(&signer);
        assert!(summary.verify(&key, &signature));
        let signature = signature.encode();
        for suite in [&keyed, &labeled] {
            assert!(!Records::verify(
                &identity,
                &key,
                suite,
                GOSSIP_NAMESPACE,
                summary.as_ref(),
                &signature
            ));
        }
        let Signatures::Both { verify_keyed, .. } =
            Records::<_, SakeCupsSuite>::signatures(&identity)
        else {
            panic!("expected keyed and named signatures");
        };
        assert!(!verify_keyed(
            &key,
            GOSSIP_NAMESPACE,
            summary.as_ref(),
            &signature
        ));

        // A secp256r1 name is not the encoding of an Ed25519 key.
        let name = standard::PrivateKey::from_seed(0).public_key();
        let identity: Identity<_> =
            Identity::new(name.clone()).with::<Blake3>(signer, sake::X25519);
        assert!(matches!(
            Records::<_, SakeCupsSuite>::signatures(&identity),
            Signatures::NamedOnly { .. }
        ));
        let signature =
            Records::sign(&identity, &labeled, GOSSIP_NAMESPACE, GOSSIP_MESSAGE).unwrap();
        let verify = |suite| {
            Records::verify(
                &identity,
                &name,
                suite,
                GOSSIP_NAMESPACE,
                GOSSIP_MESSAGE,
                signature.as_ref(),
            )
        };
        assert!(!verify(&keyed));
        assert!(verify(&labeled));
    }

    #[test]
    fn signed_entry_address_records_follow_the_selected_key() {
        // Keep the first key after installing a new default under the same scheme.
        let peers = MultiPeers::new(1, 4200);
        let key = ed25519::PrivateKey::from_seed(10);
        let next = ed25519::PrivateKey::from_seed(11);
        let local = peers.signed(0, [key.clone(), next.clone()]);
        let entry = local.signed::<ed25519::PublicKey, Blake3>(3);
        let own = entry.suite(&key.public_key());
        let identity = local.identity();
        let signature = Records::sign(identity, &own, GOSSIP_NAMESPACE, GOSSIP_MESSAGE).unwrap();

        // The address signature must verify only under the selected key.
        let verify = |suite: &signed::Suite| {
            Records::verify(
                identity,
                &local.name(),
                suite,
                GOSSIP_NAMESPACE,
                GOSSIP_MESSAGE,
                signature.as_ref(),
            )
        };
        assert!(verify(&own));
        assert!(!verify(&entry.suite(&next.public_key())));
    }

    /// Applies the timing of [Config::test] to `config`.
    fn tune<U: Upgrader>(config: &mut Config<U>) {
        config.peer_connection_cooldown = Duration::from_millis(250);
        config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
        config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
        config.dial_frequency = NZDuration!(Duration::from_millis(200));
        config.gossip_bit_vec_frequency = NZDuration!(Duration::from_secs(1));
        config.block_duration = Duration::from_mins(1);
    }

    /// Returns the local address at `port`.
    fn local_address(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    /// Starts `network` with a channel on which it sends `stage` to every peer once a second,
    /// and returns that channel's receiver.
    fn broadcast<E, U>(
        context: &deterministic::Context,
        mut network: Network<E, U>,
        stage: Arc<AtomicU8>,
    ) -> channels::Receiver<U::Name>
    where
        E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics,
        U: Upgrader,
        U::Suite: Suite,
    {
        let (mut sender, receiver) = network.register(0, Quota::per_second(NZU32!(100)));
        network.start();
        context
            .child("broadcaster")
            .spawn(move |context| async move {
                loop {
                    let message = IoBuf::from(vec![stage.load(Ordering::Relaxed)]);
                    let _ = sender.send(Recipients::All, message, true);
                    context.sleep(Duration::from_secs(1)).await;
                }
            });
        receiver
    }

    /// Waits until `receiver` has heard `stage` from every one of `peers`.
    async fn hear_from<P: Array>(receiver: &mut channels::Receiver<P>, peers: &[P], stage: u8) {
        let mut heard = HashSet::new();
        while !peers.iter().all(|peer| heard.contains(peer)) {
            let (from, message) = receiver.recv().await.unwrap();
            if message.as_ref() == [stage] {
                heard.insert(from);
            }
        }
    }

    /// Returns when peer `index` connected to `peer`, as its tracker reports it.
    fn connected_since(
        context: &deterministic::Context,
        index: usize,
        peer: &impl Array,
    ) -> Option<u64> {
        let index = format!("index=\"{index}\"");
        let peer = format!("peer=\"{peer}\"");
        metric_samples(&context.encode(), "tracker_directory_connected")
            .find(|(labels, _)| labels.contains(&index) && labels.contains(&peer))
            .map(|(_, value)| value.parse().unwrap())
    }

    /// Returns every name of `names` but the one at `index`.
    fn others<P: Clone>(names: &[P], index: usize) -> Vec<P> {
        names
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Checks that peers whose names are labels for their keys, registered with labeled suites,
    /// discover each other through a bootstrapper and exchange messages.
    #[test_traced]
    fn test_labeled_peers_discover_each_other() {
        const PEERS: u16 = 4;
        const BASE_PORT: u16 = 3700;
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            // Name each peer by a key it does not hold.
            let keys: Vec<_> = (0..PEERS)
                .map(|i| ed25519::PrivateKey::from_seed(u64::from(i)))
                .collect();
            let names: Vec<_> = (0..PEERS)
                .map(|i| ed25519::PrivateKey::from_seed(100 + u64::from(i)).public_key())
                .collect();
            let set = Map::from_iter_dedup(
                names
                    .iter()
                    .cloned()
                    .zip(keys.iter().map(|key| key.public_key())),
            );

            // Every peer bootstraps from the first.
            let mut receivers = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);
                let handshake = Sake::new(
                    Identity::new(names[i].clone()).with::<Blake3>(key.clone(), sake::X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                );
                let upgrader = Cups::<_, ChaCha20Poly1305>::new(handshake);
                let entry = upgrader.named::<ed25519::PublicKey, _, Blake3>(
                    sake::X25519,
                    0,
                    cups::Version::V1,
                );
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(
                        names[0].clone(),
                        local_address(BASE_PORT).into(),
                        entry.suite(&keys[0].public_key()),
                    )]
                };
                let port = BASE_PORT + u16::try_from(i).unwrap();
                let mut config = Config::local(
                    upgrader,
                    b"test_namespace",
                    local_address(port),
                    local_address(port),
                    bootstrappers,
                    NZUsize!(32),
                    MAX_MESSAGE_SIZE,
                    NZUsize!(1_000),
                );
                tune(&mut config);
                let (network, mut oracle) = Network::new(context.child("network"), config);
                oracle.track(0, entry.peers(set.clone()));
                receivers.push(broadcast(&context, network, Arc::default()));
            }

            // Every peer hears from every other.
            for (i, receiver) in receivers.iter_mut().enumerate() {
                hear_from(receiver, &others(&names, i), 0).await;
            }
        });
    }

    type Secp256r1 = standard::PrivateKey;

    /// Peers on [Sake] with an Ed25519 and a secp256r1 configuration, named by their
    /// Ed25519 keys. Peer `i` listens on `base_port + i`, and every peer but the first
    /// bootstraps from the first.
    struct MultiPeers {
        base_port: u16,
        ed25519: Vec<ed25519::PrivateKey>,
        secp256r1: Vec<Secp256r1>,
    }

    impl MultiPeers {
        fn new(count: u16, base_port: u16) -> Self {
            Self {
                base_port,
                ed25519: (0..count)
                    .map(|i| ed25519::PrivateKey::from_seed(u64::from(i)))
                    .collect(),
                secp256r1: (0..count)
                    .map(|i| Secp256r1::from_seed(u64::from(i)))
                    .collect(),
            }
        }

        fn names(&self) -> Vec<ed25519::PublicKey> {
            self.ed25519.iter().map(|key| key.public_key()).collect()
        }

        /// Returns the address peer `i` listens on.
        fn address(&self, i: usize) -> SocketAddr {
            local_address(self.base_port + u16::try_from(i).unwrap())
        }

        /// Returns a set that registers every peer as named by its Ed25519 key.
        fn ed25519_set(&self) -> PeerSet<ed25519::PublicKey, SakeCupsSuite> {
            keyed_entry()
                .peers(Set::from_iter_dedup(self.names()))
                .into()
        }

        /// Returns a set that registers every name as a label for the peer's secp256r1 key, under
        /// the entry every peer's handshake runs with both configurations.
        fn secp256r1_set(&self) -> PeerSet<ed25519::PublicKey, SakeCupsSuite> {
            let entry =
                Cups::<_, ChaCha20Poly1305>::new(self.handshake(0, true))
                    .named::<standard::PublicKey, _, Blake3>(sake::X25519, 1, cups::Version::V1);
            let keys = self.secp256r1.iter().map(|key| key.public_key());
            entry
                .peers(Map::from_iter_dedup(self.names().into_iter().zip(keys)))
                .into()
        }

        /// Returns the handshake of peer `i` with its Ed25519 configuration, and its secp256r1
        /// configuration if `secp256r1` is set.
        fn handshake(&self, i: usize, secp256r1: bool) -> Sake<ed25519::PublicKey> {
            let mut identity = Identity::new(self.ed25519[i].public_key())
                .with::<Blake3>(self.ed25519[i].clone(), sake::X25519);
            if secp256r1 {
                identity = identity.with::<Blake3>(self.secp256r1[i].clone(), sake::X25519);
            }
            Sake::new(identity, Duration::from_secs(5), Duration::from_secs(10))
        }

        /// Returns the transport of peer `i` with its Ed25519 configuration and `keys` for
        /// signed records.
        fn signed<S: Signer, const K: usize>(
            &self,
            i: usize,
            keys: [S; K],
        ) -> SakeSigned<ed25519::PublicKey, ChaCha20Poly1305, Chains> {
            let mut identity = Identity::new(self.ed25519[i].public_key())
                .with::<Blake3>(self.ed25519[i].clone(), sake::X25519);
            for key in keys {
                identity = identity.with::<Blake3>(key, Signing::<Chains>::default());
            }
            let handshake = Sake::new(identity, Duration::from_secs(5), Duration::from_secs(10));
            SakeSigned::new(handshake)
        }

        /// Starts peer `i` with both configurations, as [Self::start_with] does.
        fn start(
            &self,
            context: &deterministic::Context,
            i: usize,
            dialable: SocketAddr,
            tracked: NonZeroUsize,
            stage: Arc<AtomicU8>,
        ) -> (
            Oracle<ed25519::PublicKey, SakeCupsSuite>,
            channels::Receiver<ed25519::PublicKey>,
        ) {
            self.start_with(
                context,
                i,
                (
                    Cups::<_, ChaCha20Poly1305>::new(self.handshake(i, true)),
                    keyed_suite(),
                ),
                dialable,
                tracked,
                stage,
            )
        }

        /// Starts peer `i` with the given transport and suite for reaching peer 0.
        /// It advertises `dialable`, tracks `tracked` sets and broadcasts `stage`.
        fn start_with<U: Upgrader<Name = ed25519::PublicKey>>(
            &self,
            context: &deterministic::Context,
            i: usize,
            (handshake, bootstrap): (U, U::Suite),
            dialable: SocketAddr,
            tracked: NonZeroUsize,
            stage: Arc<AtomicU8>,
        ) -> (
            Oracle<ed25519::PublicKey, U::Suite>,
            channels::Receiver<ed25519::PublicKey>,
        )
        where
            U::Suite: Suite,
        {
            let names = self.names();
            let bootstrappers = if i == 0 {
                Vec::new()
            } else {
                vec![(names[0].clone(), self.address(0).into(), bootstrap)]
            };
            let mut config = Config::local(
                handshake,
                b"test_namespace",
                self.address(i),
                dialable,
                bootstrappers,
                NZUsize!(self.ed25519.len()),
                MAX_MESSAGE_SIZE,
                NZUsize!(1_000),
            );
            tune(&mut config);
            config.tracked_peer_sets = tracked;
            let context = context.child("peer").with_attribute("index", i);
            let (network, oracle) = Network::new(context.child("network"), config);
            (oracle, broadcast(&context, network, stage))
        }
    }

    /// A newcomer can learn a peer's address only from a signed record relayed after the switch.
    #[test_traced]
    fn discovery_switches_from_cups_to_wots_c() {
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            // Keep the Ed25519 names while moving to larger ML-DSA identity signatures.
            let peers = MultiPeers::new(3, 4200);
            let names = peers.names();
            let keys = [0, 1, 2].map(ml_dsa::PrivateKey::<MlDsa65>::from_seed);
            let [first, second, newcomer] = [0, 1, 2].map(|i| peers.signed(i, [keys[i].clone()]));
            let cups = first.keyed::<ed25519::PublicKey, _, Blake3>(
                sake::X25519,
                sake::KeyedVersion::V1,
                cups::Version::V1,
            );
            let signed = first.signed::<_, Blake3>(3);

            // Only the first two nodes know the keyed set.
            let mut nodes = Vec::new();
            for (i, transport) in [first, second].into_iter().enumerate() {
                let (mut oracle, receiver) = peers.start_with(
                    &context,
                    i,
                    (transport, cups.suite(&())),
                    peers.address(i),
                    NZUsize!(1),
                    Arc::default(),
                );
                oracle.track(
                    0,
                    cups.peers(Set::from_iter_dedup(names[..2].iter().cloned())),
                );
                nodes.push((oracle, receiver));
            }
            hear_from(&mut nodes[0].1, &names[1..2], 0).await;

            // Evict the keyed set so both nodes must use the signed entry.
            let evicted_at = context.current().epoch_millis();
            let connected_since = || connected_since(&context, 0, &names[1]);
            assert!(connected_since().is_some_and(|since| since < evicted_at));
            let set = Map::from_iter_dedup(
                names
                    .iter()
                    .cloned()
                    .zip(keys.iter().map(Signer::public_key)),
            );
            for (oracle, _) in &mut nodes {
                oracle.track(1, signed.peers(set.clone()));
            }

            // The newcomer knows only node 0 and advertises an unreachable address.
            let (mut oracle, mut receiver) = peers.start_with(
                &context,
                2,
                (newcomer, signed.suite(&keys[0].public_key())),
                local_address(4299),
                NZUsize!(1),
                Arc::default(),
            );
            oracle.track(1, signed.peers(set));
            hear_from(&mut receiver, &names[..2], 0).await;

            // The first two nodes replaced their CUPS connection.
            assert!(connected_since().is_some_and(|since| since >= evicted_at));
        });
    }

    /// Gossip frames grow with the largest local signature. A key that only one peer holds must
    /// not change which batches the other peer accepts.
    #[test_traced]
    fn wots_c_batches_survive_unequal_signing_keys() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
            // Only the sender holds an ML-DSA key. No peer set uses it.
            const LIMIT: u32 = 16 * 1024;
            let peers = MultiPeers::new(2, 4200);
            let names = peers.names();
            let keys = [10, 11].map(ed25519::PrivateKey::from_seed);
            let set = Map::from_iter_dedup(
                names
                    .iter()
                    .cloned()
                    .zip(keys.iter().map(Signer::public_key)),
            );
            let mut nodes = [0, 1].map(|i| {
                let mut transport = peers.signed(i, [keys[i].clone()]);
                if i == 0 {
                    let identity = transport.identity().clone().with::<Blake3>(
                        ml_dsa::PrivateKey::<MlDsa65>::from_seed(0),
                        Signing::<Chains>::default(),
                    );
                    transport = SakeSigned::new(Sake::new(
                        identity,
                        Duration::from_secs(5),
                        Duration::from_secs(10),
                    ));
                }
                let entry = transport.signed::<_, Blake3>(3);
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    let suite = entry.suite(&keys[0].public_key());
                    vec![(names[0].clone(), peers.address(0).into(), suite)]
                };
                let mut config = Config::local(
                    transport,
                    b"test_namespace",
                    peers.address(i),
                    peers.address(i),
                    bootstrappers,
                    NZUsize!(2),
                    LIMIT,
                    NZUsize!(16),
                );
                tune(&mut config);
                let (mut network, mut oracle) =
                    Network::new(context.child("peer").with_attribute("index", i), config);
                oracle.track(0, entry.peers(set.clone()));
                let channel = network.register(0, Quota::per_second(NZU32!(1_000)));
                network.start();
                channel
            });

            // Queue one batch that fits the sender's gossip frame and not the peer's.
            let [(sender, _), (_, receiver)] = &mut nodes;
            let messages: Vec<_> = (0..8).map(|i| IoBuf::from(vec![i; 10_000])).collect();
            while sender
                .check(Recipients::All)
                .unwrap()
                .recipients()
                .is_empty()
            {
                context.sleep(Duration::from_millis(50)).await;
            }
            for message in &messages {
                assert_eq!(
                    sender.send(Recipients::All, message.clone(), false).len(),
                    1
                );
            }
            for expected in messages {
                let (from, message) = receiver.recv().await.unwrap();
                assert_eq!(from, names[0]);
                assert_eq!(message, expected);
            }
        });
    }

    /// Checks gossip on a [Sake] with an Ed25519 and a secp256r1 configuration. Peers named
    /// by their Ed25519 keys connect under a set of Ed25519 suites, then register a later set
    /// of secp256r1 suites for the same names. A peer that tracks only the later set, at an
    /// address the others cannot dial, learns their addresses through its bootstrapper and
    /// connects to each of them.
    #[test_traced]
    fn test_multi_peer_learns_addresses_under_a_later_scheme() {
        deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
            let peers = MultiPeers::new(4, 3800);
            let names = peers.names();
            let early = names.len() - 1;

            // The early peers connect under the Ed25519 set.
            let mut nodes = Vec::new();
            for i in 0..early {
                let (mut oracle, receiver) =
                    peers.start(&context, i, peers.address(i), NZUsize!(4), Arc::default());
                oracle.track(0, peers.ed25519_set());
                nodes.push((oracle, receiver));
            }
            for (i, (_, receiver)) in nodes.iter_mut().enumerate() {
                hear_from(receiver, &others(&names[..early], i), 0).await;
            }

            // They register the secp256r1 set, which also names the late peer.
            for (oracle, _) in &mut nodes {
                oracle.track(1, peers.secp256r1_set());
            }

            // The late peer tracks only the secp256r1 set and advertises an address nobody
            // listens on, so it reaches the others only by dialing them at addresses it learns.
            let unreachable = local_address(3899);
            let (mut oracle, mut receiver) =
                peers.start(&context, early, unreachable, NZUsize!(4), Arc::default());
            oracle.track(1, peers.secp256r1_set());
            hear_from(&mut receiver, &names[..early], 0).await;
        });
    }

    /// Checks the reverse of [test_multi_peer_learns_addresses_under_a_later_scheme]. Two peers
    /// connect under a set of secp256r1 suites, then register a set of Ed25519 suites under a
    /// later set of secp256r1 suites, so they stay connected under secp256r1. A newcomer that
    /// tracks only the Ed25519 set, at an address nobody can dial, learns through its bootstrapper
    /// the address of the other peer and exchanges messages with it. Its bootstrapper holds that
    /// address under the Ed25519 suite only because it asked the other peer for its record under
    /// every set it tracks.
    #[test_traced]
    fn test_newcomer_learns_addresses_under_an_earlier_scheme() {
        deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
            let peers = MultiPeers::new(3, 4000);
            let names = peers.names();

            // Two peers connect under the secp256r1 set.
            let mut nodes = Vec::new();
            for i in 0..2 {
                let (mut oracle, receiver) =
                    peers.start(&context, i, peers.address(i), NZUsize!(4), Arc::default());
                oracle.track(1, peers.secp256r1_set());
                nodes.push((oracle, receiver));
            }
            for (i, (_, receiver)) in nodes.iter_mut().enumerate() {
                hear_from(receiver, &others(&names[..2], i), 0).await;
            }

            // They register the Ed25519 set under another secp256r1 set and stay connected under
            // secp256r1 while gossip runs.
            for (oracle, _) in &mut nodes {
                oracle.track(2, peers.ed25519_set());
                oracle.track(3, peers.secp256r1_set());
            }
            context.sleep(Duration::from_secs(10)).await;

            // The newcomer tracks only the Ed25519 set and cannot be dialed.
            let unreachable = local_address(4099);
            let (mut oracle, mut receiver) =
                peers.start(&context, 2, unreachable, NZUsize!(4), Arc::default());
            oracle.track(2, peers.ed25519_set());
            hear_from(&mut receiver, &names[..2], 0).await;
        });
    }

    /// Checks the overlap that moves peers to a next suite, as the lookup documentation describes.
    /// Peers connect under the current suite, then register a set of the next suite under a set
    /// of the current one, so they stay connected under the current suite. Two of them then drop
    /// the bootstrapper that introduced them and evict the current suite. That closes their
    /// connection, and they connect again under the next suite, the only one they still accept.
    #[test_traced]
    fn test_peers_find_each_other_under_the_next_suite() {
        deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
            let peers = MultiPeers::new(3, 4100);
            let names = peers.names();
            let (current, next) = (peers.ed25519_set(), peers.secp256r1_set());

            let connected_since = || connected_since(&context, 1, &names[2]);

            // The peers connect under the current suite.
            let stage = Arc::new(AtomicU8::new(0));
            let mut nodes = Vec::new();
            for i in 0..names.len() {
                let (mut oracle, receiver) =
                    peers.start(&context, i, peers.address(i), NZUsize!(2), stage.clone());
                oracle.track(0, current.clone());
                nodes.push((oracle, receiver));
            }
            for (i, (_, receiver)) in nodes.iter_mut().enumerate() {
                hear_from(receiver, &others(&names, i), 0).await;
            }

            // Each registers the next suite under the current one, and gossip runs for a while.
            for (oracle, _) in &mut nodes {
                oracle.track(1, next.clone());
                oracle.track(2, current.clone());
            }
            context.sleep(Duration::from_secs(10)).await;

            // Two peers block their bootstrapper and evict the current suite.
            let evicted_at = context.current().epoch_millis();
            assert!(connected_since().is_some_and(|since| since < evicted_at));
            for (oracle, _) in &mut nodes[1..] {
                crate::block_peer(oracle, names[0].clone());
                oracle.track(3, next.clone());
                oracle.track(4, next.clone());
            }
            context.sleep(Duration::from_secs(5)).await;

            // They hear each other again over a connection made after the eviction.
            stage.store(1, Ordering::Relaxed);
            hear_from(&mut nodes[1].1, &names[2..], 1).await;
            hear_from(&mut nodes[2].1, &names[1..2], 1).await;
            assert!(connected_since().is_some_and(|since| since >= evicted_at));
        });
    }

    /// Checks that identities with one or several configurations sign the same Ed25519 record
    /// when they hold the same Ed25519 key, and that
    /// each reads and verifies the other's (including raw [ed25519::Signature] decoding).
    #[test]
    fn test_sake_and_multi_records_match() {
        let signer = ed25519::PrivateKey::from_seed(0);
        let name = signer.public_key();
        let stock = Config::test(signer.clone(), local_address(0), Vec::new(), 0).handshake;
        let multi = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(name.clone())
                .with::<Blake3>(signer, sake::X25519)
                .with::<Blake3>(Secp256r1::from_seed(0), sake::X25519),
            Duration::from_secs(5),
            Duration::from_secs(10),
        ));
        let suite = keyed_suite();
        let types::Signed::Keyed(stock_record) = types::Myself {
            name: name.clone(),
            ingress: local_address(3000).into(),
            timestamp: 1_234,
            namespace: GOSSIP_NAMESPACE.get().to_vec(),
            keys: Arc::new(stock.identity().clone()),
        }
        .sign(&suite)
        .unwrap() else {
            panic!("expected keyed record");
        };
        let types::Signed::Keyed(multi_record) = types::Myself {
            name,
            ingress: local_address(3000).into(),
            timestamp: 1_234,
            namespace: GOSSIP_NAMESPACE.get().to_vec(),
            keys: Arc::new(multi.identity().clone()),
        }
        .sign(&suite)
        .unwrap() else {
            panic!("expected keyed record");
        };
        assert_eq!(stock_record.encode(), multi_record.encode());

        // Each reads and verifies the record of the other, and the wire bytes match a typed
        // Ed25519 record.
        let verifies = |handshake: &SakeCups<ed25519::PublicKey, ChaCha20Poly1305>,
                        info: &types::Info<ed25519::PublicKey>| {
            let message = (info.ingress.clone(), info.timestamp).encode();
            Records::verify(
                handshake.identity(),
                &info.name,
                &suite,
                GOSSIP_NAMESPACE,
                &message,
                info.signature.0.as_ref(),
            )
        };
        let width = Records::<_, SakeCupsSuite>::signatures(multi.identity())
            .keyed_size()
            .unwrap();
        let read_by_multi =
            types::Info::<ed25519::PublicKey>::decode_cfg(stock_record.encode(), &width).unwrap();
        assert!(verifies(&multi, &read_by_multi));
        let read_by_stock =
            types::Info::<ed25519::PublicKey>::decode_cfg(multi_record.encode(), &width).unwrap();
        assert!(verifies(&stock, &read_by_stock));
        let raw =
            types::Info::<ed25519::PublicKey, ed25519::Signature>::decode(multi_record.encode())
                .unwrap();
        assert_eq!(raw.encode(), stock_record.encode());
    }

    /// Checks that single-configuration [SakeCups] peers and two-configuration [SakeCups] peers
    /// on keyed Ed25519 suites read each other's records and discover each other.
    #[test_traced]
    fn test_sake_and_multi_discovery() {
        deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
            let peers = MultiPeers::new(4, 4200);
            let names = peers.names();
            let mut receivers = Vec::new();
            let (mut stock_oracles, mut multi_oracles) = (Vec::new(), Vec::new());
            for i in 0..names.len() {
                // Even peers run one configuration and odd peers run two.
                if i % 2 == 1 {
                    let (mut oracle, receiver) =
                        peers.start(&context, i, peers.address(i), NZUsize!(4), Arc::default());
                    oracle.track(0, peers.ed25519_set());
                    multi_oracles.push(oracle);
                    receivers.push(receiver);
                    continue;
                }
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(names[0].clone(), peers.address(0).into())]
                };
                let config = Config::test(
                    peers.ed25519[i].clone(),
                    peers.address(i),
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                let context = context.child("peer").with_attribute("index", i);
                let (network, mut oracle) = Network::new(context.child("network"), config);
                oracle.track(0, keyed_peers(Set::try_from(names.clone()).unwrap()));
                stock_oracles.push(oracle);
                receivers.push(broadcast(&context, network, Arc::default()));
            }
            for (i, receiver) in receivers.iter_mut().enumerate() {
                hear_from(receiver, &others(&names, i), 0).await;
            }
        });
    }

    /// Checks that peers named by a plain non-key [Array] type discover each other through a
    /// bootstrapper and exchange messages over [Sake].
    #[test_traced]
    fn test_opaque_name_discovery() {
        const PEERS: u16 = 3;
        const BASE_PORT: u16 = 4400;
        deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
            let keys: Vec<_> = (0..PEERS)
                .map(|i| ed25519::PrivateKey::from_seed(u64::from(i)))
                .collect();
            let names: Vec<FixedBytes<32>> = (0..PEERS)
                .map(|i| {
                    let mut bytes = [0u8; 32];
                    bytes[0..2].copy_from_slice(&i.to_be_bytes());
                    FixedBytes::new(bytes)
                })
                .collect();
            let set = Map::from_iter_dedup(
                names
                    .iter()
                    .cloned()
                    .zip(keys.iter().map(|key| key.public_key())),
            );

            // Every peer bootstraps from the first.
            let mut receivers = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                let context = context.child("peer").with_attribute("index", i);
                let handshake = Sake::new(
                    Identity::new(names[i].clone()).with::<Blake3>(key.clone(), sake::X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                );
                let upgrader = Cups::<_, ChaCha20Poly1305>::new(handshake);
                let entry = upgrader.named::<ed25519::PublicKey, _, Blake3>(
                    sake::X25519,
                    0,
                    cups::Version::V1,
                );
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(
                        names[0].clone(),
                        local_address(BASE_PORT).into(),
                        entry.suite(&keys[0].public_key()),
                    )]
                };
                let port = BASE_PORT + u16::try_from(i).unwrap();
                let mut config = Config::local(
                    upgrader,
                    b"test_non_key_array_namespace",
                    local_address(port),
                    local_address(port),
                    bootstrappers,
                    NZUsize!(usize::from(PEERS)),
                    MAX_MESSAGE_SIZE,
                    NZUsize!(1_000),
                );
                tune(&mut config);
                let (network, mut oracle) = Network::new(context.child("network"), config);
                oracle.track(0, entry.peers(set.clone()));
                receivers.push(broadcast(&context, network, Arc::default()));
            }

            // Every peer discovers and hears from every other.
            for (i, receiver) in receivers.iter_mut().enumerate() {
                hear_from(receiver, &others(&names, i), 0).await;
            }
        });
    }

    /// Runs real authenticated discovery peers on distinct deterministic hosts (same port, unique
    /// IPs) over the runtime's simulated network with link latency and bandwidth caps.
    #[test_traced]
    fn test_multihead_simulated_network() {
        deterministic::Runner::timed(Duration::from_secs(60)).orchestrate(|world| async move {
            let ips = [
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, 3)),
            ];
            let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 9000)).collect();
            let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();

            // Configure full-mesh links with 15ms latency and a 200 KB/s cap on host 0.
            let oracle = world.network();
            let link = deterministic::network::Link::new(Duration::from_millis(15));
            for &from in &ips {
                for &to in &ips {
                    if from != to {
                        oracle.add_link(from, to, link).unwrap();
                    }
                }
            }
            oracle.limit_bandwidth(ips[0], Some(200_000), Some(200_000));

            let signers: Vec<_> = (0..3)
                .map(|i| ed25519::PrivateKey::from_seed(200 + i))
                .collect();
            let names: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
            let peer_set = Set::try_from(names.clone()).unwrap();

            let mut receivers = Vec::new();
            for (i, (host, signer)) in hosts.iter().zip(signers.iter()).enumerate() {
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(names[0].clone(), addrs[0].into())]
                };
                let config =
                    Config::test(signer.clone(), addrs[i], bootstrappers, MAX_MESSAGE_SIZE);
                let host_ctx = host.context();
                let (network, mut peer_oracle) = Network::new(host_ctx.child("network"), config);
                peer_oracle.track(0, keyed_peers(peer_set.clone()));
                receivers.push(broadcast(&host_ctx, network, Arc::default()));
            }

            // Every peer discovers every other peer through the bootstrapper and exchanges messages.
            for (i, receiver) in receivers.iter_mut().enumerate() {
                hear_from(receiver, &others(&names, i), 0).await;
            }

            // Check socket activity and per-host visibility on the connected mesh.
            assert_mesh_metrics(&hosts, &names);

            assert!(oracle.statistics().deliveries > 0);
        });
    }

    fn sign_info(
        ns: &[u8],
        signer: &ed25519::PrivateKey,
        name: ed25519::PublicKey,
        addr: SocketAddr,
        ts: u64,
    ) -> types::Info<ed25519::PublicKey> {
        types::Info::sign(name, ns, addr, ts, |namespace, bytes| {
            signer.sign(namespace, bytes)
        })
    }

    /// Runs a 5-host discovery mesh through asymmetric link failures, blackholes, partitions,
    /// offline flaps, jitter/bandwidth throttling, and live crashes/restarts of both the
    /// bootstrapper and a regular peer, verifying full-mesh discovery and determinism.
    #[test_traced]
    fn test_multihead_chaos_shaky_network_and_bootstrapper_crash() {
        const N: usize = 5;
        const CH: u64 = 0;
        const PROBE_TAG: u8 = 0xCC;

        let run_chaos = |seed: u64| {
            let cfg = deterministic::Config::default()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(240)));
            deterministic::Runner::new(cfg).orchestrate(|mut world| async move {
                let ips: Vec<IpAddr> = (1..=N)
                    .map(|i| IpAddr::V4(Ipv4Addr::new(10, 3, 0, i as u8)))
                    .collect();
                let addrs: Vec<SocketAddr> =
                    ips.iter().map(|&ip| SocketAddr::new(ip, 9000)).collect();
                let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
                let signers: Vec<_> = (0..N)
                    .map(|i| ed25519::PrivateKey::from_seed(3_000 + seed * 16 + i as u64))
                    .collect();
                let names: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
                let full_set = Set::try_from(names.clone()).unwrap();

                let net = world.network();
                net.set_default_link(None);
                let base_link =
                    NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(12));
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

                // A restarted host records probes under the same authenticated identity.
                let seen_probes: Vec<Arc<Mutex<HashSet<usize>>>> = (0..N)
                    .map(|_| Arc::new(Mutex::new(HashSet::new())))
                    .collect();

                let start_node = |host_ctx: deterministic::Context,
                                  i: usize,
                                  set_idx: u64,
                                  peers: Set<ed25519::PublicKey>| {
                    let bootstrappers = if i == 0 {
                        Vec::new()
                    } else {
                        vec![(names[0].clone(), addrs[0].into())]
                    };
                    let mut cfg = Config::test(
                        signers[i].clone(),
                        addrs[i],
                        bootstrappers,
                        MAX_MESSAGE_SIZE,
                    );
                    cfg.handshake_timeout = NZDuration!(Duration::from_secs(1));
                    cfg.dial_timeout = NZDuration!(Duration::from_secs(2));
                    cfg.peer_connection_cooldown = Duration::from_millis(100);
                    cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                    cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(400));
                    let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
                    let (sender, receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
                    oracle.track(set_idx, keyed_peers(peers));
                    network.start();
                    spawn_probe_reader(
                        host_ctx,
                        receiver,
                        names.clone(),
                        PROBE_TAG,
                        seen_probes[i].clone(),
                    );
                    (oracle, sender)
                };

                let mut oracles = Vec::new();
                let mut senders = Vec::new();
                for (i, host) in hosts.iter().enumerate() {
                    let (oracle, sender) = start_node(host.context(), i, 0, full_set.clone());
                    oracles.push(oracle);
                    senders.push(sender);
                }

                // Change links and peer sets while hosts crash and recover.
                let mut set_idx = 0u64;
                let mut active_partitions: Vec<(usize, usize)> = Vec::new();
                let mut offline_hosts: Vec<usize> = Vec::new();
                for round in 0..14u64 {
                    for (i, sender) in senders.iter_mut().enumerate() {
                        let mut bulk = vec![0x01, i as u8, round as u8];
                        bulk.resize(2_048, (round as u8) ^ (i as u8));
                        let _ = sender.send(Recipients::All, bulk, round % 2 == 0);
                    }

                    let a = (world.next_u32() as usize) % N;
                    let b = (a + 1 + ((world.next_u32() as usize) % (N - 1))) % N;
                    match world.next_u32() % 6 {
                        0 => {
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::ZERO.with_behavior(NetBehavior::Fail),
                            );
                        }
                        1 => {
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::ZERO.with_behavior(NetBehavior::Blackhole),
                            );
                        }
                        2 => {
                            net.partition(ips[a], ips[b]);
                            active_partitions.push((a, b));
                        }
                        3 => {
                            net.set_online(ips[a], false);
                            offline_hosts.push(a);
                        }
                        4 => {
                            let _ = net.update_link(
                                ips[a],
                                ips[b],
                                NetLink::new(Duration::from_millis(200))
                                    .with_jitter(Duration::from_millis(100)),
                            );
                            net.limit_bandwidth(ips[a], Some(2_048), Some(2_048));
                        }
                        _ => {
                            for (x, y) in active_partitions.drain(..) {
                                net.heal(ips[x], ips[y]);
                            }
                            for h in offline_hosts.drain(..) {
                                net.set_online(ips[h], true);
                            }
                            let _ = net.update_link(ips[a], ips[b], base_link);
                            net.limit_bandwidth(ips[a], Some(64_000), Some(64_000));
                        }
                    }

                    if round == 5 || round == 10 {
                        // Crash and restart bootstrapper (0) at round 5 and peer (3) at round 10.
                        let victim = if round == 5 { 0 } else { 3 };
                        hosts[victim].crash();
                        world.sleep(Duration::from_millis(200)).await;
                        let restarted_ctx = hosts[victim].restart();
                        set_idx += 1;
                        (oracles[victim], senders[victim]) =
                            start_node(restarted_ctx, victim, set_idx, full_set.clone());
                        for (j, oracle) in oracles.iter_mut().enumerate() {
                            if j != victim {
                                oracle.track(set_idx, keyed_peers(full_set.clone()));
                            }
                        }
                    }

                    world.sleep(Duration::from_millis(300)).await;
                }

                // Heal network and track final peer set on all hosts.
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
                    oracle.track(set_idx, keyed_peers(full_set.clone()));
                }

                // Every honest peer must discover and receive a fresh probe from every other peer.
                assert_mesh(
                    &world,
                    &mut senders,
                    &seen_probes,
                    (PROBE_TAG, Recipients::All),
                    Duration::from_millis(250),
                    Duration::from_secs(45),
                    &format!("discovery chaos (seed {seed})"),
                )
                .await;

                world.auditor().state()
            })
        };

        let digest_7 = run_chaos(7);
        assert_eq!(
            digest_7,
            run_chaos(7),
            "discovery chaos run must be deterministic"
        );
        let _ = run_chaos(8);
    }

    /// Attacks a 4-host discovery mesh with Slowloris handshakes, raw wire garbage, an
    /// authenticated Byzantine peer sending duplicate/mismatched greetings, future-timestamped
    /// PeerInfo, BitVec floods, and invalid frames, plus an authenticated slow-reader peer.
    #[test_traced]
    fn test_multihead_byzantine_gossip_flood_and_slow_peers() {
        const HONEST: usize = 4;
        const CH: u64 = 0;
        const DURING: u8 = 0xDA;
        const AFTER: u8 = 0xBB;

        let cfg = deterministic::Config::default()
            .with_seed(91)
            .with_timeout(Some(Duration::from_secs(120)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let honest_ips: Vec<IpAddr> = (1..=HONEST)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 4, 0, i as u8)))
                .collect();
            let honest_addrs: Vec<SocketAddr> = honest_ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, 9000))
                .collect();
            let honest_hosts: Vec<_> = honest_ips.iter().map(|&ip| world.host(ip)).collect();

            let slowloris_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 10)));
            let garbage_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 11)));
            let byz_ip = IpAddr::V4(Ipv4Addr::new(10, 4, 0, 12));
            let slow_ip = IpAddr::V4(Ipv4Addr::new(10, 4, 0, 13));
            let byz_host = world.host(byz_ip);
            let slow_host = world.host(slow_ip);

            let net = world.network();
            let base_link =
                NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10));
            net.set_default_link(Some(base_link));
            net.limit_bandwidth(slow_ip, Some(2_048), Some(2_048));

            let honest_signers: Vec<_> = (0..HONEST)
                .map(|i| ed25519::PrivateKey::from_seed(4_000 + i as u64))
                .collect();
            let byz_signer = ed25519::PrivateKey::from_seed(4_099);
            let slow_signer = ed25519::PrivateKey::from_seed(4_098);
            let rogue_signer = ed25519::PrivateKey::from_seed(4_097);
            let honest_names: Vec<_> = honest_signers.iter().map(|s| s.public_key()).collect();
            let byz_pk = byz_signer.public_key();
            let slow_pk = slow_signer.public_key();

            let mut all_names = honest_names.clone();
            all_names.push(byz_pk.clone());
            all_names.push(slow_pk.clone());
            let peer_set = Set::try_from(all_names).unwrap();

            let mut senders = Vec::new();
            let during: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
            let after: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();

            for i in 0..HONEST {
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(honest_names[0].clone(), honest_addrs[0].into())]
                };
                let mut cfg = Config::test(
                    honest_signers[i].clone(),
                    honest_addrs[i],
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
                cfg.dial_timeout = NZDuration!(Duration::from_secs(1));
                cfg.peer_connection_cooldown = Duration::from_millis(100);
                cfg.max_concurrent_handshakes = NZU32!(16);
                cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(400));
                let host_ctx = honest_hosts[i].context();
                let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
                let (sender, mut receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
                oracle.track(0, keyed_peers(peer_set.clone()));
                network.start();
                senders.push(sender);

                let honest_names_c = honest_names.clone();
                let byz_pk_c = byz_pk.clone();
                let slow_pk_c = slow_pk.clone();
                let during = during[i].clone();
                let after = after[i].clone();
                host_ctx.child("reader").spawn(move |_| async move {
                    while let Ok((from, payload)) = receiver.recv().await {
                        if from == byz_pk_c || from == slow_pk_c {
                            continue;
                        }
                        let idx = honest_names_c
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

            let ip_ns = Arc::new(union(&union(b"test_namespace", b"_TRACKER"), b"_IP"));

            // Keep incomplete handshakes open while other clients send malformed frames.
            let attacks = Attacks::default();
            let sl_handle = slow_handshakes(&slowloris_host, honest_addrs.clone(), &attacks);

            // Mix malformed length prefixes with arbitrary wire data.
            let gb_targets = honest_addrs.clone();
            let gb_rounds = attacks.rounds(10);
            let gb_handle = garbage_host
                .context()
                .child("garbage")
                .spawn(move |ctx| async move {
                    for round in gb_rounds {
                        for &target in &gb_targets {
                            if let Ok((mut sink, _stream)) = ctx.dial(target).await {
                                let bytes = if round % 2 == 0 {
                                    vec![0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04]
                                } else {
                                    vec![0xCC; 48]
                                };
                                let _ = sink.send(IoBuf::from(bytes)).await;
                            }
                        }
                        ctx.sleep(Duration::from_millis(120)).await;
                    }
                });

            // Alternate malformed frames with control floods on authenticated connections.
            let byz_targets = honest_addrs.clone();
            let byz_names = honest_names.clone();
            let byz_ip_ns = ip_ns.clone();
            let attacker = byz_pk.clone();
            let byz_rounds = attacks.rounds(10);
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
                                byz_names[i].clone(),
                                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                            )
                            .await
                            else {
                                continue;
                            };
                            readers.push(rx);
                            let now_ms = ctx.current().epoch_millis();
                            let byz_addr = SocketAddr::new(byz_ip, 9000);
                            match (round + i) % 5 {
                                0 => {
                                    // Duplicate greeting.
                                    let g = sign_info(
                                        &byz_ip_ns,
                                        &byz_signer,
                                        attacker.clone(),
                                        byz_addr,
                                        now_ms,
                                    );
                                    let _ =
                                        tx.send(types::Payload::Greeting(g.clone()).encode()).await;
                                    let _ = tx.send(types::Payload::Greeting(g).encode()).await;
                                }
                                1 => {
                                    // Mismatched-name greeting (claims rogue key's name).
                                    let bad_g = sign_info(
                                        &byz_ip_ns,
                                        &rogue_signer,
                                        rogue_signer.public_key(),
                                        byz_addr,
                                        now_ms,
                                    );
                                    let _ = tx.send(types::Payload::Greeting(bad_g).encode()).await;
                                }
                                2 => {
                                    // Future timestamp beyond synchrony_bound (+1 hour).
                                    let future_g = sign_info(
                                        &byz_ip_ns,
                                        &byz_signer,
                                        attacker.clone(),
                                        byz_addr,
                                        now_ms + 3_600_000,
                                    );
                                    let _ =
                                        tx.send(types::Payload::Greeting(future_g).encode()).await;
                                }
                                3 => {
                                    // Valid greeting followed by BitVec flood + unregistered Data.
                                    let g = sign_info(
                                        &byz_ip_ns,
                                        &byz_signer,
                                        attacker.clone(),
                                        byz_addr,
                                        now_ms,
                                    );
                                    let _ = tx.send(types::Payload::Greeting(g).encode()).await;
                                    let bv = types::BitVec {
                                        index: 0,
                                        bits: BitMap::<1>::zeroes(6),
                                    };
                                    for _ in 0..8 {
                                        let _ = tx
                                            .send(
                                                types::Payload::<ed25519::PublicKey>::BitVec(
                                                    bv.clone(),
                                                )
                                                .encode(),
                                            )
                                            .await;
                                    }
                                    let bad_data =
                                        types::Payload::<ed25519::PublicKey>::Data(Data {
                                            channel: 777,
                                            message: IoBuf::from(b"unregistered".as_slice()),
                                        });
                                    let _ = tx.send(bad_data.encode()).await;
                                }
                                _ => {
                                    // Invalid discovery payload discriminant.
                                    let _ = tx.send(IoBuf::from(vec![0xFE, 0xFF, 0x01])).await;
                                }
                            }
                        }
                        ctx.sleep(Duration::from_millis(200)).await;
                    }
                });

            // Complete the greeting and stop reading to fill the send windows.
            let slow_targets = honest_addrs.clone();
            let slow_names = honest_names.clone();
            let slow_ip_ns = ip_ns;
            let reader = slow_pk.clone();
            let _slow_handle =
                slow_host
                    .context()
                    .child("slow_reader")
                    .spawn(move |ctx| async move {
                        let mut parked = Vec::new();
                        for (i, &target) in slow_targets.iter().enumerate() {
                            if let Some((mut tx, rx)) = dial_as(
                                ctx.child("dial"),
                                slow_signer.clone(),
                                target,
                                slow_names[i].clone(),
                                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                            )
                            .await
                            {
                                let g = sign_info(
                                    &slow_ip_ns,
                                    &slow_signer,
                                    reader.clone(),
                                    SocketAddr::new(slow_ip, 9000),
                                    ctx.current().epoch_millis(),
                                );
                                let _ = tx.send(types::Payload::Greeting(g).encode()).await;
                                parked.push((tx, rx));
                            }
                        }
                        pending::<()>().await;
                    });

            // Fill the slow reader's pipe while the other attacks run.
            for round in 0..10u8 {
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
                        (DURING, Recipients::Some(honest_names.clone())),
                        Duration::from_millis(200),
                        Duration::from_secs(10),
                        "discovery under attack",
                    )
                    .await;
                }
                world.sleep(Duration::from_millis(250)).await;
            }

            // A delayed probe from the attack cannot satisfy the recovery round.
            attacks.finish_probes();
            sl_handle.await.unwrap();
            gb_handle.await.unwrap();
            byz_handle.await.unwrap();
            assert_attacks(&honest_hosts, &byz_pk, "bit_vec", &slow_pk);

            // Every honest peer must discover every other honest peer and exchange fresh probes.
            assert_mesh(
                &world,
                &mut senders,
                &after,
                (AFTER, Recipients::Some(honest_names)),
                Duration::from_millis(200),
                Duration::from_secs(30),
                "discovery after attacks",
            )
            .await;
        });
    }

    /// Blocking a slow reader interrupts a pending write and releases its reservation.
    /// The old connection must stop delivering application frames by the time it is released.
    #[test_traced]
    fn test_multihead_block_kills_stalled_slow_reader() {
        let cfg = deterministic::Config::default()
            .with_seed(102)
            .with_timeout(Some(Duration::from_secs(30)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 6, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 6, 0, 2));
            let addr_a = SocketAddr::new(ip_a, 9000);
            let addr_b = SocketAddr::new(ip_b, 9000);
            let host_a = world.host(ip_a);
            let host_b = world.host(ip_b);
            let net = world.network();

            let signer_a = ed25519::PrivateKey::from_seed(6001);
            let signer_b = ed25519::PrivateKey::from_seed(6002);
            let pk_a = signer_a.public_key();
            let pk_b = signer_b.public_key();
            let peer_set = Set::try_from([pk_a.clone(), pk_b.clone()]).unwrap();

            // Bind B synchronously before starting A so A dials bootstrapper B with zero sleeps.
            let ctx_b = host_b.context();
            let mut listener_b = ctx_b.bind(addr_b).await.unwrap();

            let mut cfg_a = Config::test(
                signer_a,
                addr_a,
                vec![(pk_b.clone(), addr_b.into())],
                MAX_MESSAGE_SIZE,
            );
            let block_duration = Duration::from_millis(500);
            cfg_a.block_duration = block_duration;
            cfg_a.peer_connection_cooldown = Duration::from_millis(50);
            cfg_a.dial_frequency = NZDuration!(Duration::from_millis(50));
            let (mut net_a, mut oracle_a) = Network::new(host_a.context().child("network"), cfg_a);
            let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(100)));
            oracle_a.track(0, keyed_peers(peer_set));
            net_a.start();

            // Exchange application frames in both directions before B stops reading.
            let ip_ns = union(&union(b"test_namespace", b"_TRACKER"), b"_IP");
            let greeting = |ts| {
                types::Payload::Greeting(sign_info(&ip_ns, &signer_b, pk_b.clone(), addr_b, ts))
            };
            let (peer, mut tx_b, mut rx_b) = listen_as(
                ctx_b.child("first"),
                &mut listener_b,
                signer_b.clone(),
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a);
            tx_b.send(greeting(ctx_b.current().epoch_millis()).encode())
                .await
                .unwrap();
            confirm_live_peer(&mut tx_b, &mut receiver_a, &pk_b, b"before-block").await;
            arm_slow_reader(&mut sender_a, &pk_b, &mut rx_b).await;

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
            confirm_live_peer(&mut tx_b, &mut receiver_a, &pk_b, b"window-full").await;

            // Subscribe after the block so the first snapshot confirms the tracker applied it.
            let block_time = world.current();
            crate::block_peer(&mut oracle_a, pk_b.clone());
            let mut blocked = oracle_a.blocked();
            assert!(blocked.recv().await.unwrap().position(&pk_b).is_some());

            // Check the old socket within the same 50 ms budget as the release.
            assert_closed_without_peer_payload(
                &host_a,
                &mut receiver_a,
                &pk_b,
                (tx_b, rx_b),
                block_time,
                "discovery blocked slow-reader",
            )
            .await;

            // A must initiate a fresh session after the block expires.
            let (peer, mut tx_b, _rx_b) = listen_as(
                ctx_b.child("second"),
                &mut listener_b,
                signer_b.clone(),
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a);
            tx_b.send(greeting(ctx_b.current().epoch_millis()).encode())
                .await
                .unwrap();
            confirm_live_peer(&mut tx_b, &mut receiver_a, &pk_b, b"after-unblock").await;
            assert!(world.current() >= block_time + block_duration);
        });
    }

    /// Peer 1 must learn and dial peer 2's new address while the old one stays blackholed.
    #[test_traced]
    fn test_multihead_discovery_ip_migration_under_blackhole() {
        let cfg = deterministic::Config::default()
            .with_seed(103)
            .with_timeout(Some(Duration::from_secs(90)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let ips = [
                IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 7, 0, 3)),
            ];
            let migrated_ip = IpAddr::V4(Ipv4Addr::new(10, 7, 0, 103));
            let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 9000)).collect();
            let migrated_addr = SocketAddr::new(migrated_ip, 9000);
            let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
            let migrated_host = world.host(migrated_ip);

            let net = world.network();
            net.set_default_link(Some(
                NetLink::new(Duration::from_millis(15)).with_jitter(Duration::from_millis(5)),
            ));

            let signers: Vec<_> = (0..3)
                .map(|i| ed25519::PrivateKey::from_seed(7000 + i))
                .collect();
            let names: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
            let peer_set = Set::try_from(names.clone()).unwrap();

            let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr, is_boot: bool| {
                let boots = if is_boot {
                    Vec::new()
                } else {
                    vec![(names[0].clone(), addrs[0].into())]
                };
                let mut cfg = Config::test(signer, addr, boots, MAX_MESSAGE_SIZE);
                cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
                cfg.dial_timeout = NZDuration!(Duration::from_millis(800));
                cfg.peer_connection_cooldown = Duration::from_millis(100);
                cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(300));
                cfg
            };

            let mut senders = Vec::new();
            let mut receivers = Vec::new();
            for i in 0..3 {
                // An unused advertised port prevents peer 2 from dialing back into peer 1.
                let mut cfg = make_cfg(signers[i].clone(), addrs[i], i == 0);
                if i == 1 {
                    cfg.dialable = SocketAddr::new(ips[i], 9001).into();
                }
                let (mut network, mut oracle) = Network::new(hosts[i].context().child("network"), cfg);
                let (s, r) = network.register(0, Quota::per_second(NZU32!(100)));
                oracle.track(0, keyed_peers(peer_set.clone()));
                network.start();
                senders.push(s);
                receivers.push(r);
            }

            // Wait until peer 1 and peer 2 exchange an initial message directly.
            loop {
                let _ = senders[1].send(Recipients::One(names[2].clone()), b"init".as_slice(), true);
                select! {
                    msg = receivers[2].recv() => {
                        let (from, body) = msg.unwrap();
                        if from == names[1] && body.as_ref() == b"init" {
                            break;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(50)) => {},
                }
            }

            // Crash peer 2 on old IP, blackhole all traffic to its old IP, and advance time so
            // peer 2's migrated PeerInfo gets a strictly newer timestamp.
            hosts[2].crash();
            for &ip in &ips[..2] {
                net.add_link(ip, ips[2], NetLink::ZERO.with_behavior(NetBehavior::Blackhole))
                    .unwrap();
                net.add_link(ips[2], ip, NetLink::ZERO.with_behavior(NetBehavior::Blackhole))
                    .unwrap();
            }
            world.sleep(Duration::from_secs(2)).await;
            assert!(
                net.statistics().blackholes >= 1,
                "expected peer 0/1 to hit blackholed dials to peer 2's stale IP before migration"
            );

            // Restart peer 2's identity on the brand-new IP.
            let mig_ctx = migrated_host.context();
            let (mut net2, mut oracle2) = Network::new(
                mig_ctx.child("network"),
                make_cfg(signers[2].clone(), migrated_addr, false),
            );
            let (mut s2, mut r2) = net2.register(0, Quota::per_second(NZU32!(100)));
            oracle2.track(0, keyed_peers(peer_set));
            net2.start();

            // Bidirectional traffic between peer 1 and migrated peer 2 must recover despite peer 2's
            // old IP remaining blackholed.
            let deadline = world.current() + Duration::from_secs(30);
            let mut heard_1_to_2 = false;
            let mut heard_2_to_1 = false;
            while !(heard_1_to_2 && heard_2_to_1) {
                let _ = senders[1].send(Recipients::One(names[2].clone()), b"migrated".as_slice(), true);
                let _ = s2.send(Recipients::One(names[1].clone()), b"migrated".as_slice(), true);
                select! {
                    msg = r2.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == names[1] && body.as_ref() == b"migrated" {
                            heard_1_to_2 = true;
                        }
                    },
                    msg = receivers[1].recv() => {
                        let (from, body) = msg.unwrap();
                        if from == names[2] && body.as_ref() == b"migrated" {
                            heard_2_to_1 = true;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(100)) => {},
                }
                assert!(
                    world.current() < deadline,
                    "discovery failed to migrate peer across blackholed old IP (1->2={heard_1_to_2}, 2->1={heard_2_to_1})"
                );
            }
        });
    }

    /// Checks inbound admission, malformed frames, handshake timeouts and eviction of a
    /// stalled peer while the honest peers continue to exchange application messages.
    #[test_traced]
    fn test_multihead_byzantine_protocol_edge_cases() {
        const LIMIT: u32 = 1_024;
        const MAX_GOSSIP_PEERS: usize = 3;
        const MAX_PEER_SET_SIZE: u64 = 8;

        let cfg = deterministic::Config::default()
            .with_seed(203)
            .with_timeout(Some(Duration::from_secs(90)));
        deterministic::Runner::new(cfg).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 2));
            let ip_c = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 3));
            let ip_byz = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 10));
            let ip_rogue_1 = IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1));
            let ip_rogue_2 = IpAddr::V4(Ipv4Addr::new(10, 13, 0, 1));
            let ip_blackhole = IpAddr::V4(Ipv4Addr::new(10, 88, 88, 88));

            let addr_a = SocketAddr::new(ip_a, 9000);
            let addr_b = SocketAddr::new(ip_b, 9000);
            let addr_c = SocketAddr::new(ip_c, 9000);
            let addr_byz = SocketAddr::new(ip_byz, 9000);
            let addr_bh = SocketAddr::new(ip_blackhole, 9000);

            let host_a = world.host(ip_a);
            let host_b = world.host(ip_b);
            let host_c = world.host(ip_c);
            let host_byz = world.host(ip_byz);
            let host_rogue_1 = world.host(ip_rogue_1);
            let host_rogue_2 = world.host(ip_rogue_2);
            let net = world.network();

            // Blackhole only ip_a -> ip_blackhole so blackhole counter deltas strictly observe
            // host A dialing Byz's newer blackholed PeerInfo without masking by B or C.
            net.add_link(
                ip_a,
                ip_blackhole,
                NetLink::ZERO.with_behavior(NetBehavior::Blackhole),
            )
            .unwrap();

            let signer_a = ed25519::PrivateKey::from_seed(9001);
            let signer_b = ed25519::PrivateKey::from_seed(9002);
            let signer_c = ed25519::PrivateKey::from_seed(9003);
            let signer_byz = ed25519::PrivateKey::from_seed(9004);
            let signer_rogue = ed25519::PrivateKey::from_seed(9005);

            let pk_a = signer_a.public_key();
            let pk_b = signer_b.public_key();
            let pk_c = signer_c.public_key();
            let pk_byz = signer_byz.public_key();

            let full_set =
                Set::try_from([pk_a.clone(), pk_b.clone(), pk_c.clone(), pk_byz.clone()]).unwrap();
            let honest_set = Set::try_from([pk_a.clone(), pk_b.clone(), pk_c.clone()]).unwrap();

            let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr, is_boot: bool| {
                let boots = if is_boot {
                    Vec::new()
                } else {
                    vec![(pk_a.clone(), addr_a.into())]
                };
                let mut c = Config::test(signer, addr, boots, LIMIT);
                c.tracked_peer_sets = NZUsize!(2);
                c.peer_gossip_max_count = NZUsize!(MAX_GOSSIP_PEERS);
                c.max_peers_per_set = NZUsize!(MAX_PEER_SET_SIZE as usize);
                c.synchrony_bound = Duration::from_secs(2);
                c.max_concurrent_handshakes = NZU32!(4);
                c.handshake_timeout = NZDuration!(Duration::from_millis(300));
                c.dial_timeout = NZDuration!(Duration::from_millis(300));
                c.peer_connection_cooldown = Duration::from_millis(50);
                c.dial_frequency = NZDuration!(Duration::from_millis(50));
                c.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(200));
                c.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(100));
                c.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(100));
                c
            };

            let (mut net_a, mut oracle_a) = Network::new(
                host_a.context().child("network"),
                make_cfg(signer_a.clone(), addr_a, true),
            );
            let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(500)));
            oracle_a.track(0, keyed_peers(full_set.clone()));
            net_a.start();

            let (mut net_b, mut oracle_b) = Network::new(
                host_b.context().child("network"),
                make_cfg(signer_b.clone(), addr_b, false),
            );
            let (mut sender_b, mut receiver_b) = net_b.register(0, Quota::per_second(NZU32!(500)));
            oracle_b.track(0, keyed_peers(full_set.clone()));
            net_b.start();

            let (mut net_c, mut oracle_c) = Network::new(
                host_c.context().child("network"),
                make_cfg(signer_c.clone(), addr_c, false),
            );
            let (_sender_c, mut receiver_c) = net_c.register(0, Quota::per_second(NZU32!(500)));
            oracle_c.track(0, keyed_peers(full_set.clone()));
            net_c.start();

            // Wait for honest B <-> C to discover each other through bootstrapper A.
            loop {
                let _ = sender_b.send(Recipients::One(pk_c.clone()), b"bc-init".as_slice(), true);
                select! {
                    msg = receiver_c.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_b && body.as_ref() == b"bc-init" {
                            break;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(30)) => {},
                }
            }

            let ip_ns = union(&union(b"test_namespace", b"_TRACKER"), b"_IP");

            let ctx_byz = host_byz.context();
            let ctx_r1 = host_rogue_1.context();
            let ctx_r2 = host_rogue_2.context();
            let big_frame = LIMIT + MAX_PAYLOAD_OVERHEAD + 4096;

            // A rejected reservation can close a fully authenticated socket. Only the admitted
            // peer actor sends A's greeting, before it reads the first frame from this client.
            let admitted = async |label: &'static str| {
                loop {
                    if let Some((tx, mut rx)) = dial_as(
                        ctx_byz.child(label),
                        signer_byz.clone(),
                        addr_a,
                        pk_a.clone(),
                        big_frame,
                    )
                    .await
                        && let Ok(frame) = rx.recv().await
                    {
                        let cfg = types::PayloadConfig {
                            max_bit_vec: MAX_PEER_SET_SIZE,
                            max_peers: MAX_GOSSIP_PEERS,
                            max_data_length: LIMIT as usize,
                            max_signature_size: ed25519::Signature::SIZE,
                            keyed: Some(ed25519::Signature::SIZE),
                        };
                        let greeting =
                            types::Payload::<ed25519::PublicKey>::decode_cfg(frame, &cfg).unwrap();
                        assert!(
                            matches!(greeting, types::Payload::Greeting(info) if info.name == pk_a)
                        );
                        break (tx, rx);
                    }
                    world.sleep(Duration::from_millis(60)).await;
                }
            };

            // Untracked identities and A's own key cannot authenticate.
            assert!(
                dial_as(
                    ctx_r1.child("untracked"),
                    signer_rogue.clone(),
                    addr_a,
                    pk_a.clone(),
                    big_frame,
                )
                .await
                .is_none()
            );
            assert!(
                dial_as(
                    ctx_r1.child("spoof_self"),
                    signer_a.clone(),
                    addr_a,
                    pk_a.clone(),
                    big_frame,
                )
                .await
                .is_none()
            );

            // Each non-greeting frame must fail as the first message on a fresh connection.
            for (tag, first_frame) in [
                (
                    "missing_g_data",
                    types::Payload::<ed25519::PublicKey>::Data(Data {
                        channel: 0,
                        message: IoBuf::from(b"pre-greeting".as_slice()),
                    })
                    .encode(),
                ),
                (
                    "missing_g_bv",
                    types::Payload::<ed25519::PublicKey>::BitVec(types::BitVec {
                        index: 0,
                        bits: BitMap::<1>::zeroes(4),
                    })
                    .encode(),
                ),
                (
                    "missing_g_peers",
                    types::Payload::<ed25519::PublicKey>::Peers(Vec::new()).encode(),
                ),
            ] {
                let (mut tx, rx) = admitted(tag).await;
                tx.send(first_frame).await.unwrap();
                wait_closed(&world, rx, tag).await;
                drop(tx);
                world.sleep(Duration::from_millis(60)).await;
            }

            // Check the signature, namespace, identity and timestamp independently.
            let now_ms = world.current().epoch_millis();
            let mut forged = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, now_ms);
            let mut sig_bytes = forged.signature.0.as_ref().to_vec();
            sig_bytes[0] ^= 0xFF;
            forged.signature = types::RawSignature(sig_bytes.into());

            let wrong_ns = sign_info(b"wrong_ns", &signer_byz, pk_byz.clone(), addr_byz, now_ms);
            let wrong_name = sign_info(
                &ip_ns,
                &signer_rogue,
                signer_rogue.public_key(),
                addr_byz,
                now_ms,
            );
            let future_ts = sign_info(
                &ip_ns,
                &signer_byz,
                pk_byz.clone(),
                addr_byz,
                now_ms + 100_000,
            );
            let max_ts = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, u64::MAX);

            for (tag, bad_info) in [
                ("forged_g", forged),
                ("wrong_ns_g", wrong_ns),
                ("wrong_name_g", wrong_name),
                ("future_ts_g", future_ts),
                ("max_ts_g", max_ts),
            ] {
                let (mut tx, rx) = admitted(tag).await;
                tx.send(types::Payload::Greeting(bad_info).encode())
                    .await
                    .unwrap();
                wait_closed(&world, rx, tag).await;
                drop(tx);
                world.sleep(Duration::from_millis(60)).await;
            }

            // Duplicate greeting must disconnect.
            let (mut tx, rx) = admitted("dup_g").await;
            let valid_g = sign_info(
                &ip_ns,
                &signer_byz,
                pk_byz.clone(),
                addr_byz,
                world.current().epoch_millis(),
            );
            tx.send(types::Payload::Greeting(valid_g.clone()).encode())
                .await
                .unwrap();
            tx.send(types::Payload::Greeting(valid_g).encode())
                .await
                .unwrap();
            wait_closed(&world, rx, "dup_g").await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;

            // Four peer records exceed the configured limit of three.
            let (mut tx, rx) = admitted("too_many_peers").await;
            let ts = world.current().epoch_millis();
            let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
            tx.send(types::Payload::Greeting(g.clone()).encode())
                .await
                .unwrap();
            let too_many = vec![g.clone(); MAX_GOSSIP_PEERS + 1];
            tx.send(types::Payload::Peers(too_many).encode())
                .await
                .unwrap();
            wait_closed(&world, rx, "too_many_peers").await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;

            // Mixed valid + forged Peers batch must disconnect.
            let (mut tx, rx) = admitted("mixed_forged_peers").await;
            let ts = world.current().epoch_millis();
            let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
            let mut bad_c = sign_info(&ip_ns, &signer_c, pk_c.clone(), addr_c, ts);
            let mut bad_sig = bad_c.signature.0.as_ref().to_vec();
            bad_sig[1] ^= 0x01;
            bad_c.signature = types::RawSignature(bad_sig.into());
            tx.send(types::Payload::Greeting(g.clone()).encode())
                .await
                .unwrap();
            tx.send(types::Payload::Peers(vec![g, bad_c]).encode())
                .await
                .unwrap();
            wait_closed(&world, rx, "mixed_forged_peers").await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;

            // A valid greeting establishes the connection for the gossip checks.
            let (mut tx, rx) = admitted("edge_combo").await;
            let ts = world.current().epoch_millis();
            let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
            tx.send(types::Payload::Greeting(g).encode()).await.unwrap();

            // Unknown BitVec index u64::MAX must be ignored (connection stays open).
            tx.send(
                types::Payload::<ed25519::PublicKey>::BitVec(types::BitVec {
                    index: u64::MAX,
                    bits: BitMap::<1>::zeroes(4),
                })
                .encode(),
            )
            .await
            .unwrap();

            // Send the newer blackholed PeerInfo (ts + 1) FIRST and the stale rollback PeerInfo
            // (addr_byz, timestamp 0) SECOND. Because update_keyed applies records in vector order,
            // accepting the stale record would overwrite addr_bh with addr_byz and prevent A from
            // dialing ip_blackhole after disconnect.
            let bh_byz = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_bh, ts + 1);
            let stale_byz = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, 0);
            tx.send(types::Payload::Peers(vec![bh_byz, stale_byz]).encode())
                .await
                .unwrap();

            // Exact 0-byte and LIMIT-byte Data frames must still be delivered.
            tx.send(
                types::Payload::<ed25519::PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"".as_slice()),
                })
                .encode(),
            )
            .await
            .unwrap();
            let (from, body) = receiver_a.recv().await.unwrap();
            assert_eq!(from, pk_byz);
            assert!(body.is_empty());

            let exact = vec![0x5Au8; LIMIT as usize];
            tx.send(
                types::Payload::<ed25519::PublicKey>::Data(Data {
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

            // Wrong-length BitVec for tracked set 0 (expected 4 bits, sending 1 bit) must close!
            tx.send(
                types::Payload::<ed25519::PublicKey>::BitVec(types::BitVec {
                    index: 0,
                    bits: BitMap::<1>::zeroes(1),
                })
                .encode(),
            )
            .await
            .unwrap();
            wait_closed(&world, rx, "wrong_len_bv").await;
            drop(tx);

            // Give A's dialer time past cooldown to dial the injected blackholed PeerInfo without
            // wedging.
            let bh_before = net.statistics().blackholes;
            world.sleep(Duration::from_millis(200)).await;
            assert!(
                net.statistics().blackholes > bh_before,
                "expected A to adopt and dial Byz's newer blackholed PeerInfo (ts + 1)"
            );

            // Reject oversized data, unregistered channels and oversized bit vectors.
            for (tag, frame) in [
                (
                    "oversized_data",
                    types::Payload::<ed25519::PublicKey>::Data(Data {
                        channel: 0,
                        message: IoBuf::from(vec![0x99u8; LIMIT as usize + 1]),
                    })
                    .encode(),
                ),
                (
                    "bad_channel",
                    types::Payload::<ed25519::PublicKey>::Data(Data {
                        channel: u64::MAX,
                        message: IoBuf::from(b"bad-ch".as_slice()),
                    })
                    .encode(),
                ),
                (
                    "oversized_bv",
                    types::Payload::<ed25519::PublicKey>::BitVec(types::BitVec {
                        // An unknown set would be ignored after a successful decode.
                        index: u64::MAX,
                        bits: BitMap::<1>::zeroes(MAX_PEER_SET_SIZE + 1),
                    })
                    .encode(),
                ),
            ] {
                let (mut tx, rx) = admitted(tag).await;
                let g = sign_info(
                    &ip_ns,
                    &signer_byz,
                    pk_byz.clone(),
                    addr_byz,
                    world.current().epoch_millis(),
                );
                tx.send(types::Payload::Greeting(g).encode()).await.unwrap();
                tx.send(frame).await.unwrap();
                wait_closed(&world, rx, tag).await;
                drop(tx);
                world.sleep(Duration::from_millis(60)).await;
            }

            // Fill all inbound slots across two subnets and verify their timeout independently
            // of which side dials when C rejoins.
            host_c.crash();
            let slow_held = stall_handshakes(&host_a.context(), [&ctx_r1, &ctx_r2], addr_a).await;

            // Restart honest C while Slowloris sockets remain open and verify C <-> A reconnects.
            let restarted_c = host_c.restart();
            let (mut net_c2, mut oracle_c2) = Network::new(
                restarted_c.child("network"),
                make_cfg(signer_c.clone(), addr_c, false),
            );
            let (mut sender_c2, mut receiver_c2) =
                net_c2.register(0, Quota::per_second(NZU32!(500)));
            oracle_c2.track(0, keyed_peers(full_set.clone()));
            net_c2.start();
            let mut c_to_a = false;
            let mut a_to_c = false;
            while !(c_to_a && a_to_c) {
                let _ = sender_c2.send(Recipients::One(pk_a.clone()), b"c-rejoin".as_slice(), true);
                let _ = sender_a.send(Recipients::One(pk_c.clone()), b"a-rejoin".as_slice(), true);
                select! {
                    msg = receiver_a.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_c && body.as_ref() == b"c-rejoin" {
                            c_to_a = true;
                        }
                    },
                    msg = receiver_c2.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_a && body.as_ref() == b"a-rejoin" {
                            a_to_c = true;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(30)) => {},
                }
            }
            drop(slow_held);

            // Verify application delivery on the slow connection before withholding reads.
            let (mut tx, mut rx) = admitted("evict_slow").await;
            let greeting = sign_info(
                &ip_ns,
                &signer_byz,
                pk_byz.clone(),
                addr_byz,
                world.current().epoch_millis(),
            );
            tx.send(types::Payload::Greeting(greeting).encode())
                .await
                .unwrap();
            tx.send(
                types::Payload::<ed25519::PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"before-evict".as_slice()),
                })
                .encode(),
            )
            .await
            .unwrap();
            loop {
                let (from, body) = receiver_a.recv().await.unwrap();
                if from == pk_c && body.as_ref() == b"c-rejoin" {
                    continue;
                }
                assert_eq!(
                    (from, body.as_ref()),
                    (pk_byz.clone(), b"before-evict".as_slice())
                );
                break;
            }

            arm_slow_reader(&mut sender_a, &pk_byz, &mut rx).await;
            stall_writer(
                &net,
                &host_a,
                &mut sender_a,
                &pk_byz,
                vec![0x77; LIMIT as usize],
                100,
            )
            .await;

            confirm_live_peer(&mut tx, &mut receiver_a, &pk_byz, b"window-full").await;

            // Evict the slow peer only after validating the reverse path.
            let evict_time = world.current();
            for oracle in [&mut oracle_a, &mut oracle_b, &mut oracle_c2] {
                oracle.track(1, keyed_peers(honest_set.clone()));
                oracle.track(2, keyed_peers(honest_set.clone()));
            }
            assert!(oracle_a.peer_set(2).await.is_some());

            // Check the old socket within the same 50 ms budget as the release.
            assert_closed_without_peer_payload(
                &host_a,
                &mut receiver_a,
                &pk_byz,
                (tx, rx),
                evict_time,
                "discovery evicted slow-reader",
            )
            .await;

            // The restarted C can exchange traffic with both A and B.
            let mut c_to_b = false;
            let mut b_to_c = false;
            let mut c_to_a = false;
            let mut a_to_c = false;
            while !(c_to_b && b_to_c && c_to_a && a_to_c) {
                if !c_to_b {
                    let _ = sender_c2.send(Recipients::One(pk_b.clone()), b"c-ok".as_slice(), true);
                }
                if !b_to_c {
                    let _ = sender_b.send(Recipients::One(pk_c.clone()), b"b-ok".as_slice(), true);
                }
                if !c_to_a {
                    let _ =
                        sender_c2.send(Recipients::One(pk_a.clone()), b"ca-ok".as_slice(), true);
                }
                if !a_to_c {
                    let _ = sender_a.send(Recipients::One(pk_c.clone()), b"ac-ok".as_slice(), true);
                }
                select! {
                    msg = receiver_b.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_c && body.as_ref() == b"c-ok" {
                            c_to_b = true;
                        }
                    },
                    msg = receiver_a.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_c && body.as_ref() == b"ca-ok" {
                            c_to_a = true;
                        }
                    },
                    msg = receiver_c2.recv() => {
                        let (from, body) = msg.unwrap();
                        if from == pk_b && body.as_ref() == b"b-ok" {
                            b_to_c = true;
                        } else if from == pk_a && body.as_ref() == b"ac-ok" {
                            a_to_c = true;
                        }
                    },
                    _ = world.sleep(Duration::from_millis(30)) => {},
                }
            }
        });
    }
}
