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
//! module's [`Upgrader`], which adds [`Records`] to sign and verify discovery address records
//! under the keys the handshake authenticates peers with.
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
//! - A node holds every key it will use when it starts, and may hold several keys of one entry.
//!   A key serves every entry of its key type and KEM. A set may give a peer a new key under the
//!   same scheme byte. A node starts using a key when a tracked set names it, without a restart.
//! - A link is identified by its pair of suites: the own suite the local node authenticates
//!   under and the suite of the peer.
//! - A node dials a peer under its candidate pairs in order. The preferred pair is the peer's
//!   newest suite with the node's newest own suite that pairs with it. Then comes the pair of
//!   each tracked set that names both, newest set first. So a node that is ahead of its peer
//!   still reaches it under a pair the peer tracks.
//! - A pair that several sets register is tried once. New sets that change the candidates
//!   return the next dial to the preferred pair, and sets that leave them unchanged keep its
//!   place. Each try is an ordinary dial, paced by `dial_frequency`,
//!   `peer_connection_cooldown` and, for a peer with several pairs, the handshake quotas.
//! - A listener admits, before the handshake, exactly the pairs ahead of its link, or any suite
//!   it accepts the peer under, with any key it holds, when it has no link. It refuses any other
//!   dial before the handshake, so a refused dial never costs the link.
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
//! A node learns that the peer is dialing from the first frame of a connection, which only
//! carries a name and proves nothing. If that frame could hold the dial order in place, anyone
//! who sends it could stop a node from falling back, and the node would not reach a peer that is
//! behind. So two nodes that dial each other at the same moment may connect under an older pair
//! first and then move to the preferred one.
//!
//! While a link is live, a node dials only the pairs ranked ahead of the link's pair, to replace
//! it. It never connects again under the pair it has or under an older one:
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
//! as after any failed dial. Dials that come faster than the peer admits them could alternate
//! so that the peer only ever admits the pair it refuses:
//!
//! ```text
//!   the peer admits one handshake a second, the dials come every 700ms
//!   0 ms       (a1, b1)   admitted, refused: the peer has not learned a1 and b1
//!   700 ms     (a0, b0)   dropped by the quota
//!   1400 ms    (a1, b1)   admitted, refused
//!   2100 ms    (a0, b0)   dropped by the quota
//! ```
//!
//! So after a dial of a peer that may be dialed under more than one pair fails, the node dials
//! that peer again no sooner than one refill interval of its own two quotas after the failed
//! dial ended. A peer that charged its quotas for that dial did so before the dial ended,
//! however long the dial took to arrive, and has refilled them by then:
//!
//! ```text
//!   dial reserved      the peer charges      dial ends                        next dial
//!   |------------------|---------------------|-------- refill interval -------|- jitter -|
//!
//!   pairs the peer may be dialed under     next dial of the peer
//!   one                                    last reservation + cooldown + jitter
//!   several                                the later of last reservation + cooldown and
//!                                          last failed dial ended + refill interval,
//!                                          then + jitter
//! ```
//!
//! The wait holds when the peers to dial are listed and again when a dial is made, so a dial
//! from a list that is no longer current waits too. It reserves nothing and leaves the next
//! pair in place.
//!
//! ### A Claim Writes No Tracker State
//!
//! The first frame of a dialer claims a name and is not authenticated, so the tracker answers it
//! without writing anything. The decision travels with the handshake, and the listener hands it
//! back when it reserves the connection:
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
//! When a replacement takes over, this end's router has installed it before the tracker asks the
//! old connection to close, and the tracker asks only if the replacement is still pending then. A
//! replacement that the tracker refused or withdrew before then, or that the listener refused
//! before the handshake, leaves the old connection open. This does not cover a replacement that
//! ends on its own once installed, the far end closing the old connection first, or a block or a
//! peer suite no tracked set registers any more, which close a connection at once. Through a
//! replacement, an end's router keeps a connection to the peer as long as the replacement stays
//! registered until the old connection is released.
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
//! reach it under different keys, and it never dials a peer on account of its own key. Every
//! suite registered in a peer set or bootstrapper list must be configured on the local
//! handshake.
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
//! It signs once per own suite, on first use, and keeps the signature. A record made
//! under a suite with no scheme byte ([`Records::scheme`] returns `None`, such as keyed SAKE V0
//! or V1) is a legacy `Info` that verifies under the key the name itself is. A network using
//! legacy records must keep the type of its names while nodes on older software remain, as that
//! type is what reads and verifies their records.
//!
//! A record made under a suite with a scheme byte (a named SAKE V2 suite) is a named record
//! (`NamedInfo`) carrying the suite's scheme byte ([`Records::scheme`]) and a length-prefixed
//! signature over the peer name, address, timestamp, and scheme byte in a domain-separated
//! namespace. The scheme byte names the registry entry (key type, KEM, and record protocol) the
//! record was signed under, and the signature binds it. It does not identify a key: a later peer
//! set may register a peer under the same byte with a new key. A greeting must match the
//! connection's suite (legacy `Greeting` when the suite has no scheme byte, or `NamedGreeting`
//! with the connection suite's scheme byte). For gossip, the self-delimited wire encoding lets a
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
//! Even if a peer has some knowledge of the address of a peer in the set, if they fail to dial that
//! peer a (configurable) number of times, they will assume that information is stale and mark it as
//! '0' (unknown) in the bit vector. This is done to prevent peers from being "stuck" with outdated
//! information about other peers.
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
//! use established transport connections, including discovery gossip once connected, but outbound
//! dialing and the gossip bit-vector namespace are restricted to primary peers.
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
//! In a `BitVec` sent to P, the relay clears P's bit if the record for that set is older than
//! the newest record it holds for P under any accepted suite. Only P receives this request.
//! P can answer while it tracks the set and holds the key. The relay keeps sharing the record
//! it has until a newer one arrives.
//!
//! Each legacy `Info` contains:
//! - `ingress`: The [`Ingress`](crate::Ingress) of the peer, a socket address or a DNS name.
//! - `timestamp`: A `u64` timestamp indicating when the address was attested.
//! - `name`: The peer's name.
//! - `signature`: Fixed-width signature over `(ingress, timestamp)` read from the name's key type.
//!
//! Each named `NamedInfo` adds a 1-byte `scheme` tag and a length-prefixed `signature` over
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
//!     |<---------------------------------- Peers --|   set i has a legacy entry (no scheme byte)
//!     |<---------------- NamedPeers { index: i } --|   set i has an entry with a scheme byte
//! ```
//!
//! - `Payload::Peers` holds only legacy `Info` made under suites with no scheme byte (legacy
//!   keyed suites). Each `Info` is verified under the key its name is, and one that fails closes
//!   the connection, whichever peer it names. A valid `Info` is kept under every accepted suite
//!   without a scheme byte for that peer, and dropped if there is none.
//! - `Payload::NamedPeers` holds the index `i` of the set it answers and self-delimited named
//!   records, nothing else. The whole message is skipped if the receiver does not track set `i`.
//!   Otherwise each record must be covered by set `i`: that set registers a suite with a scheme
//!   byte for its peer, the record carries that byte, and it verifies under that suite. Any other
//!   record closes the connection. So does the message itself, with or without records, if set
//!   `i` is tracked and has a legacy entry.
//!
//! A network that registers no suites with a scheme byte answers with `Payload::Peers` alone and
//! exchanges the bytes it always has.
//!
//! If a peer receives a `Info` message (either directly or through gossip) whose timestamp is
//! strictly newer than that of the `Info` it holds for the peer under the same suite, it updates
//! its local `Record`. This updated `Info` is also used in future gossip messages for sets that
//! register that suite. A peer is dialed at the `Info` with the highest timestamp held for it
//! under a suite it is still accepted under, under its candidate pairs
//! ([Keys and Links](#keys-and-links)). Failed dials count against that address until the peer is
//! dialed at another address or a newer `Info` arrives. Evicting a suite drops the `Info` held
//! under it, so a record verified under an evicted suite has no say in where the peer is dialed:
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
//! ## Known Limits
//!
//! - The limits of [lookup](crate::authenticated::lookup#known-limits) on legacy entries a
//!   listener cannot tell apart, on the size of the first frame, and on the spacing of the
//!   dials of a peer with several pairs apply here too.
//! - A legacy entry whose key type is not the type of the names is a wrong registration that
//!   is not detected. Handshakes complete and every connection is then dropped, because the
//!   node cannot sign its legacy record.
//! - With only legacy suites registered, a peer that sends a `NamedPeers` message is not
//!   disconnected for its message type. The message is checked like any other. It is skipped
//!   for a set the receiver does not track, and it closes the connection for a tracked set,
//!   with or without records, as a set of a legacy entry answers with `Peers`.
//! - A gossip record verified just before its set is evicted is dropped if its suite is no
//!   longer accepted when the tracker applies it.
//! - A record of a peer that arrives while no tracked set names the peer is refused, also a
//!   newer one, as the peer is accepted under no suite then. The records held before are kept
//!   while a connection or a reservation keeps the peer, and the newer record is taken once a
//!   set names the peer again and it arrives again.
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
//! use commonware_cryptography::{ed25519, ChaCha20Poly1305, Signer, PrivateKey as _, PublicKey as _, };
//! use commonware_runtime::{deterministic, IoBuf, Metrics, Quota, Runner, Spawner, Supervisor};
//! use commonware_stream::{Entry as _, cups::{self, Cups}, sake::{self, Sake}};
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
//! // A legacy entry names each peer by its key. A named entry makes each name a label for the
//! // key a peer set gives it, at SAKE V2 with its scheme byte. Creating an entry the handshake
//! // holds no key for panics.
//! let handshake = Cups::<_, ChaCha20Poly1305>::new(
//!     Sake::new(
//!         signer.public_key(),
//!         Duration::from_secs(5),
//!         Duration::from_secs(10),
//!     )
//!     .with(signer.clone(), sake::X25519),
//! );
//! let legacy = handshake.keyed::<ed25519::PublicKey, _>(
//!     sake::X25519,
//!     sake::Legacy::V1,
//!     cups::Version::V1,
//! );
//! let named = handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
//!
//! // Configure bootstrappers
//! //
//! // In production, it is likely that the address of bootstrappers will be some public address.
//! let bootstrapper_addr: Ingress = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3001).into();
//! let bootstrappers = vec![(peer1.clone(), bootstrapper_addr, legacy.suite(&()))];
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
//!     // under one entry: names alone for the legacy entry, the key of each name for a named one.
//!     let names = Set::try_from([signer.public_key(), peer1, peer2, peer3]).unwrap();
//!     oracle.track(0, legacy.peers(names.clone()));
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

use commonware_cryptography::Cipher;
use commonware_runtime::IoBuf;
use commonware_stream::{
    Handshake as StreamHandshake, Upgrader as StreamUpgrader,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::Array;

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

/// Signs and verifies discovery address records under the key a suite `S` gives a peer `N`.
pub trait Records<N: Array, S>: Send + Sync + 'static {
    /// Returns an upper bound on the encoded size of a signature under any suite.
    fn max_signature_size(&self) -> usize;

    /// Signs `message` in `namespace` with the key the own suite `own` names for the local
    /// name, returning the encoded signature bytes.
    ///
    /// `own` is a suite that peers hold for the local node: the one a peer set registers for
    /// it, or the one a connection authenticated it under. Returns `None` if the local node
    /// does not hold that key.
    fn sign(&self, own: &S, namespace: &[u8], message: &[u8]) -> Option<IoBuf>;

    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite`
    /// gives the peer named `name`.
    ///
    /// Returns `false` if the suite gives no key for that name.
    fn verify(
        &self,
        name: &N,
        suite: &S,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Returns the scheme byte carried in named address records signed under `suite`, or `None`
    /// if the suite uses legacy keyed records (`Greeting` / `Peers`, verified under the peer's
    /// name alone).
    fn scheme(&self, suite: &S) -> Option<u8>;

    /// Returns the encoded width of a signature made by a key of the name's own type (for legacy
    /// `Greeting` / `Peers` gossip), or `None` when peer names are not signing keys.
    fn keyed_signature_size(&self) -> Option<usize>;

    /// Returns whether `signature` verifies `message` in `namespace` under the key `name`
    /// itself is.
    ///
    /// Returns `false` when peer names are not signing keys or `name` does not decode as one.
    fn verify_keyed(&self, name: &N, namespace: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// An upgrader that authenticates connections and signs and verifies discovery address records
/// under the same suites.
pub trait Upgrader: StreamUpgrader<Name: Array> + Records<Self::Name, Self::Suite> {}

impl<U> Upgrader for U where U: StreamUpgrader<Name: Array> + Records<U::Name, U::Suite> {}

/// Signs with the signer whose key an own suite names, and verifies under the configuration a
/// suite selects alone.
impl<N: Array> Records<N, sake::Suite> for Sake<N> {
    fn max_signature_size(&self) -> usize {
        Self::max_signature_size(self)
    }

    fn sign(&self, own: &sake::Suite, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
        Self::sign(self, own, namespace, message)
    }

    fn verify(
        &self,
        name: &N,
        suite: &sake::Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        Self::verify(self, name, suite, namespace, message, signature)
    }

    fn scheme(&self, suite: &sake::Suite) -> Option<u8> {
        suite.scheme()
    }

    fn keyed_signature_size(&self) -> Option<usize> {
        Self::keyed_signature_size(self)
    }

    fn verify_keyed(&self, name: &N, namespace: &[u8], message: &[u8], signature: &[u8]) -> bool {
        Self::verify_keyed(self, name, namespace, message, signature)
    }
}

/// Signs and verifies with the handshake, under the handshake's part of each suite.
impl<H, C: Cipher> Records<H::Name, cups::Suite<H::Suite>> for Cups<H, C>
where
    H: StreamHandshake<Name: Array> + Records<H::Name, H::Suite>,
{
    fn max_signature_size(&self) -> usize {
        self.handshake.max_signature_size()
    }

    fn sign(&self, own: &cups::Suite<H::Suite>, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
        self.handshake.sign(own.handshake(), namespace, message)
    }

    fn verify(
        &self,
        name: &H::Name,
        suite: &cups::Suite<H::Suite>,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.handshake
            .verify(name, suite.handshake(), namespace, message, signature)
    }

    fn scheme(&self, suite: &cups::Suite<H::Suite>) -> Option<u8> {
        self.handshake.scheme(suite.handshake())
    }

    fn keyed_signature_size(&self) -> Option<usize> {
        self.handshake.keyed_signature_size()
    }

    fn verify_keyed(
        &self,
        name: &H::Name,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.handshake
            .verify_keyed(name, namespace, message, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CheckedSender as _, FixedEntry, Ingress, LimitedSender as _, Manager, PeerSet, Provider,
        Receiver, Recipients, Sender, TrackedPeers,
        authenticated::{
            MAX_PAYLOAD_OVERHEAD, channels,
            relay::Relay,
            router::{Actor as RouterActor, Config as RouterConfig, Messenger as RouterMessenger},
        },
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::{Decode as _, DecodeExt as _, Encode as _, FixedSize as _};
    use commonware_cryptography::{ChaCha20Poly1305, Signer, ed25519, secp256r1::standard};
    use commonware_macros::{select, select_loop, test_group, test_traced};
    use commonware_runtime::{
        Clock, Handle, IoBuf, Metrics, Network as RNetwork, Quota, Resolver, Runner, Spawner,
        Supervisor as _, deterministic,
        telemetry::metrics::{count_running_tasks, metric_samples},
        tokio,
    };
    use commonware_stream::{Entry as _, Peers, SakeCups, SakeCupsSuite};
    use commonware_utils::{
        NZDuration, NZU32, NZUsize, SystemTimeExt as _, TryCollect, Widen,
        channel::mpsc,
        hostname,
        ordered::{Map, Set},
        sequence::FixedBytes,
    };
    use rand_core::{CryptoRng, Rng};
    use std::{
        collections::HashSet,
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

    const MAX_MESSAGE_SIZE: u32 = 1_024 * 1_024; // 1MB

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
        SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
            sake::X25519,
            sake::Legacy::V1,
            cups::Version::V1,
        )
    }

    /// Entry of the protocol [Config::test] runs: peers named by their Ed25519 keys at SAKE V1
    /// and CUPS V1.
    type Legacy = cups::Entry<sake::Keyed<ed25519::PublicKey, sake::X25519>>;

    /// Returns the entry that makes [keyed_suite], from a handshake configured as
    /// [Config::test] configures every node.
    fn legacy() -> Legacy {
        let signer = ed25519::PrivateKey::from_seed(0);
        Config::test(signer, local_address(0), Vec::new(), 0)
            .handshake
            .keyed(sake::X25519, sake::Legacy::V1, cups::Version::V1)
    }

    /// Binds every peer in peers to the entry of [keyed_suite].
    fn keyed_peers<R>(peers: R) -> Peers<Legacy, TrackedPeers<Set<ed25519::PublicKey>>>
    where
        R: Into<TrackedPeers<Set<ed25519::PublicKey>>>,
    {
        legacy().peers(peers.into())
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
            assert!(data_frame < config1.max_gossip_size());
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
            assert!(data_frame < config.max_gossip_size());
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

            // All peers are connected, so trigger graceful shutdown by stopping the context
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

    /// Checks that a set tracked through [FixedEntry] reaches the oracle under the entry with
    /// its primary and secondary peers.
    #[test_traced]
    fn test_fixed_entry_tracks_both_roles() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let signer = ed25519::PrivateKey::from_seed(0);
            let config = Config::test(signer, local_address(3000), Vec::new(), 1_024 * 1_024);
            let entry: Legacy =
                config
                    .handshake
                    .keyed(sake::X25519, sake::Legacy::V1, cups::Version::V1);
            let (network, oracle) = Network::new(context.child("network"), config);
            network.start();
            let mut fixed = FixedEntry::new(oracle, entry);
            let mut subscription = fixed.subscribe().await;

            // Track one primary and one secondary peer as a network without suites takes them.
            let expected = TrackedPeers::new(
                Set::from_iter_dedup([ed25519::PrivateKey::from_seed(1).public_key()]),
                Set::from_iter_dedup([ed25519::PrivateKey::from_seed(2).public_key()]),
            );
            assert!(Manager::track(&mut fixed, 1, expected.clone()).accepted());

            // The oracle reports the set with both roles.
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(update.latest, expected);
            assert_eq!(fixed.peer_set(1).await, Some(expected));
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

    const GOSSIP_NAMESPACE: &[u8] = b"gossip";
    const GOSSIP_MESSAGE: &[u8] = b"message";

    /// Checks that [Sake] signs with the signer of the configuration a suite selects and verifies
    /// under the key a suite gives a name: the name itself under a keyed suite, the suite's key
    /// under a named one, and nothing under a keyed suite whose name is not a key.
    #[test]
    fn test_sake_verifies_under_the_suite_key() {
        let signer = ed25519::PrivateKey::from_seed(0);
        let key = signer.public_key();
        let keyed = sake::Suite::keyed::<ed25519::PublicKey, _>(sake::X25519, sake::Legacy::V1);
        let labeled = sake::Suite::named(key.clone(), sake::X25519, 0);
        let other = sake::Suite::named(
            ed25519::PrivateKey::from_seed(1).public_key(),
            sake::X25519,
            0,
        );
        fn sake<N>(name: N, signer: ed25519::PrivateKey) -> Sake<N> {
            Sake::new(name, Duration::from_secs(5), Duration::from_secs(10))
                .with(signer, sake::X25519)
        }

        // A peer named by its key verifies under a keyed suite.
        let handshake = sake(key.clone(), signer.clone());
        let signature = handshake
            .sign(&keyed, GOSSIP_NAMESPACE, GOSSIP_MESSAGE)
            .unwrap();
        let verify = |name, suite| {
            handshake.verify(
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

        // A secp256r1 name is not the encoding of an Ed25519 key.
        let name = standard::PrivateKey::from_seed(0).public_key();
        let handshake = sake(name.clone(), signer);
        let signature = handshake
            .sign(&labeled, GOSSIP_NAMESPACE, GOSSIP_MESSAGE)
            .unwrap();
        let verify = |suite| {
            handshake.verify(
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
                    names[i].clone(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(key.clone(), sake::X25519);
                let upgrader = Cups::<_, ChaCha20Poly1305>::new(handshake);
                let entry =
                    upgrader.named::<ed25519::PublicKey, _>(sake::X25519, 0, cups::Version::V1);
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
            legacy().peers(Set::from_iter_dedup(self.names())).into()
        }

        /// Returns a set that registers every name as a label for the peer's secp256r1 key, under
        /// the entry every peer's handshake runs with both configurations.
        fn secp256r1_set(&self) -> PeerSet<ed25519::PublicKey, SakeCupsSuite> {
            let entry = Cups::<_, ChaCha20Poly1305>::new(self.handshake(0, true))
                .named::<standard::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
            let keys = self.secp256r1.iter().map(|key| key.public_key());
            entry
                .peers(Map::from_iter_dedup(self.names().into_iter().zip(keys)))
                .into()
        }

        /// Returns the handshake of peer `i` with its Ed25519 configuration, and its secp256r1
        /// configuration if `secp256r1` is set.
        fn handshake(&self, i: usize, secp256r1: bool) -> Sake<ed25519::PublicKey> {
            let handshake = Sake::new(
                self.ed25519[i].public_key(),
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .with(self.ed25519[i].clone(), sake::X25519);
            if !secp256r1 {
                return handshake;
            }
            handshake.with(self.secp256r1[i].clone(), sake::X25519)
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
                self.handshake(i, true),
                dialable,
                tracked,
                stage,
            )
        }

        /// Starts peer `i` on `handshake`, advertising `dialable`, tracking `tracked` sets, and
        /// broadcasting `stage`. Returns its oracle and the receiver of its broadcasts.
        fn start_with(
            &self,
            context: &deterministic::Context,
            i: usize,
            handshake: Sake<ed25519::PublicKey>,
            dialable: SocketAddr,
            tracked: NonZeroUsize,
            stage: Arc<AtomicU8>,
        ) -> (
            Oracle<ed25519::PublicKey, SakeCupsSuite>,
            channels::Receiver<ed25519::PublicKey>,
        ) {
            let names = self.names();
            let bootstrappers = if i == 0 {
                Vec::new()
            } else {
                vec![(names[0].clone(), self.address(0).into(), keyed_suite())]
            };
            let mut config = Config::local(
                Cups::<_, ChaCha20Poly1305>::new(handshake),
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

            // When peer 1 connected to peer 2, as its tracker reports it.
            let connected_since = || -> Option<u64> {
                let metrics = context.encode();
                let peer = format!("peer=\"{}\"", names[2]);
                metric_samples(&metrics, "tracker_directory_connected")
                    .find(|(labels, _)| labels.contains("index=\"1\"") && labels.contains(&peer))
                    .map(|(_, value)| value.parse().unwrap())
            };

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

    /// Checks that a record a multi-configuration [Sake] signs under an Ed25519 configuration is
    /// the record a single-configuration [Sake] with that signer signs, byte for byte, and that
    /// each reads and verifies the other's (including raw [ed25519::Signature] decoding).
    #[test]
    fn test_sake_and_multi_records_match() {
        let signer = ed25519::PrivateKey::from_seed(0);
        let name = signer.public_key();
        let stock = Config::test(signer.clone(), local_address(0), Vec::new(), 0).handshake;
        let multi = Cups::<_, ChaCha20Poly1305>::new(
            Sake::new(
                name.clone(),
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .with(signer, sake::X25519)
            .with(Secp256r1::from_seed(0), sake::X25519),
        );
        let suite = keyed_suite();
        let types::Signed::Keyed(stock_record) = types::Myself {
            name: name.clone(),
            ingress: local_address(3000).into(),
            timestamp: 1_234,
            namespace: GOSSIP_NAMESPACE.to_vec(),
            keys: Arc::new(stock.clone()),
        }
        .sign(&suite)
        .unwrap() else {
            panic!("expected legacy keyed record");
        };
        let types::Signed::Keyed(multi_record) = types::Myself {
            name,
            ingress: local_address(3000).into(),
            timestamp: 1_234,
            namespace: GOSSIP_NAMESPACE.to_vec(),
            keys: Arc::new(multi.clone()),
        }
        .sign(&suite)
        .unwrap() else {
            panic!("expected legacy keyed record");
        };
        assert_eq!(stock_record.encode(), multi_record.encode());

        // Each reads and verifies the record of the other, and the wire bytes match a typed
        // Ed25519 record.
        let verifies = |handshake: &SakeCups<ed25519::PublicKey, ChaCha20Poly1305>,
                        info: &types::Info<ed25519::PublicKey>| {
            let message = (info.ingress.clone(), info.timestamp).encode();
            Records::verify(
                handshake,
                &info.name,
                &suite,
                GOSSIP_NAMESPACE,
                &message,
                info.signature.0.as_ref(),
            )
        };
        let width = Records::keyed_signature_size(&multi).unwrap();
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
                    names[i].clone(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(key.clone(), sake::X25519);
                let upgrader = Cups::<_, ChaCha20Poly1305>::new(handshake);
                let entry =
                    upgrader.named::<ed25519::PublicKey, _>(sake::X25519, 0, cups::Version::V1);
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
}
