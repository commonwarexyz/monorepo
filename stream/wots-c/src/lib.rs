//! Authenticate an ordered stream with WOTS+C signatures.
//!
//! [SAKE](commonware_stream::sake) authenticates both peers and their fresh
//! [WOTS+C chain keys](ChainKey). Each direction uses its own chain to sign
//! records in order. Payloads travel in cleartext.
//!
//! The default `WotsCBlake3W256Balanced` adds 288 signature bytes per record.
//! `WotsCBlake3W16` uses smaller key tables.
//!
//! # Upgrading from CUPS
//!
//! [Chains] plugs into [SakeSigned](commonware_stream::signed::SakeSigned), which also serves
//! every [SakeCups](commonware_stream::SakeCups) entry. Register a key for [Chains] on the
//! node's identity, add an entry and track a peer set under it. The node keeps its name and
//! listener.
//!
//! ```text
//!   first frame                                  handshake      records
//!   name                                         SAKE V0/V1     CUPS
//!   name | scheme | dialer hash | listener hash  SAKE V2        CUPS or WOTS+C
//! ```
//!
//! Each entry selects its own identity key type and transcript hasher. Neither depends on
//! the WOTS+C variant or on any other entry. This node moves from Ed25519 and CUPS to
//! SLH-DSA and WOTS+C.
//!
//! ```
//! use commonware_cryptography::{
//!     Blake3, ChaCha20Poly1305, Sha3_256, Signer as _, ed25519, handshake::sake::signing::Signing,
//! };
//! use commonware_cryptography_slh_dsa::{PrivateKey, PublicKey, SlhDsaSha2_128f};
//! use commonware_stream::{
//!     Entry as _, cups, sake::{self, Identity, Sake}, signed::SakeSigned,
//! };
//! use commonware_stream_wots_c::Chains;
//! use commonware_utils::ordered::{Map, Set};
//! use std::time::Duration;
//!
//! fn configure(
//!     old: ed25519::PrivateKey,
//!     new: PrivateKey<SlhDsaSha2_128f>,
//!     validators: Map<ed25519::PublicKey, PublicKey<SlhDsaSha2_128f>>,
//! ) {
//!     // The old key keeps naming the node.
//!     let identity = Identity::new(old.public_key())
//!         .with::<Blake3>(old, sake::X25519)
//!         .with::<Sha3_256>(new, Signing::<Chains>::default());
//!     let sake = Sake::new(identity, Duration::from_secs(5), Duration::from_secs(10));
//!     let upgrader = SakeSigned::<_, ChaCha20Poly1305, Chains>::new(sake);
//!
//!     // Each entry covers a whole peer set.
//!     let before = upgrader.keyed::<ed25519::PublicKey, _, Blake3>(
//!         sake::X25519, sake::KeyedVersion::V0, cups::Version::V0,
//!     );
//!     let after = upgrader.signed::<PublicKey<SlhDsaSha2_128f>, Sha3_256>(1);
//!
//!     // Track these under successive indices to move the network. The first takes names. The
//!     // second takes the SLH-DSA key of each name.
//!     let names: Set<ed25519::PublicKey> = validators.keys().clone();
//!     let first = before.peers(names);
//!     let second = after.peers(validators);
//! }
//! ```
//!
//! # Handshake
//!
//! SAKE's [signing exchange](commonware_cryptography::handshake::sake::signing) commits
//! the WOTS+C domain and parameters (`N`, `W`, `L` and target sum). Give each hash
//! family its own connection namespace or V2 entry. Each frame carries a length prefix.
//!
//! ```text
//!   Dialer                                                   Listener
//!     |-- name and V2 claim ------------------------------------>|
//!     |-- Syn(time_D, label_D, key_D, identity signature) ------>|
//!     |<-- SynAck(time_L, label_L, key_L, identity signature) ---|
//!     |-- Ack(WOTS+C proof over both offers) ------------------->|
//!     |                                                         |
//!     |-- first record at counter 1 ---------------------------->|
//!     |<-- first record at counter 0 ----------------------------|
//! ```
//!
//! The dialer spends counter 0 on `Ack`. Each direction binds its records to the
//! session identifier returned by SAKE. A replayed `Syn` within the accepted time
//! window can elicit a new reply, but the fresh listener key invalidates the old proof.
//!
//! Limit incoming connections and enforce a deadline covering admission and the
//! whole handshake. Each accepted offer costs the listener two prepared WOTS+C keys
//! and an identity signature. The authenticated P2P networks use listener quotas
//! and [Timeout](commonware_stream::utils::Timeout).
//!
//! SAKE signs transcript summaries in the empty namespace. Reserve it for transcripts
//! when sharing identity keys with an application.
//! [Identity::sign](commonware_stream::sake::Identity::sign) requires a nonempty
//! application namespace.
//!
//! # Records
//!
//! [commonware_stream::utils::codec] frames each record.
//!
//! ```text
//! +--------------------+------------------------+-----------------------------------+
//! | frame_len (1..5 B) | ChainedSignature<V>    | body (1+ length-prefixed entries) |
//! +--------------------+------------------------+-----------------------------------+
//!                                               |
//!                                               v
//! +--------------------+------------+-----------+--------------------+--------------+
//! | len_1 (1..5 B)     | msg_1 (l1) | ...       | len_k (1..5 B)     | msg_k (lk)   |
//! +--------------------+------------+-----------+--------------------+--------------+
//! ```
//!
//! Both [`commonware_stream::Sender::send`] and [`commonware_stream::Sender::send_many`] pass the
//! original payload buffers to the sink. Each connection signs its own record body.
//!
//! [`commonware_stream::Sender::send_many`] packs consecutive messages without splitting them or
//! waiting for more. A packed body may occupy as many bytes as one length-prefixed message at the
//! sender's local limit. Each receiver enforces its own limit on the whole record. A receiver
//! with a smaller limit can reject a batch even when its individual messages fit.
//!
//! ## Sharing payloads across connections
//!
//! Suppose two connections pass the same buffers, `cat` and `fish`, to `send_many`. Each length
//! prefix takes one byte. A message limit of 8 bytes allows 9 body bytes per record. A limit of 4
//! bytes allows 5. Each bracketed record omits its outer frame length.
//!
//! ```text
//!                      +--> budget 9   [sig A | 3 | cat | 4 | fish]
//! shared cat and fish -+
//!                      +--> budget 5   [sig B | 3 | cat] [sig C | 4 | fish]
//! ```
//!
//! Each sender hashes the length prefixes and borrowed payload chunks in wire order. It writes the
//! signature into reserved header space and passes the framing and original chunks to the sink
//! together. The first connection spends one key and the second spends two, each on its own chain.
//!
//! ## Received buffers
//!
//! A message returned by [`commonware_stream::Receiver::recv`] never keeps the bytes of another
//! message alive. The receiver copies each message out of a packed record. A message alone in its
//! record is a view of the received frame and keeps only the signature and length prefixes with it.
//!
//! ```text
//! one entry       [signature | len A | A]               recv -> view of A
//! packed entries  [signature | len A | A | len B | B]   recv -> copy of A, then copy of B
//! ```
//!
//! ## Validation and errors
//!
//! The receiver checks the frame length before reading the body. Its limit is the signature size
//! plus the encoded size of one maximum-length message, including the length prefix. It
//! authenticates and validates the whole body before returning the first message.
//!
//! A local [`Error::SendTooLarge`] leaves the sender usable. A framing, authentication, counter or
//! transport error closes the affected half, as does dropping a pending send or receive. Later
//! operations on that half return [`Error::StreamClosed`]. An empty `send_many` remains a no-op.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(test)]
    mod conformance;
    mod protocol;
    #[cfg(test)]
    mod upgrade;

    pub use protocol::{ChainKey, Chains, Error, Receiver, Sender};
});
