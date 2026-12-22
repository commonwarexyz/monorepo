//! Authenticate an ordered stream with WOTS+C signatures.
//!
//! [WotsC] uses identity signatures to authenticate both peers in the handshake. Each
//! direction uses a fresh chain of [WOTS+C signatures] to authenticate records in order and reject
//! replays. The peers exchange no shared secret. Payloads travel in cleartext.
//!
//! [WOTS+C signatures]: commonware_cryptography_wots_c::ChainedSignature
//!
//! The default `WotsCBlake3W256Balanced` adds 288 signature bytes per record.
//! `WotsCBlake3W16` uses smaller key tables.
//!
//! # Online upgrades
//!
//! [Registry](commonware_stream::signed::Registry) can serve SAKE/CUPS and WOTS+C on
//! one listener. The node keeps its SAKE name. The registered peer set assigns each
//! name a signing key for the WOTS+C entry.
//!
//! ```text
//!   SAKE keyed     name                                       -> SAKE -> CUPS
//!   SAKE named     name | entry | dialer hash | listener hash -> SAKE -> CUPS
//!   WOTS+C named   name | entry | dialer hash | listener hash -> WOTS+C
//! ```
//!
//! Each opening frame has a length prefix. The registry hashes both identity keys
//! with the SAKE V2 key encoding and the entry's transcript hasher. Give each
//! configuration its own entry byte. After the chain parameters, each peer commits
//! that byte, the dialer name and the listener name as separate transcript packets.
//! Standalone [WotsC] starts directly with `Syn` and omits these packets.
//!
//! # Examples
//!
//! A node can keep BLAKE3 for its WOTS+C chains and use SHA3-256 for the handshake.
//!
//! ```
//! use commonware_cryptography::{Blake3, ChaCha20Poly1305, Sha3_256, ed25519};
//! use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128f};
//! use commonware_cryptography_wots_c::WotsCBlake3W256Balanced;
//! use commonware_stream::{SakeCups, cups, sake, signed::Registry};
//! use commonware_stream_wots_c::{Config, WotsC};
//!
//! fn configure(cups: SakeCups<ed25519::PublicKey, ChaCha20Poly1305>,
//!              signer: PrivateKey<SlhDsaSha2_128f>) {
//!     let signed = WotsC::<_, WotsCBlake3W256Balanced, Sha3_256>::new(signer, Config::default());
//!     let registry = Registry::new(cups, 3, signed);
//!     let _classical = registry.keyed::<ed25519::PublicKey, _, Blake3>(
//!         sake::X25519, sake::KeyedVersion::V0, cups::Version::V0,
//!     );
//!     let _hash_based = registry.signed();
//! }
//! ```
//!
//! # Handshake
//!
//! ```text
//!   Dialer (D)                                                    Listener (L)
//!     |                                                                 |
//!     |--- Syn { D, t_D, max_D, label_D, K_0_D, sig_D } --------------->|
//!     |                                                                 | bouncer(D) first
//!     |                                                                 | verify |t_D - rx| <= skew
//!     |                                                                 | verify sig_D
//!     |<-- SynAck { t_L, max_L, label_L, K_0_L, sig_L } ----------------|
//!     | verify |t_L - now| <= skew, sig_L under expected L              |
//!     |                                                                 |
//!     |--- Ack (WOTS+C under K_0_D -> K_1_D over transcript) ---------->|
//!     |                                                                 | verify Ack, advance D -> K_1_D
//!     |<================= Ordered Authenticated Stream ================>|
//! ```
//!
//! Both peers start a [V1 transcript](commonware_cryptography::handshake::start_transcript)
//! with the connection namespace, the WOTS+C protocol label and the chain parameters (`N`,
//! `W`, `L` and target sum). In `WotsC<S, V, H>`, `H` selects the transcript hasher
//! (BLAKE3 by default) independently of the chain variant `V`. Peers agree on both
//! in advance. Give each supported WOTS+C hash family a distinct connection namespace.
//! A peer using a different frame size may wait until the caller's handshake deadline.
//!
//! ```text
//!                     packets appended                signed by
//! Syn     t_D | L | D | (max_D, label_D, K_0_D)      D on the Syn fork
//! SynAck  t_L | (max_L, label_L, K_0_L)              L on the SynAck fork
//! Ack     no further packets                         K_0_D on the full summary
//! ```
//!
//! Each parenthesized offer is one fixed-width packet in wire order. Signatures stay outside the
//! transcript. A separate session fork supplies the identifier for both record directions. `Ack`
//! spends dialer counter 0, so data starts at counter 1 from the dialer and 0 from the listener.
//!
//! A valid `Syn` can be replayed within [Config::synchrony_bound] (60 seconds by default).
//! For each admitted copy the listener verifies the signature, generates two WOTS+C keys
//! and signs a fresh `SynAck`. It holds both key tables while waiting for `Ack`. Replaying
//! an old `Ack` cannot complete the session because it binds a different listener offer.
//!
//! Limit incoming connections and enforce a deadline on the whole handshake, including
//! the bouncer. The authenticated P2P networks use listener quotas and
//! [Timeout](commonware_stream::utils::Timeout). Direct users must set their own limits.
//!
//! ## Sharing an identity key
//!
//! SAKE and WOTS+C can share a connection namespace, including `b""`. Distinct protocol labels
//! separate their transcripts. Both sign transcript summaries under the empty signing namespace.
//! Reserve it for transcripts wherever the identity key is used.
//! [Identity::sign](commonware_stream::sake::Identity::sign) takes a
//! [NonEmptyBytes](struct@commonware_utils::NonEmptyBytes) namespace for application signatures.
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
//! smaller of the two limits. Each message is checked against the local limit before signing. A
//! message that exceeds only the peer's limit travels alone and the peer rejects it.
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
    mod registry;

    pub use protocol::{Config, Error, Receiver, Sender, WotsC};
});
