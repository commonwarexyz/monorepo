//! Authenticate an ordered stream with WOTS+C signatures.
//!
//! [WotsCStream] uses identity signatures to authenticate both peers in the handshake. Each
//! direction uses a fresh chain of [WOTS+C signatures] to authenticate records in order and reject
//! replays. The peers exchange no shared secret. Payloads travel in cleartext.
//!
//! [WOTS+C signatures]: commonware_cryptography_wots_c::ChainedSignature
//!
//! [BroadcastSender] signs one frame for all [BroadcastReceiver] peers. Each receiver needs an
//! authenticated starting point and every frame in order. Start a fresh chain after a restart.
//!
//! The defaults are `WotsCBlake3W256Balanced` for streams and `WotsCBlake3W256` for broadcast.
//! Both add 276 signature bytes per record. `WotsCBlake3W16` uses smaller key tables.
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
//! with the connection namespace, the WOTS+C protocol label and the local suite. The suite
//! identifies the hash family, `N`, `W`, `L` and target sum. Peers must agree on it in advance.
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
//! `ChainedSignature<V>` authenticates the entire record body. [`commonware_stream::Sender::send`]
//! sends a single message and can forward a single-chunk payload without copying it.
//!
//! [`commonware_stream::Sender::send_many`] packs consecutive messages without splitting them or
//! waiting for more. A packed body may occupy as many bytes as one length-prefixed message at the
//! smaller of the two limits. Each message is checked against the local limit before signing. A
//! message that exceeds only the peer's limit travels alone and the peer rejects it.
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
    mod broadcast;
    #[cfg(test)]
    mod conformance;
    mod protocol;

    pub use broadcast::{BroadcastError, BroadcastReceiver, BroadcastSender};
    pub use protocol::{Config, Error, Receiver, Sender, WotsCStream};
});
