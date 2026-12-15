//! Authenticate an ordered stream with WOTS+C signatures.
//!
//! [WotsCStream] authenticates each peer with a stateless identity signature during the
//! handshake. Each direction then uses a fresh chain of [WOTS+C signatures](crate::ChainedSignature)
//! to authenticate records in order and reject replays. Payloads travel in cleartext.
//! The peers exchange no shared secret.
//!
//! [BroadcastSender] signs once and shares the same buffer with any number of [BroadcastReceiver]
//! peers. Callers must authenticate the initial anchor, use a fresh `(seed, label)` for every
//! chain, including after a restart, and deliver records in order without gaps.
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
//! Each parenthesized offer is one fixed-width packet in wire order. Signatures stay outside
//! the transcript. A separate session fork supplies the identifier for both record directions.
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
//! `ChainedSignature<V>` signs the entire record body. [`commonware_stream::Sender::send`] emits a
//! single-message record without copying single-chunk payloads. [`commonware_stream::Sender::send_many`]
//! greedily packs consecutive queued messages into one signed record while the encoded body
//! fits within the peer's single-record bound (`min(local_max, peer_max)`), never splitting a
//! message across frames and never waiting for additional messages.
//!
//! Inbound frame lengths are checked against the receiver's single-record bound
//! (`ChainedSignature::<V>::SIZE + varint(max_message_size) + max_message_size`) before reading
//! the body. Preflight [`Error::SendTooLarge`] rejections leave the sender usable. Any terminal
//! authentication, framing, counter exhaustion, transport error, or dropped pending record
//! operation poisons the half so later receives and non-empty sends fail with
//! [`Error::StreamClosed`] (an empty `send_many` remains a no-op).

mod broadcast;
#[cfg(test)]
mod conformance;
mod protocol;

pub use broadcast::{BroadcastError, BroadcastReceiver, BroadcastSender};
pub use protocol::{Config, Error, Receiver, Sender, WotsCStream};
