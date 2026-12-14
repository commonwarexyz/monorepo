//! Hash-only, no-shared-secret authenticated ordered stream built over WOTS+C.
//!
//! Unlike [`commonware_stream::cups::Cups`] and [`commonware_stream::sake::Sake`], this stream performs no key exchange,
//! derives no shared secret, and uses no symmetric cipher or AEAD. It provides peer identity
//! authentication, message integrity, ordering, and replay protection using only a stateless
//! identity signature during the handshake (for example `SLH-DSA-B-128s`) and chained WOTS+C
//! signatures on subsequent records (defaulting to `WotsCBlake3W256Balanced` at 276 B per record
//! for 1-to-1 streams, and `WotsCBlake3W256` at 276 B for [`BroadcastSender`] fan-out, while
//! lower-RAM `WotsCBlake3W16` remains available as an explicit `Variant`).
//!
//! Because there is no encryption, payloads travel in cleartext with an authenticating
//! [`ChainedSignature`](crate::ChainedSignature). For 1-to-many
//! dissemination (blocks, votes, transactions), [`BroadcastSender`] signs a message once into
//! a shared buffer that can be cloned zero-copy to any number of [`BroadcastReceiver`] peers.
//! Callers own authentic anchor distribution, fresh single-use `(seed, label)` selection per
//! broadcast chain (including across restarts), and gap-free ordered delivery to receivers.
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
//! Handshake transcripts bind the local WOTS+C variant parameters (hash family, `N`, `W`, `L`,
//! and target sum) and each peer's `max_message_size` without wire negotiation. Mismatched
//! variants never complete past `Syn` (equal-width variants fail verification at `Syn`, while
//! differing key widths fail or wait until the caller's deadline).
//!
//! # Records
//!
//! Every record uses one wire layout framed via [`commonware_stream::utils::codec`]:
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
