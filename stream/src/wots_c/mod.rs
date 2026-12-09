//! Hash-only, no-shared-secret authenticated ordered stream built over WOTS+C.
//!
//! Unlike [`crate::cups::Cups`] and [`crate::sake::Sake`], this stream performs no key exchange,
//! derives no shared secret, and uses no symmetric cipher or AEAD. It provides peer identity
//! authentication, message integrity, ordering, and replay protection using only a stateless
//! identity signature during the handshake (for example `SLH-DSA-B-128s`) and chained WOTS+C
//! signatures on subsequent records (defaulting to `WotsCBlake3W16`).
//!
//! Because there is no encryption, payloads travel in cleartext with an authenticating
//! [`ChainedSignature`](commonware_cryptography_wots_c::ChainedSignature). For 1-to-many
//! dissemination (blocks, votes, transactions), [`BroadcastSender`] signs a message once into
//! a shared buffer that can be cloned zero-copy to any number of [`BroadcastReceiver`] peers.
//!
//! # Handshake
//!
//! ```text
//!   Dialer (D)                                             Listener (L)
//!     |                                                          |
//!     |--- Syn { D, t_D, nonce_D, label_D, K_0_D, sig_D } ------>|
//!     |                                                          | bouncer(D) first
//!     |                                                          | verify |t_D - now| <= skew
//!     |                                                          | verify sig_D
//!     |<-- SynAck { L, t_L, nonce_L, label_L, K_0_L, sig_L } ----|
//!     | verify L == peer, |t_L - now| <= skew, sig_L             |
//!     |                                                          |
//!     |--- Ack (WOTS+C under K_0_D -> K_1_D over transcript) --->|
//!     |                                                          | verify Ack, advance D -> K_1_D
//!     |<============== Ordered Authenticated Stream ============>|
//! ```
//!
//! # Records and Coalescing
//!
//! Each wire frame is length-prefixed via [`crate::utils::codec`] and carries one
//! `ChainedSignature<V>` followed by a typed body:
//!
//! - `0x00 || payload`: one message (zero extra framing overhead per single [`crate::Sender::send`]).
//! - `0x01 || varint(count) || (varint(len_i) || msg_i)*`: coalesced batch emitted by
//!   [`crate::Sender::send_many`], amortizing one WOTS+C signature across multiple messages while
//!   preserving every message boundary on [`crate::Receiver::recv`].
//!
//! Frame lengths are checked against `max_message_size` before allocating. Any authentication,
//! framing, or transport error poisons the half so later calls fail with [`Error::StreamClosed`].

mod broadcast;
#[cfg(test)]
mod conformance;
mod protocol;

pub use broadcast::{BroadcastError, BroadcastReceiver, BroadcastSender};
pub use protocol::{Config, Error, Receiver, Sender, WotsCStream};
