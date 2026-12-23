//! Signed In-order Plaintext Stream (SIPS).
//!
//! SIPS authenticates ordered messages with fresh signing [Keys] in each direction. Messages
//! travel in cleartext. It is the counterpart of [CUPS](crate::cups), which encrypts them.
//!
//! ```text
//!            session from SAKE        order           on the wire
//!   CUPS     shared secret            Cipher          length | ciphertext | tag
//!   SIPS     fresh signing keys       Keys            length | signature | entries
//! ```
//!
//! # Setup
//!
//! [SAKE](crate::sake) authenticates both peers and one fresh key from each. The dialer signs its
//! first message to confirm the exchange, before any record. Both peers derive the same session
//! identifier.
//!
//! Each direction signs its records in its own namespace: `_COMMONWARE_STREAM_SIPS_D2L` from the
//! dialer or `_COMMONWARE_STREAM_SIPS_L2D` from the listener, followed by the session identifier.
//! That identifier commits the domain and the parameters of `K`.
//!
//! [SakeSips] runs the handshake. It also serves every
//! [SakeCups](crate::SakeCups) entry, so one listener can move a network between the two record
//! protocols. `commonware-stream-wots-c` provides [Keys] for WOTS+C and shows such a move.
//!
//! # Records
//!
//! [crate::utils::codec] frames each record.
//!
//! ```text
//! +--------------------+------------------------+-----------------------------------+
//! | frame_len (1..5 B) | signature              | body (1+ length-prefixed entries) |
//! +--------------------+------------------------+-----------------------------------+
//!                                               |
//!                                               v
//! +--------------------+------------+-----------+--------------------+--------------+
//! | len_1 (1..5 B)     | msg_1 (l1) | ...       | len_k (1..5 B)     | msg_k (lk)   |
//! +--------------------+------------+-----------+--------------------+--------------+
//! ```
//!
//! The signature covers the body. Empty messages are valid. A body without entries is not.
//!
//! [Sender::send_many](crate::Sender::send_many) packs consecutive messages without splitting them
//! or waiting for more. A packed body may occupy as many bytes as one length-prefixed message at
//! the smaller of the sender's own limit and the limit its caller passes. Each receiver enforces
//! its own limit on the whole record. A receiver with a smaller limit can reject a batch even when
//! its individual messages fit, so callers pass a limit the peer accepts.
//!
//! ## Sharing payloads across connections
//!
//! Suppose two connections pass the same buffers, `cat` and `fish`, to `send_many`. Each length
//! prefix takes one byte. A limit of 8 bytes allows 9 body bytes per record. A limit of 4
//! bytes allows 5. Each bracketed record omits its outer frame length.
//!
//! ```text
//!                      +--> budget 9   [sig A | 3 | cat | 4 | fish]
//! shared cat and fish -+
//!                      +--> budget 5   [sig B | 3 | cat] [sig C | 4 | fish]
//! ```
//!
//! Each sender signs the length prefixes and borrowed payload chunks in wire order. It writes the
//! signature into reserved header space and passes the framing and original chunks to the sink
//! together. The first connection signs once and the second signs twice, each with its own key.
//!
//! ## Received buffers
//!
//! A message returned by [Receiver::recv](crate::Receiver::recv) never keeps the bytes of another
//! message alive. The receiver copies each message out of a packed record. A message alone in its
//! record is a view of the received frame and keeps only the signature and length prefixes with it.
//!
//! ```text
//! one entry       [signature | len A | A]               recv -> view of A
//! packed entries  [signature | len A | A | len B | B]   recv -> copy of A, then copy of B
//! ```
//!
//! # Security
//!
//! [Keys] enforces order: modified, replayed, or reordered records cannot verify at the next
//! position. The receiver checks the frame length before reading the body. It verifies the
//! signature and validates every entry before returning the first message.
//!
//! A message over the local limit leaves the sender usable. Any other error closes that half, as
//! does dropping a pending send or receive. Later operations on it return [Error::StreamClosed].
//! An empty `send_many` remains a no-op.
//!
//! SIPS provides no confidentiality. It adds no authenticated end-of-stream marker, so it does not
//! establish whether a closed connection delivered every intended message.
//!
//! [Keys]: commonware_cryptography::handshake::sake::signing::Keys

#[cfg(test)]
mod mocks;
mod protocol;
mod upgrade;

pub use protocol::{Error, Receiver, Sender, max_size};
pub use upgrade::{Entry, Half, HalfError, Material, SakeSips, Suite};

/// The local role determines which direction each key signs.
#[derive(Clone, Copy, Debug)]
enum Role {
    /// Initiated the connection.
    Dialer,
    /// Accepted the connection.
    Listener,
}
