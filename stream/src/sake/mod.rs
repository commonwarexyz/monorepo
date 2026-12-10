//! Run [Simple Authenticated Key Exchange (SAKE)](commonware_cryptography::handshake::sake) over
//! an ordered byte stream.
//!
//! [Sake] implements [crate::Handshake], returning a confirmed secret transcript. The core SAKE
//! documentation specifies the transcript, authentication checks, and security properties.
//!
//! # Protocol
//!
//! A [Suite] selects a configuration of [Sake] by public key and KEM types and says which key
//! a peer must hold. Either the peer is named by that key or the suite carries it. The dialer
//! knows the listener's key from the listener's suite. It first sends its own name in a
//! cleartext prelude, followed under [Version::V2] by the scheme byte:
//!
//! ```text
//!   version   prelude
//!   V0, V1    name
//!   V2(s)     name | s
//! ```
//!
//! The listener passes the claimed name to its bouncer and rejects the connection if the bouncer
//! returns no suites or any suite with no matching configuration. When the dialer claims a V2
//! scheme byte, the listener selects the accepted suite for that scheme and verifies the `Syn`
//! under it once. When no scheme is claimed (legacy V0 or V1), it checks the accepted legacy
//! suites whose `Syn` size matches in order.
//!
//! The peers then exchange SAKE's `Syn`, `SynAck`, and `Ack`. The listener verifies the signed
//! `Syn` before sending `SynAck`. The dialer returns its transcript after sending `Ack`. The
//! listener returns the admitted name and its transcript only after verifying `Ack`.
//!
//! [Version::V1] commits both keys before every signature, so a verified `Syn` and `Ack` prove
//! that the dialer holds the key a suite gives the name it claims. [Version::V0] signs `Syn`
//! before committing the dialer's key, so it proves this only if the signature scheme never
//! lets a signature verify under a public key other than the signer's. With a scheme that
//! admits such key substitution, like ECDSA, a dialer can complete a V0 handshake under a
//! public key other than its own, provided the bouncer returns a keyed suite for a name that
//! is that key.
//!
//! [Version::V2] also commits the name of each peer. V0 and V1 leave names out, so they tie a
//! connection to two keys and to no name. A peer therefore runs V0 or V1 only when its own
//! name is its key under that configuration and the other peer's suite is keyed. A suite at V0 or
//! V1 is rejected otherwise ([Suite]).
//!
//! Every prelude or handshake message has a canonical u32 varint length prefix followed by its
//! encoded bytes. Each frame is decoded exactly and bounded by that type's fixed encoded size,
//! or for the prelude by the size of a name and a scheme byte.
//! Successful completion leaves subsequent bytes for the record protocol.
//!
//! # Configuration
//!
//! [Sake] holds one or more `(Signer, Kem)` configurations under one local name, added with
//! [Sake::with]. Peers must agree on an application-specific namespace, signature scheme, KEM,
//! and SAKE [Version]. These are not negotiated.
//!
//! Each peer samples its local clock when constructing its SAKE context. The dialer does so
//! before sending `Syn`, and the listener after receiving `Syn`. Peer timestamps must lie in
//! `[now - max_handshake_age, now + synchrony_bound)`, with arithmetic saturated at the u64
//! bounds. The dialer checks `SynAck` against its original window.
//!
//! Callers must enforce a deadline covering the whole attempt, including the bouncer. Discard
//! the connection after handshake failure or cancellation.

mod protocol;
pub use commonware_cryptography::handshake::sake::{Version, X25519};
pub use protocol::{Error, Sake, Suite};

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
#[cfg(test)]
mod test_utils;
