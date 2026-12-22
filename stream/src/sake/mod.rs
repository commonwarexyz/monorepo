//! Run [Simple Authenticated Key Exchange (SAKE)](commonware_cryptography::handshake::sake) over
//! an ordered byte stream.
//!
//! [Sake] authenticates the peer and the ephemeral exchange selected by its [Suite].
//! Its [crate::Handshake] implementation returns a confirmed KEM secret for CUPS.
//! Signed streams use the same handshake to authenticate fresh verification keys.
//!
//! # Protocol
//!
//! A [Suite] selects the public key type, exchange and transcript hasher. It determines which key
//! the peer must hold. In V0 and V1 ([KeyedVersion]), the peer's name encodes that key.
//! In [Version::V2], the suite carries the key and the name can be a label.
//!
//! The dialer sends its name in a cleartext prelude. Under [Version::V2] it also sends the scheme
//! byte and the hashes of both public keys, dialer first.
//!
//! ```text
//!   version   prelude                                           length
//!   V0, V1    name                                              N::SIZE
//!   V2(s)     name | s | hash(dialer key) | hash(listener key)  N::SIZE + 65
//! ```
//!
//! The listener passes the claimed name to its bouncer and rejects the connection if the bouncer
//! returns no suites. Under V2, it finds the dialer's key among the accepted suites with the
//! claimed byte and its own key among the signers it holds, each by its hash, and refuses the
//! dialer before reading the `Syn` if either is missing ([Sake]). It then checks the `Syn`
//! once. When no scheme is claimed (V0 or V1), it checks the accepted keyed suites
//! whose `Syn` size matches in order. Only the suite it answers under needs a configuration.
//!
//! The peers then exchange SAKE's `Syn`, `SynAck`, and `Ack`. The listener verifies the signed
//! `Syn` before sending `SynAck`. The dialer sends `Ack` before using the session. The listener
//! returns the admitted name and session only after verifying `Ack`.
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
//! or for the prelude by the size of a name, a scheme byte, and two key hashes.
//! Successful completion leaves subsequent bytes for the record protocol.
//!
//! # Configuration
//!
//! An [Identity] holds the local name and signing keys. Use [Identity::with] to register each
//! signer with a KEM or an exchange of record signing keys, and a transcript hasher. For example,
//! `.with::<Blake3>(signer, X25519)` selects BLAKE3. The set of signers is fixed when the
//! handshake is built.
//!
//! Peers must agree on the application namespace, signature scheme, exchange, transcript
//! hasher and SAKE [Version] before connecting. Each reports the local [Suite] it used.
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
#[commonware_macros::stability(ALPHA)]
pub(crate) use protocol::Material;
pub use protocol::{Error, Identity, Keyed, KeyedVersion, Named, Sake, Suite};

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
#[cfg(test)]
mod test_utils;
