//! Sign the records of a [SIPS] stream with WOTS+C.
//!
//! [Chains] implements [Keys](commonware_cryptography::handshake::sake::authentication::Keys) with
//! one WOTS+C chain per direction. Each signature authenticates a message, its position and the key
//! of the next signature. SIPS frames the records, packs messages into them and enforces limits.
//! Payloads travel in cleartext.
//!
//! The default `WotsCBlake3W256Balanced` adds 288 signature bytes per record.
//! `WotsCBlake3W16` uses smaller key tables.
//!
//! # Upgrading from CUPS
//!
//! [Chains] plugs into [SakeSips], which also serves every [SakeCups] entry. Register a key for
//! [Chains] on the node's identity, add an entry and track a peer set under it. The node keeps its
//! name and listener.
//!
//! ```text
//!   first frame                                  handshake      records
//!   name                                         SAKE V0/V1     CUPS
//!   name | scheme | dialer hash | listener hash  SAKE V2        CUPS or SIPS
//! ```
//!
//! Each entry selects its own identity key type and transcript hasher. Neither depends on
//! the WOTS+C variant or on any other entry. This node moves from Ed25519 and CUPS to
//! SLH-DSA and SIPS.
//!
//! ```
//! use commonware_cryptography::{
//!     Blake3, ChaCha20Poly1305, Sha3_256, Signer as _, ed25519,
//!     handshake::sake::authentication::Authentication,
//! };
//! use commonware_cryptography_slh_dsa::{PrivateKey, PublicKey, SlhDsaSha2_128f};
//! use commonware_parallel::Sequential;
//! use commonware_stream::{Entry as _, SakeSips, cups, sake::{self, Identity, Sake}};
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
//!         .with::<Sha3_256>(new, Authentication::<Chains>::default());
//!     let sake = Sake::new(identity, Duration::from_secs(5), Duration::from_secs(10), Sequential);
//!     let upgrader = SakeSips::<_, ChaCha20Poly1305, Chains>::new(sake);
//!
//!     // Each entry covers a whole peer set.
//!     let before = upgrader.keyed::<ed25519::PublicKey, _, Blake3>(
//!         sake::X25519, sake::KeyedVersion::V0, cups::Version::V0,
//!     );
//!     let after = upgrader.sips::<PublicKey<SlhDsaSha2_128f>, Sha3_256>(1);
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
//! SAKE's [authentication exchange](commonware_cryptography::handshake::sake::authentication)
//! commits the WOTS+C domain and parameters (`N`, `W`, `L` and target sum). Give each hash family
//! its own connection namespace or V2 entry. Each frame carries a length prefix.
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
//! The dialer spends counter 0 on `Ack`. A replayed `Syn` within the accepted time window can
//! elicit a new reply, but the fresh listener key invalidates the old proof.
//!
//! Limit incoming connections and enforce a deadline covering admission and the
//! whole handshake. Each accepted offer costs the listener two prepared WOTS+C keys
//! and an identity signature. The authenticated P2P networks use listener quotas
//! and a handshake timeout.
//!
//! SAKE signs transcript summaries in the empty namespace. Reserve it for transcripts
//! when sharing identity keys with an application.
//!
//! [SIPS]: https://docs.rs/commonware-stream/latest/commonware_stream/sips/index.html
//! [SakeSips]: https://docs.rs/commonware-stream/latest/commonware_stream/sips/struct.SakeSips.html
//! [SakeCups]: https://docs.rs/commonware-stream/latest/commonware_stream/type.SakeCups.html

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

    pub use protocol::{ChainKey, Chains};
});
