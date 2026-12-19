//! Upgrade a running network to new cryptography.
//!
//! Validators are named by an Ed25519 public key that never changes. The network moves from
//! classical cryptography to ML-DSA at epoch `A` and from ML-DSA to FN-DSA at epoch `B`. At
//! epoch `C` every node changes its FN-DSA key, and at epoch `D` the handshake moves from
//! ML-KEM-768 to ML-KEM-1024 ([Plan](config::Plan)). The chain keeps finalizing through all
//! five eras ([Era](types::Era)). The README describes each era, the tracked peer sets, which
//! nodes that are behind the others reach, and what a node registers when it restarts.
//!
//! The classical suite uses BLAKE3 for SAKE and CUPS. From epoch `A`, the new suites use
//! SHA3-256 for SAKE and derive CUPS traffic keys with SHAKE256. A node can still answer
//! classical connections while it tracks a classical peer set.
//!
//! The hash of a block changes too. The block type of a marshal fixes the hash of its blocks, so
//! the hash changes where one marshal hands off to another: SHA-256 under the standard marshal
//! and BLAKE3 under the coding marshal from `A` on ([CodingDigest](types::CodingDigest)). The
//! leader order of an epoch sorts its committee by the same hash, of the epoch number together
//! with each validator's index.
//!
//! # One Validator
//!
//! ```text
//!                               peers
//!                                 |
//!   +-----------------------------+------------------------------+
//!   | lookup network                                             |
//!   | handshake of each peer: a suite its peer sets name         |
//!   +----+----------+-----------+------------+-------------+-----+
//!        | votes    | certs     | resolver   | backfill    | broadcast / shards
//!   +----v----------v-----------v----+       |             |
//!   | mux by epoch                   |       |             |
//!   +----+---------------------------+       |             |
//!        | subchannel e                      |             |
//!   +----v---------------------------+       |             |
//!   | Simplex engine of epoch e      |       |             |
//!   | on the committee of its era    |       |             |
//!   +----+----------------------+----+       |             |
//!        | certificates         | propose, verify          |
//!   +----v-----+          +-----v----------------------+   |
//!   | Lift     |--------->| Inline / coding::Marshaled |   |
//!   +----------+  variant +-----+----------------------+   |
//!              of committee     | blocks, certificates     |
//!   +---------------------------v------------v-------------v-----+
//!   | standard & coding marshals on impl_certificate_indexed!    |
//!   | (coding starts at A with Start::Anchor)                    |
//!   +----+--------------------------------------------------+----+
//!        | finalized blocks, in contiguous height order     |
//!   +----v----------+                             +---------v----+
//!   | application   |                             | orchestrator |
//!   +---------------+                             +--------------+
//!                                starts the engine of the next epoch
//! ```
//!
//! # One Plan
//!
//! Five parts must agree on the era of an epoch, and each follows [Plan](config::Plan):
//!
//! - The handshake holds every key from the start, registered with the KEM and transcript
//!   hasher of every entry that uses it ([Keys::handshake](keys::Keys::handshake),
//!   [Entries](keys::Entries)). The suites of a connection select the keys and the entry.
//! - The peer sets of an epoch register every node under one entry with one key
//!   ([Plan::peer_sets](config::Plan::peer_sets)). The network keeps a connection made under
//!   an older pair of suites until its replacement under a newer one connects.
//! - The [orchestrator] starts the engine of each epoch on the committee of its era
//!   ([Era::committee](types::Era::committee)).
//! - [Lift](lift::Lift) wraps the certificates of an engine as the variant of that committee.
//! - Marshal picks the committee of a certificate from the certificate's epoch. A node names
//!   each epoch when it enters it and keeps the names across restarts
//!   ([Epochs](epochs::Epochs)).
//!
//! # Eras, Entries, and Committees
//!
//! An era changes the registry entry of the handshake, the keys, or both:
//!
//! ```text
//!   era         entry (scheme byte)   handshake key   committee   certificate keys
//!   Classical   classical             Ed25519         Classical   BLS12-381
//!   MlDsa       ml_dsa (0)            ML-DSA-65       MlDsa       ML-DSA-65
//!   FnDsa       fn_dsa (1)            FN-DSA-512      FnDsa       FN-DSA-512
//!   Rekeyed     fn_dsa (1)            FN-DSA-512'     Rekeyed     FN-DSA-512'
//!   MlKem1024   ml_kem_1024 (2)       FN-DSA-512'     Rekeyed     FN-DSA-512'
//! ```
//!
//! The scheme byte names an entry, never a key: `Rekeyed` gives every node a new key under the
//! byte of `FnDsa`. The epoch names the committee, never the certificate: the certificates of
//! `FnDsa` and `Rekeyed` encode alike, and each verifies only under the keys of its epoch.
//!
//! # Nodes That Are Behind
//!
//! A validator that restarts after an upgrade, or a node that joins late, starts in an epoch
//! the network has left, with peer sets older than those of the others. It dials the keys and
//! the entry it knows, and the others answer while they track a set that names them. The others
//! dial their newest suites first and fall back to those of older sets until one is a suite the
//! node registered. Once connected, it catches up one epoch at a time. For each epoch it
//! missed, it fetches the finalization of the last block, verifies it under the committee of
//! that epoch, and processes the blocks of the epoch ([orchestrator]).
//!
//! # Restart
//!
//! The network keeps no peer set across a restart. A node that starts in an epoch registers
//! the sets it would track had it run from genesis ([Plan::tracked](config::Plan::tracked)),
//! so it accepts the same suites as a node that kept running.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

pub mod application;
pub mod config;
pub mod epochs;
pub mod handshake;
pub mod keys;
pub mod lift;
pub mod orchestrator;
pub mod types;
pub mod validator;

#[cfg(test)]
mod tests;
