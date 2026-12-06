//! Upgrade a running network to post-quantum cryptography at an epoch boundary.
//!
//! Validators are named by an Ed25519 public key that never changes. At a configured epoch
//! `A` every part of the network that a quantum computer threatens changes at once, and the
//! chain keeps finalizing:
//!
//! ```text
//!   epochs          0 .. A-1                          A ..
//!   handshake       SAKE V0, X25519, Ed25519 key      SAKE V2, ML-KEM-768, ML-DSA-65 key
//!   records         CUPS V0                           CUPS V1
//!   certificates    BLS12-381 multisig                ML-DSA-65
//! ```
//!
//! # One Validator
//!
//! ```text
//!                               peers
//!                                 |
//!   +-----------------------------+------------------------------+
//!   | lookup network                                             |
//!   | handshake of each peer: the suite its peer set names       |
//!   +----+----------+-----------+------------+-------------+-----+
//!        | votes    | certs     | resolver   | backfill    | broadcast
//!   +----v----------v-----------v----+       |             |
//!   | mux by epoch                   |       |             |
//!   +----+---------------------------+       |             |
//!        | subchannel e                      |             |
//!   +----v---------------------------+       |             |
//!   | Simplex engine of epoch e      |       |             |
//!   | on BLS12-381 or on ML-DSA-65   |       |             |
//!   +----+----------------------+----+       |             |
//!        | certificates         | propose, verify          |
//!   +----v-----+           +----v-----------------+        |
//!   | Lift     |---------->| Inline (application) |        |
//!   +----------+  Left or  +----+-----------------+        |
//!                 Right         | blocks, certificates     |
//!   +---------------------------v------------v-------------v-----+
//!   | marshal on either::Scheme: one archive, both certificates  |
//!   +----+--------------------------------------------------+----+
//!        | finalized blocks, in order                       |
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
//! - The handshake holds a configuration for each era from the start
//!   ([Keys::handshake](keys::Keys::handshake)). The suite of a peer selects one.
//! - The peer sets of an epoch name the suite of each peer
//!   ([Plan::peer_sets](config::Plan::peer_sets)). The network keeps a connection made under
//!   the old suite until its replacement under the new one connects.
//! - The [orchestrator] starts the engine of each epoch on the scheme of its era.
//! - [Lift](lift::Lift) wraps the certificates of an engine as the side of that scheme.
//! - Marshal picks the scheme of a certificate from the certificate's epoch. A node names each
//!   epoch when it enters it and keeps the names across restarts ([Epochs](epochs::Epochs)).
//!
//! # Nodes That Are Behind
//!
//! A validator that restarts after the upgrade, or a node that joins late, starts in an epoch
//! the network has left. It still accepts the post-quantum handshake, so the nodes ahead of it
//! reach it. It then catches up one epoch at a time. For each epoch it missed, it fetches the
//! finalization of the last block, verifies it under the scheme of that epoch, and processes
//! the blocks of the epoch ([orchestrator]).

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
