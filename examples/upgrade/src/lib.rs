//! Upgrade a running network to post-quantum cryptography at an epoch boundary.
//!
//! Validators are named by an Ed25519 public key that never changes. The network moves from
//! classical cryptography to ML-DSA at epoch `A` and from ML-DSA to FN-DSA at epoch `B`
//! ([Plan](config::Plan)), and the chain keeps finalizing. The README describes each era, the
//! tracked peer sets, and which nodes that are behind the others reach.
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
//!        | votes    | certs     | resolver   | backfill    | broadcast / shards
//!   +----v----------v-----------v----+       |             |
//!   | mux by epoch                   |       |             |
//!   +----+---------------------------+       |             |
//!        | subchannel e                      |             |
//!   +----v---------------------------+       |             |
//!   | Simplex engine of epoch e      |       |             |
//!   | BLS12-381 / ML-DSA-65 / FN-DSA |       |             |
//!   +----+----------------------+----+       |             |
//!        | certificates         | propose, verify          |
//!   +----v-----+          +-----v----------------------+   |
//!   | Lift     |--------->| Inline / coding::Marshaled |   |
//!   +----------+  Era     +-----+----------------------+   |
//!                 variant       | blocks, certificates     |
//!   +---------------------------v------------v-------------v-----+
//!   | standard & coding marshals on impl_certificate_indexed!    |
//!   | (standard hands off to coding at A via set_anchor)         |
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
//! - The handshake holds a configuration for each era from the start
//!   ([Keys::handshake](keys::Keys::handshake)). The suite of a peer selects one.
//! - The peer sets of an epoch name the suite of each peer
//!   ([Plan::peer_sets](config::Plan::peer_sets)). The network keeps a connection made under
//!   the old suite until its replacement under the new one connects.
//! - The [orchestrator] starts the engine of each epoch on the scheme of its era.
//! - [Lift](lift::Lift) wraps the certificates of an engine as the variant of that scheme.
//! - Marshal picks the scheme of a certificate from the certificate's epoch. A node names each
//!   epoch when it enters it and keeps the names across restarts ([Epochs](epochs::Epochs)).
//!
//! # Nodes That Are Behind
//!
//! A validator that restarts after an upgrade, or a node that joins late, starts in an epoch
//! the network has left. Once the others reach it, as the README describes, it catches up one
//! epoch at a time. For each epoch it missed, it fetches the finalization of the last block,
//! verifies it under the scheme of that epoch, and processes the blocks of the epoch
//! ([orchestrator]).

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
