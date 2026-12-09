//! Upgrade a running network to post-quantum cryptography at an epoch boundary.
//!
//! Validators are named by an Ed25519 public key that never changes. The network moves from
//! classical to post-quantum cryptography at a configured epoch `A`, and the chain keeps
//! finalizing:
//!
//! ```text
//!                   classical                     post-quantum
//!   handshake       SAKE V0, X25519, Ed25519 key  SAKE V2, ML-KEM-768, ML-DSA-65 key
//!   records         CUPS V0                       CUPS V1
//!   certificates    BLS12-381 multisig            ML-DSA-65
//!   marshal         standard (full blocks)        coding (Reed-Solomon shards)
//! ```
//!
//! A node that moves from `A-1` to `A` while running keeps accepting classical handshakes until
//! it evicts the classical peer set of epoch `A-1`. A node tracks four peer sets
//! (`config::TRACKED_PEER_SETS`) and registers one per epoch from `A` on, so it does so when it
//! enters `A+3`:
//!
//! ```text
//!   epoch             0 .. A-1     A     A+1     A+2     A+3 ..
//!   certificates      classical    post-quantum ---------------->
//!   a node dials      classical    post-quantum ---------------->
//!   a node accepts    both --------------------------->  post-quantum
//! ```
//!
//! A node registers the post-quantum peer set of a classical epoch before its classical set, in
//! a separate message. A dial that starts between the two runs the post-quantum suite. Once both
//! sets are registered, the node can replace that connection with a classical one.
//!
//! A node that starts or restarts in epoch `A` or later tracks only post-quantum peer sets, so it
//! accepts only post-quantum handshakes. A node that syncs from genesis verifies the epochs before
//! `A` under the classical scheme, so that sync is only as strong as the classical scheme. A node
//! that must not depend on it starts marshal from a finalization of epoch `A` or later
//! ([`Start::Floor`](commonware_consensus::marshal::Start::Floor)). Every node here starts from
//! genesis.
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
//!   | standard & coding marshals on impl_certificate_indexed!      |
//!   | (handed off across mode boundaries via set_anchor)         |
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
