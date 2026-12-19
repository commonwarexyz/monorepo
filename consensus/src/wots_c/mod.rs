//! Refreshable hash-based voting keys shared by Simplex and Multimmit.
//!
//! A committee binds each member to an SLH-DSA authority and an initial forest.
//! Each subsequent forest has an independently authenticated manifest. Signatures
//! name the exact manifest, so verification does not depend on announcement order.
//!
//! # Lifecycle
//!
//! 1. Choose a single geometry and protocol for this epoch. Generate an [Initial]
//!    forest on a background worker. Authenticate each [Registration] together
//!    with its participant identity. Give the committee source its own trust
//!    anchor. Registrations cannot authenticate themselves.
//! 2. Construct a fresh [Catalog] per node and [Actor::open] its public store.
//!    A validator calls [Actor::signer] with its SLH key and the original
//!    forest on first access, or just the SLH key on recovery. Keep the
//!    private database confidential. Use exclusive, non-rollback storage
//!    for this service and the engine journal as a unit.
//! 3. Start the service on its own authenticated epoch channel before starting
//!    the voter. Supervise the returned handle alongside the engine. Stop the
//!    engine on service failure. Configure the channel for one [Manifest] plus
//!    a tag. Configure retention per participant to cover the whole epoch,
//!    including abandoned announcements and recovery. Each installed forest
//!    holds one public root list in memory for synchronous verification.
//! 4. Consume the session in the engine's refresh scheme. Give only a public
//!    verifier to independent readers. Attach the typed [Gate] to each
//!    channel that delivers signatures, including proof resolvers. Gates
//!    park cold inputs for bounded repair from their source. A timeout leaves
//!    the usual protocol retransmission and resolver rules in charge.
//! 5. Stop the voter before sealing. Keep its service running through
//!    Multimmit's authority fence and any remaining private signing. Before
//!    retiring a supplier, transfer the exact public dependencies of every
//!    retained object to a reachable archive. This includes the original
//!    producer's envelope across rotations, both halves of a boundary, and
//!    any proof exported for offline use. An archive can reopen with no
//!    signing material. Application state sync cannot restore a signer.
//!
//! # Capacity
//!
//! The Multimmit profile uses 16,384 roots with 512 leaves each. Its updated
//! signatures occupy 420 bytes and a manifest occupies 270,057 bytes.
//! An active forest and its replacement together cache at most 256 MiB of
//! public leaves, plus root lists, current paths and worker scratch. Recovery
//! rebuilds the active cache from the private seed and checks the roots.
//! Size the lease for a typical burst and the control reserve for view traffic
//! during preparation. Every atomic signing job must fit a fresh forest after
//! its reserve. Sustained progress requires preparation to outrun demand.
//!
//! # Trust and custody
//!
//! A member can authorize competing forests. Each still counts as the same
//! member. The issuer's key binds the roots to this roster, epoch, namespace,
//! engine, profile and member. Treat compromise of that authority as compromise
//! of the validator. Public IDs never grant access to a private leaf.
//! The correctness of an offline proof requires its roster and the exact
//! manifests named by its signatures. Verify the complete artifact after
//! resolving its [References].

mod actor;
mod catalog;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
mod gate;
mod scheme;
mod signing;
mod wire;

pub use actor::{Actor, Config, Mailbox};
pub use catalog::{Catalog, Protocol, Registration};
use commonware_cryptography::{Secret, sha256::Digest};
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    SEED_LEN, WotsCSha256W512,
    consensus::{EpochRoots, refresh::Forest},
};
pub use gate::{Gate, References};
pub use scheme::{Role, Scheme};
pub use signing::{Initial, Session};
pub use wire::{Certificate, Manifest, Signature};

/// Authority key used once per refresh.
pub type Authority = slh::PrivateKey<SlhDsaSha2_128s>;
/// Registered public authority.
pub type AuthorityKey = slh::PublicKey<SlhDsaSha2_128s>;
/// Hash of the canonical descriptor, independent of the SLH signature bytes.
pub type ForestId = Digest;

type Wots = WotsCSha256W512;
type Roots<E> = EpochRoots<Wots, E>;
type Tree<E> = Forest<Wots, E>;
type Seed = Secret<[u8; SEED_LEN]>;
type Proof = slh::Signature<SlhDsaSha2_128s>;

/// A failure opening, refreshing or resolving a signing forest.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registration, owner or configuration is inconsistent.
    #[error("invalid WOTS+C configuration")]
    Config,
    /// A descriptor or signature is malformed or bound to another authority.
    #[error("invalid forest manifest")]
    Invalid,
    /// Required evidence is not available locally.
    #[error("missing forest {0}")]
    Missing(ForestId),
    /// No room for additional work.
    #[error("refresh service busy")]
    Busy,
    /// The actor has stopped.
    #[error("refresh service stopped")]
    Closed,
    /// Signing history is unavailable, exhausted or mismatched.
    #[error("signing authority unavailable")]
    Fenced,
    /// A failed update consumes the store.
    #[error(transparent)]
    Storage(#[from] commonware_storage::metadata::Error),
}
#[cfg(test)]
mod tests;
