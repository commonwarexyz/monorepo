//! Refreshable hash-based voting keys shared by Simplex and Multimmit.
//!
//! Each committee member registers an SLH-DSA-SHA2-128s [`AuthorityKey`] and an
//! initial WOTS+C forest for the epoch. While spending the active forest,
//! the validator builds the next forest in the background and
//! signs an independently verifiable [`Manifest`] under its authority key.
//! Every [`Signature`] names the exact [`ForestId`] that produced it, so
//! verification does not depend on manifest arrival order.
//!
//! # Selecting a variant and geometry
//!
//! Both consensus schemes default to [`DefaultVariant`] (BLAKE3 with
//! `W256Balanced`). The committee must agree on one variant and one forest
//! geometry per epoch. Changing either requires fresh signing material and a
//! new [`Registration`] at an epoch boundary. Once a [`Catalog`] is built from
//! the registrations, [`Actor`] and [`Mailbox`] infer the remaining types.
//!
//! For example, select SHA-256 with W512 explicitly for both protocols.
//!
//! ```
//! use commonware_consensus::{multimmit, simplex, wots_c::Initial};
//! use commonware_cryptography_wots_c::{TreeLayout, WotsCSha256W512};
//!
//! type Geometry = TreeLayout<16384, 9>;
//! type Keys = Initial<Geometry, WotsCSha256W512>;
//! type Multimmit<P> = multimmit::scheme::wots_c::Scheme<P, Geometry, WotsCSha256W512>;
//! type Simplex<P> = simplex::scheme::wots_c::refresh::Scheme<P, Geometry, WotsCSha256W512>;
//! ```
//!
//! # Lifecycle and ownership
//!
//! 1. Choose the epoch's [`Protocol`], geometry and variant. Use
//!    [`Registration::provision`] to persist the initial seed before publishing
//!    roots. Authenticate each member's [`Registration`] together with its
//!    identity through the committee source.
//! 2. Build a [`Catalog`] per node. [`Actor::open`] replays the public journal.
//!    Validators call [`Actor::signer`] with their [`Authority`] to activate the
//!    provisioned partition, and again with the same [`Config::partition`] on
//!    every recovery. Keep the private partition and engine journal together on
//!    exclusive storage that returns synced data intact and never rolls back. A
//!    damaged or restored lease record can reopen an older lease and sign two
//!    messages with one key.
//! 3. Call [`Actor::start`] on a dedicated authenticated channel before starting
//!    the engine. Supply its P2P blocker and allow one [`Manifest`] plus a
//!    one-byte tag per frame. The service owns the forests, so it panics if
//!    their storage or signing state fails. If it stops for any other reason,
//!    the engine stops once it needs another key.
//! 4. Give the voter the [`Session`] and independent readers a [`Scheme::verifier`].
//!    Construct [Simplex](crate::simplex::Engine::new_with_refresh) or
//!    [Multimmit](crate::multimmit::Engine::open_with_refresh) with the
//!    mailbox to resolve missing forests from each frame's supplier. For
//!    Marshal, wrap the resolver consumer in [`Repair`] (with
//!    [`Repair::with_timeout`]) and a separate [`Preflight`]. Otherwise Marshal asks
//!    again for a proof it cannot check,
//!    without blaming the supplier, until the forest arrives some other way.
//!    Resolve an object's [`References`] before calling synchronous
//!    verification so a local miss cannot be mistaken for a bad signature.
//! 5. Stop the voter before sealing an epoch. Keep the service running through
//!    any outstanding signing or reopen the writer with [`Actor::start_local`].
//!    Before retirement, use [`Catalog::export`] to copy each retained object's
//!    manifests to a reachable archive. Include carried producer envelopes
//!    and both halves of each boundary. Archives reopen with public data alone.
//!    Resuming a signer requires its private lease history.
//!
//! # Capacity and tuning
//!
//! With the defaults, Multimmit uses 16,384 roots of 512 leaves each (452-byte
//! signatures, 270,057-byte manifests) and Simplex uses 64 roots of 2,048
//! leaves each (484-byte signatures). Each active forest caches up to
//! `E::SLOTS * V::N` bytes of public leaves (up to 256 MiB combined for active
//! and standby Multimmit forests), plus root lists, active subtree paths and
//! worker scratch. Recovery rebuilds only the current subtree before resuming
//! signing and reconstructs remaining pages in the background.
//!
//! The catalog keeps every installed manifest in memory and on disk until the
//! epoch retires, since a later certificate can name any of them. Each member
//! can issue [`GENERATIONS`] replacements by default, or the number given to
//! [`Catalog::with_generations`]. At the Multimmit defaults, a member that uses
//! all 128 adds 35 MB to every node. An honest member adds one manifest per
//! spent forest. Size the limit as the epoch's signatures, plus the slots
//! skipped by the restarts to survive, divided by the data slots of a forest.
//! A member that spends its last forest stops signing until the next epoch and
//! cannot seal a producer block whose signature it lost.
//!
//! Only a member that signs two manifests with one serial can exceed the limit.
//! Its peers block it. Suppliers can still relay its other forests, so
//! [`Config::burst`] and [`Config::interval`] limit how fast each supplier adds
//! any manifest. One discovery per minute lets a supplier add 389 MB a day at
//! the Multimmit defaults. A supplier needs one discovery per forest that its
//! artifacts name and the receiver lacks, so keep the burst near the committee
//! size and lengthen the interval instead.
//!
//! A restart skips at most one [lease](Config::lease) of unused slots plus the
//! quarter of a lease that is left when the next one syncs, and never more than
//! the rest of the forest. It rebuilds the prepared standby from its stored
//! secret. Near exhaustion, data signing may wait for a complete forest build.
//! Size [`Config::control_reserve`] for view traffic during preparation.
//! Sustained signing requires preparation to keep up.
//!
//! # Trust and custody
//!
//! A compromised [`Authority`] can sign competing manifests for the same
//! validator. Competing forests remain bound to that same participant, roster,
//! epoch, namespace, protocol and variant, and are addressed unambiguously by
//! [`ForestId`]. Treat compromise of the SLH-DSA authority as full compromise
//! of that validator for the epoch. Public IDs never grant access to private
//! signing keys. Offline verification requires the authenticated roster and
//! the exact manifests named by an object's [`References`].

mod actor;
#[cfg(feature = "arbitrary")]
mod arbitrary;
mod catalog;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
mod gate;
mod requests;
mod scheme;
mod signing;
mod wire;

pub use crate::repair::{Preflight, Repair, RepairCheck, RepairStatus, Repairable};
pub use actor::{Actor, Config, Mailbox};
pub use catalog::{Catalog, Protocol, Registration};
use commonware_cryptography::{Secret, sha256::Digest};
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    SEED_LEN, WotsCBlake3W256Balanced,
    consensus::{EpochRoots, refresh::Forest},
};
use commonware_storage::Error as StorageError;
use commonware_utils::NZU32;
pub use gate::{Gate, References};
pub(crate) use gate::{Parked, Pending, join};
pub use scheme::{Role, Scheme};
pub use signing::{Initial, Session};
use std::num::NonZeroU32;
pub use wire::{Certificate, Manifest, Signature};

/// A live engine bound to the refresh service that supplies its verification
/// material. Its `start` method gates broadcast and resolver inputs together.
pub struct WithRefresh<T, M> {
    pub(crate) engine: T,
    pub(crate) mailbox: M,
}

/// Private SLH-DSA-SHA2-128s authority key used once per forest refresh.
pub type Authority = slh::PrivateKey<SlhDsaSha2_128s>;

/// Public SLH-DSA-SHA2-128s authority key registered in the committee roster.
pub type AuthorityKey = slh::PublicKey<SlhDsaSha2_128s>;

/// Default number of replacement forests each member can use in one epoch.
pub const GENERATIONS: NonZeroU32 = NZU32!(128);

/// SHA-256 hash of a forest's canonical descriptor, independent of SLH signature bytes.
pub type ForestId = Digest;

/// Default WOTS+C variant for both refreshable consensus schemes.
pub type DefaultVariant = WotsCBlake3W256Balanced;

type Roots<E, V> = EpochRoots<V, E>;
type Tree<E, V> = Forest<V, E>;
type Seed = Secret<[u8; SEED_LEN]>;
type Proof = slh::Signature<SlhDsaSha2_128s>;

/// Error returned while opening, refreshing, exporting or resolving a signing forest.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registration, catalog binding, owner or service configuration is inconsistent.
    #[error("invalid WOTS+C configuration")]
    Config,
    /// A manifest, reference set or signature is malformed or bound to another context.
    #[error("invalid forest manifest")]
    Invalid,
    /// The requested forest manifest is not locally available (or timed out during repair).
    #[error("missing forest {0}")]
    Missing(ForestId),
    /// Every repair slot open to the supplier is taken. Retry later.
    #[error("refresh service busy")]
    Busy,
    /// The refresh service has stopped without a failure.
    #[error("refresh service stopped")]
    Closed,
    /// Signing state is missing, mismatched or corrupted, or its storage failed.
    /// Stop the validator.
    #[error("signing authority unavailable")]
    Fenced,
    /// The signer has used every forest that the epoch allows.
    #[error("no signing keys left in this epoch")]
    Exhausted,
    /// The partition holds keys or manifests for a different [`Catalog`].
    #[error("partition belongs to a different committee, epoch, protocol or WOTS+C variant")]
    Partition,
    /// Private lease metadata update failed and consumed the store.
    #[error(transparent)]
    Storage(#[from] commonware_storage::metadata::Error),
    /// Public manifest journal read or update failed.
    #[error(transparent)]
    Journal(#[from] commonware_storage::journal::Error),
}

impl StorageError for Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Closed => true,
            Self::Storage(err) => err.is_closed_or_aborted(),
            Self::Journal(err) => err.is_closed_or_aborted(),
            _ => false,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
