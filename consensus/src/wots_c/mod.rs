//! Refreshable hash-based voting keys shared by Simplex and Multimmit.
//!
//! A committee binds each member to an SLH-DSA-SHA2-128s authority and an
//! initial WOTS+C forest. The committee selects one hash family, chain profile
//! and forest geometry per epoch. Changing any of them requires fresh signing
//! material and a new registration at an epoch boundary.
//! Each subsequent forest has an independently authenticated manifest. Signatures
//! name the exact manifest, so verification does not depend on announcement order.
//!
//! # Selecting a variant
//!
//! The final type parameter of both schemes selects a WOTS+C variant. It
//! defaults to BLAKE3 with W256Balanced. Supply the same variant to [Initial]
//! when provisioning the signer. The registration determines the types of the
//! [Catalog], [Actor] and [Mailbox] through inference.
//!
//! ```
//! use commonware_consensus::{multimmit, simplex, wots_c::Initial};
//! use commonware_cryptography_wots_c::{
//!     WotsCSha256W512, consensus::Epoch2p23Roots16384,
//! };
//!
//! type Geometry = Epoch2p23Roots16384;
//! type Keys = Initial<Geometry, WotsCSha256W512>;
//! type Multimmit<P> = multimmit::scheme::wots_c::Scheme<P, Geometry, WotsCSha256W512>;
//! type Simplex<P> = simplex::scheme::wots_c::refresh::Scheme<P, Geometry, WotsCSha256W512>;
//! ```
//!
//! # Lifecycle
//!
//! 1. Choose a single geometry and protocol for this epoch. Use [Initial::provision]
//!    before publishing roots. Authenticate each [Registration] together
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
//!    a tag. Provision storage and memory through epoch retirement.
//!    Each installed forest holds one root list for synchronous verification.
//!    Each member and the shared archive pool can cost one burst per interval in addition
//!    to local imports and any new window opened by a restart. Choose the
//!    interval to support the expected rate of honest replacement.
//! 4. Consume the session in the engine's refresh scheme. Give only a public
//!    verifier to independent readers. For Simplex attach the `votes`,
//!    `certificates` and `resolver` gates. Multimmit's `with_refresh`
//!    attaches all four. [Gate] parks cold inputs for bounded repair from
//!    their source. A timeout leaves retransmission to the protocol.
//!    For Marshal use `init_with_preflight` (Simplex) or the resolver's
//!    `with_preflight` (Multimmit). For a boundary derive `closing_preflight`
//!    and `witness_preflight` from the request and combine with [both] when
//!    both epochs use refresh. Bare verification methods require all public
//!    dependencies to be present. A missing manifest needs repair before
//!    attributing a verification failure to the sender.
//! 5. Stop the voter before sealing. Keep its service running through
//!    Multimmit's authority fence and any remaining private signing, or
//!    reopen the exclusive writer with [Actor::start_local]. Before
//!    retiring a supplier, transfer the exact public dependencies of every
//!    retained object to a reachable archive. This includes the original
//!    producer's envelope across rotations, both halves of a boundary, and
//!    any proof exported for offline use. An archive can reopen with no
//!    signing material. Application state sync cannot restore a signer.
//!
//! # Capacity
//!
//! With the defaults, Multimmit uses 16,384 roots with 512 leaves each. Its signatures
//! occupy 452 bytes and a manifest occupies 270,057 bytes. The Simplex profile
//! uses 64 roots with 2,048 leaves each and 484-byte signatures.
//! Each forest caches up to `E::SLOTS * V::N` bytes of public leaves. The
//! default active and standby Multimmit forests together use up to 256 MiB
//! for leaves, plus root lists, current paths and worker scratch. Recovery
//! rebuilds one subtree, then prepares the remaining pages in the background.
//! [Initial::provision] and [Actor::open] accept a parallel strategy for
//! subtree generation. A dedicated local worker pool can prepare the next
//! forest independently of the engine's signing and verification pools.
//! Size the lease for a typical burst and the control reserve for view traffic
//! during preparation. A Multimmit batch can span multiple generations.
//! Sustained progress requires preparation to outrun demand.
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
#[cfg(feature = "arbitrary")]
mod arbitrary;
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
    SEED_LEN, WotsCBlake3W256Balanced,
    consensus::{EpochRoots, refresh::Forest},
};
pub use gate::{Gate, Preflight, References, both};
pub use scheme::{Role, Scheme};
pub use signing::{Initial, Session};
pub use wire::{Certificate, Manifest, Signature};

/// Authority key used once per refresh.
pub type Authority = slh::PrivateKey<SlhDsaSha2_128s>;
/// Registered public authority.
pub type AuthorityKey = slh::PublicKey<SlhDsaSha2_128s>;
/// Hash of the canonical descriptor, independent of the SLH signature bytes.
pub type ForestId = Digest;

/// Default WOTS+C variant for both refreshable consensus schemes.
pub type DefaultVariant = WotsCBlake3W256Balanced;

type Roots<E, V> = EpochRoots<V, E>;
type Tree<E, V> = Forest<V, E>;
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
    /// A failed archive read or update.
    #[error(transparent)]
    Journal(#[from] commonware_storage::journal::Error),
}
#[cfg(test)]
mod tests;
