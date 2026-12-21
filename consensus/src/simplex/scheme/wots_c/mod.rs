//! WOTS+C voting schemes for Simplex.
//!
//! [Scheme] spends keys in signing order. [fallback::Scheme] adds a registered
//! stateless key and assigns two one-time keys to each view in its window.
//!
//! Votes are attributable and support batch verification. Each validator registers `E::NUM_ROOTS`
//! Merkle roots for an epoch. The full tree covers `E::SLOTS` one-time keys. A WOTS+C vote
//! carries a path of `E::SUBTREE_HEIGHT` hashes to one registered root.
//!
//! With [Scheme], budget slots for all signing attempts, including those lost to a crash.
//! A retry of a journaled nullify vote reuses its signature. Timeouts can advance
//! views without advancing height, so the block count cannot bound the vote count.
//!
//! If too few validators using [Scheme] have keys left, they cannot finalize
//! the next epoch boundary. Use [fallback] to continue voting beyond the last assigned view.

pub mod fallback;

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_wots_c::impl_certificate_wots_c;
use commonware_utils::N3f1;

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);

#[cfg(feature = "mocks")]
pub use mocks::fixture;

#[cfg(feature = "mocks")]
mod mocks;
