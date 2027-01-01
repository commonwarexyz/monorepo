//! WOTS+C voting schemes for Simplex.
//!
//! [Scheme] spends keys in signing order. [fallback::Scheme] adds a registered
//! stateless key and can assign one-time keys by view or in signing order.
//!
//! Votes are attributable and support batch verification. A full WOTS+C tree has `E::NUM_ROOTS`
//! Merkle roots covering `E::SLOTS` one-time keys. A WOTS+C vote carries a path of
//! `E::SUBTREE_HEIGHT` hashes to one registered root.
//!
//! With [Scheme], budget for signing attempts across all views. Timeouts can advance
//! the view without advancing the block height. Retrying a journaled timeout reuses
//! the original signature.
//!
//! If too few validators using [Scheme] have keys left, they cannot finalize the next epoch
//! boundary. Use [fallback] to let validators keep voting after exhaustion or without any
//! registered roots, or [refresh] to replace spent trees within the epoch.

pub mod fallback;
#[cfg(not(target_arch = "wasm32"))]
pub mod refresh;

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography_wots_c::impl_certificate_wots_c;
use commonware_utils::N3f1;

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);
impl_certificate_wots_c!(aligned AlignedLightVerifier, Subject<'a, D>, Namespace, N3f1);

#[cfg(feature = "mocks")]
pub use mocks::fixture;

#[cfg(feature = "mocks")]
mod mocks;
