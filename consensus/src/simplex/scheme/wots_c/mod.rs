//! WOTS+C voting schemes for Simplex.
//!
//! [Scheme] spends keys in signing order. [fallback::Scheme] adds a registered
//! stateless key and can assign one-time keys by view or in signing order.
//!
//! Votes are attributable and support batch verification. Each validator registers `E::NUM_ROOTS`
//! Merkle roots for an epoch. The full tree covers `E::SLOTS` one-time keys. A WOTS+C vote
//! carries a path of `E::SUBTREE_HEIGHT` hashes to one registered root.
//!
//! With [Scheme], budget for signing attempts across all views. Timeouts can advance
//! the view without advancing the block height. Retrying a journaled timeout reuses
//! the original signature.
//!
//! If too few validators using [Scheme] have keys left, they cannot finalize
//! the next epoch boundary. Use [fallback] to continue voting after exhaustion.

pub mod fallback;

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig, impl_certificate_wots_c};
use commonware_utils::N3f1;

impl_certificate_wots_c!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: PublicKey, V: Variant, E: EpochConfig> CertificateVerifier<D>
    for Scheme<N, V, E>
{
    const TRANSFER: super::super::Transfer = super::super::Transfer::All;
}

impl<D: Digest, N: PublicKey, V: Variant, E: EpochConfig> CertificateVerifier<D>
    for LightVerifier<N, V, E>
{
    const TRANSFER: super::super::Transfer = super::super::Transfer::All;
}

#[cfg(feature = "mocks")]
pub use mocks::fixture;

#[cfg(feature = "mocks")]
mod mocks;
