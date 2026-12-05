//! BLS12-381 multi-signature implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**: individual signatures can be
//! used by an external observer as evidence of either liveness or of committing a fault.
//! Certificates contain signer indices alongside an aggregated signature,
//! enabling secure per-validator activity tracking and conflict detection.

#[commonware_macros::stability(ALPHA)]
use crate::simplex::scheme::Transfer;
use crate::simplex::{
    scheme::{Namespace, Scheme as SimplexScheme},
    types::Subject,
};
use commonware_cryptography::{
    Digest, PublicKey, bls12381::primitives::variant::Variant, impl_certificate_bls12381_multisig,
};
use commonware_utils::N3f1;

impl_certificate_bls12381_multisig!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, P: PublicKey, V: Variant> SimplexScheme<D> for Scheme<P, V> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: Transfer = Transfer::All;
}
