//! Standard BLS12-381 threshold implementation of the [`Scheme`] trait for `simplex`.
//!
//! Certificates contain only a vote signature (requires half the computation to verify
//! partial signatures and recover threshold signatures as [super::vrf]).
//!
//! [`Scheme`] is **non-attributable**: exposing partial signatures as evidence
//! of either liveness or of committing a fault is not safe. With threshold signatures,
//! any `t` valid partial signatures can be used to forge a partial signature for any
//! other player, enabling equivocation attacks. Because peer connections are
//! authenticated, evidence can be used locally (as it must be sent by said
//! participant) but can't be used by an external observer.
//!
//! # Certificate Verifier
//!
//! [`CertificateVerifier`] verifies the certificates of [`Scheme`] from the group key alone. The
//! group key stays constant across reshares, so one instance verifies the certificates of every
//! committee that shares it. It needs no committee roster.
//!
//! ```text
//!   type                  built from                          Verifier  Roster  Signer
//!   Scheme                participants, polynomial (, share)  yes       yes     yes
//!   CertificateVerifier   group key                           yes       no      no
//! ```
//!
//! ```
//! # use commonware_consensus::simplex::scheme::{
//! #     CertificateVerifier as Verifies,
//! #     bls12381_threshold::standard::{CertificateVerifier, Scheme},
//! # };
//! # use commonware_cryptography::{
//! #     bls12381::primitives::variant::MinSig, certificate, ed25519::PublicKey, sha256::Digest,
//! # };
//! fn verifies<S: Verifies<Digest>>() {}
//! fn roster<S: certificate::Roster>() {}
//! fn signs<S: certificate::Signer>() {}
//!
//! verifies::<CertificateVerifier<MinSig>>();
//! verifies::<Scheme<PublicKey, MinSig>>();
//! roster::<Scheme<PublicKey, MinSig>>();
//! signs::<Scheme<PublicKey, MinSig>>();
//! ```
//!
//! It has no participants to name:
//!
//! ```compile_fail,E0277
//! # use commonware_consensus::simplex::scheme::{
//! #     CertificateVerifier as Verifies,
//! #     bls12381_threshold::standard::{CertificateVerifier, Scheme},
//! # };
//! # use commonware_cryptography::{
//! #     bls12381::primitives::variant::MinSig, certificate, ed25519::PublicKey, sha256::Digest,
//! # };
//! fn verifies<S: Verifies<Digest>>() {}
//! fn roster<S: certificate::Roster>() {}
//! fn signs<S: certificate::Signer>() {}
//!
//! roster::<CertificateVerifier<MinSig>>();
//! ```
//!
//! It verifies no vote and signs none:
//!
//! ```compile_fail,E0277
//! # use commonware_consensus::simplex::scheme::{
//! #     CertificateVerifier as Verifies,
//! #     bls12381_threshold::standard::{CertificateVerifier, Scheme},
//! # };
//! # use commonware_cryptography::{
//! #     bls12381::primitives::variant::MinSig, certificate, ed25519::PublicKey, sha256::Digest,
//! # };
//! fn verifies<S: Verifies<Digest>>() {}
//! fn roster<S: certificate::Roster>() {}
//! fn signs<S: certificate::Signer>() {}
//!
//! signs::<CertificateVerifier<MinSig>>();
//! ```

use crate::simplex::{
    scheme::{CertificateVerifier as SimplexVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{
    Digest, bls12381::primitives::variant::Variant, impl_certificate_bls12381_threshold,
};
use commonware_utils::{Array, N3f1};

impl_certificate_bls12381_threshold!(Subject<'a, D>, Namespace, N3f1);

impl<D: Digest, N: Array, V: Variant> SimplexVerifier<D> for Scheme<N, V> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: super::super::Transfer = super::super::Transfer::All;
}

impl<D: Digest, V: Variant> SimplexVerifier<D> for CertificateVerifier<V> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: super::super::Transfer = super::super::Transfer::All;
}
