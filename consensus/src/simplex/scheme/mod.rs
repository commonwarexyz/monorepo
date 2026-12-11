//! Signing scheme implementations for `simplex`.
//!
//! # Attributable Schemes and Fault Evidence
//!
//! Signing schemes differ in whether per-validator activities can be used as evidence of either
//! liveness or of committing a fault:
//!
//! - **Attributable Schemes** ([`ed25519`], [`bls12381_multisig`], [`secp256r1`], [`ml_dsa`], [`fn_dsa`]): Individual signatures can be
//!   presented to some third party as evidence of either liveness or of committing a fault. Certificates contain signer
//!   indices alongside individual signatures, enabling secure per-validator activity tracking and conflict detection.
//!
//! - **Non-Attributable schemes** ([`bls12381_threshold`]): Individual signatures cannot be presented
//!   to some third party as evidence of either liveness or of committing a fault because they can be forged
//!   by other players (often after some quorum of partial signatures are collected). With [`bls12381_threshold`],
//!   possession of any `t` valid partial signatures can be used to forge a partial signature for any other player.
//!   Because peer connections are authenticated, evidence can be used locally (as it must be sent by said participant)
//!   but can't be used by an external observer.
//!
//! The [`CertificateScheme::is_attributable()`] associated function signals whether evidence can be safely
//! exposed. For applications only interested in collecting evidence for liveness/faults, use [`reporter::AttributableReporter`]
//! which automatically handles filtering and verification based on scheme (hiding votes/proofs that are not attributable). To
//! observe all exported activity, process all messages passed through the [`crate::Reporter`] interface (note that reports
//! are not exhaustive: votes below the activity window are dropped without being reported, see
//! [`crate::simplex::types::Activity`]).
//!
//! # BLS12-381 Threshold Variants
//!
//! The [`bls12381_threshold`] module provides two variants:
//!
//! - [`bls12381_threshold::standard`]: Standard threshold signatures. Certificates contain only a
//!   vote signature recovered from partial signatures.
//!
//! - [`bls12381_threshold::vrf`]: Threshold VRF (Verifiable Random Function) that produces both
//!   vote signatures and per-round seed signatures. The seed can be used for randomness (e.g.,
//!   leader election, timelock encryption).
//!
//! **Security Warning for VRF Usage**: Each round's seed partial signs only the round and is
//! carried by every vote type, so the `f` Byzantine participants of a `3f+1` committee can recover
//! the seed once any `f+1` honest participants have voted (even for conflicting proposals), before
//! the round resolves and without any certificate forming. A malicious leader can use this early
//! knowledge to front-run the outcome. Applications should employ a "commit-then-reveal" pattern
//! by binding randomness requests in finalized blocks **before** the reveal occurs (e.g.,
//! `draw(view+100)`). See [`bls12381_threshold::vrf`] for details.

use crate::simplex::types::Subject;
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{
    Digest,
    certificate::{
        Namespace as CertificateNamespace, Scheme as CertificateScheme,
        Subject as CertificateSubject, Verifier,
    },
};
use commonware_utils::{N3f1, union};

pub mod bls12381_multisig;
pub mod bls12381_threshold;
pub mod ed25519;
commonware_macros::stability_mod!(ALPHA, pub mod secp256r1);
commonware_macros::stability_mod!(ALPHA, pub mod fn_dsa);
commonware_macros::stability_mod!(ALPHA, pub mod ml_dsa);

#[cfg(not(target_arch = "wasm32"))]
pub mod reporter;

/// Pre-computed namespaces for simplex voting subjects.
///
/// This struct holds the pre-computed namespace bytes for each vote type.
#[derive(Clone, Debug)]
pub struct Namespace {
    /// Namespace for notarize votes/certificates.
    pub notarize: Vec<u8>,
    /// Namespace for nullify votes/certificates.
    pub nullify: Vec<u8>,
    /// Namespace for finalize votes/certificates.
    pub finalize: Vec<u8>,
    /// Namespace for seed signatures (used by threshold schemes).
    pub seed: Vec<u8>,
}

impl Namespace {
    /// Creates a new SimplexNamespace from a base namespace.
    pub fn new(namespace: &[u8]) -> Self {
        Self {
            notarize: notarize_namespace(namespace),
            nullify: nullify_namespace(namespace),
            finalize: finalize_namespace(namespace),
            seed: seed_namespace(namespace),
        }
    }
}

impl CertificateNamespace for Namespace {
    fn derive(namespace: &[u8]) -> Self {
        Self::new(namespace)
    }
}

impl<'a, D: Digest> CertificateSubject for Subject<'a, D> {
    type Namespace = Namespace;

    fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
        match self {
            Self::Notarize { .. } => &derived.notarize,
            Self::Nullify { .. } => &derived.nullify,
            Self::Finalize { .. } => &derived.finalize,
        }
    }

    fn message(&self) -> Bytes {
        match self {
            Self::Notarize { proposal } => proposal.encode(),
            Self::Nullify { round } => round.encode(),
            Self::Finalize { proposal } => proposal.encode(),
        }
    }
}

/// Marker trait for certificate verifiers compatible with `simplex`.
///
/// This trait binds a [`Verifier`] to the [`Subject`] subject type and [`N3f1`]
/// fault model used by the simplex protocol. It is automatically implemented
/// for any compatible verifier.
pub trait CertificateVerifier<D: Digest>:
    for<'a> Verifier<Subject<'a, D> = Subject<'a, D>, Faults = N3f1>
{
}

impl<D: Digest, S> CertificateVerifier<D> for S where
    S: for<'a> Verifier<Subject<'a, D> = Subject<'a, D>, Faults = N3f1>
{
}

/// Signing scheme compatible with `simplex`.
///
/// Binds a [`CertificateScheme`] to the [`Subject`] subject type, [`N3f1`] fault model, and
/// certificate transferability used by `simplex` and `marshal`.
///
/// This trait has no blanket implementation: a scheme outside this repository needs an explicit
/// impl. `TRANSFERABLE` is ALPHA, and at BETA and above marshal treats every scheme as
/// transferable. A transferable scheme marks the item with
/// `#[commonware_macros::stability(ALPHA)]`, as the Ed25519 and BLS12-381 schemes of this
/// repository do, so that its impl compiles at every stability level. A non-transferable scheme
/// marks its whole impl or its module ALPHA, so that it does not exist at BETA and above.
pub trait Scheme<D: Digest>: CertificateVerifier<D> + CertificateScheme {
    /// Whether the certificates of this scheme transfer.
    ///
    /// `true` means that a certificate of every kind verifies for a party that did not count the
    /// votes, and that consensus notarizes at most one payload for a round. When `false`,
    /// [`Verifier::verify_certificate`] and its batch forms [`Verifier::verify_certificates`] and
    /// [`Verifier::verify_certificates_bisect`] must reject every certificate.
    #[commonware_macros::stability(ALPHA)]
    const TRANSFERABLE: bool;
}

/// Returns whether the certificates of `S` transfer.
#[cfg(all(
    not(target_arch = "wasm32"),
    not(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))]
#[inline]
pub(crate) const fn is_transferable<D: Digest, S: Scheme<D>>() -> bool {
    S::TRANSFERABLE
}

/// Returns `true`: marshal assumes transferability at BETA and above.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    )
))]
#[inline]
pub(crate) const fn is_transferable<D: Digest, S: Scheme<D>>() -> bool {
    true
}

// Constants for domain separation in signature verification
// These are used to prevent cross-protocol attacks and message-type confusion
const SEED_SUFFIX: &[u8] = b"_SEED";
const NOTARIZE_SUFFIX: &[u8] = b"_NOTARIZE";
const NULLIFY_SUFFIX: &[u8] = b"_NULLIFY";
const FINALIZE_SUFFIX: &[u8] = b"_FINALIZE";

/// Creates a namespace for seed messages by appending the SEED_SUFFIX
/// The seed is used for leader election and randomness generation
#[inline]
pub(crate) fn seed_namespace(namespace: &[u8]) -> Vec<u8> {
    union(namespace, SEED_SUFFIX)
}

/// Creates a namespace for notarize messages by appending the NOTARIZE_SUFFIX
/// Domain separation prevents cross-protocol attacks
#[inline]
pub(crate) fn notarize_namespace(namespace: &[u8]) -> Vec<u8> {
    union(namespace, NOTARIZE_SUFFIX)
}

/// Creates a namespace for nullify messages by appending the NULLIFY_SUFFIX
/// Domain separation prevents cross-protocol attacks
#[inline]
pub(crate) fn nullify_namespace(namespace: &[u8]) -> Vec<u8> {
    union(namespace, NULLIFY_SUFFIX)
}

/// Creates a namespace for finalize messages by appending the FINALIZE_SUFFIX
/// Domain separation prevents cross-protocol attacks
#[inline]
pub(crate) fn finalize_namespace(namespace: &[u8]) -> Vec<u8> {
    union(namespace, FINALIZE_SUFFIX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            mocks::{receipt, scheme as mock_scheme, wrapped},
            types::{Proposal, Subject},
            unsigned,
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        bls12381::primitives::variant::{MinPk, MinSig},
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    const NAMESPACE: &[u8] = b"simplex_scheme_transfer_conformance";

    /// Asserts that `S::TRANSFERABLE` matches `verify_certificate` on a quorum certificate of
    /// every kind.
    fn assert_transferable_matches_verify_certificate<S>(schemes: &[S], verifier: &S)
    where
        S: Scheme<Sha256Digest>,
    {
        let mut rng = test_rng();
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([9u8; 32]),
        );

        for subject in [
            Subject::Notarize {
                proposal: &proposal,
            },
            Subject::Nullify {
                round: proposal.round,
            },
            Subject::Finalize {
                proposal: &proposal,
            },
        ] {
            let attestations: Vec<_> = schemes
                .iter()
                .map(|scheme| {
                    scheme
                        .sign::<Sha256Digest>(subject)
                        .expect("participant signs subject")
                })
                .collect();
            let certificate = verifier
                .assemble(non_empty![@attestations], &Sequential)
                .expect("quorum certificate assembles");
            assert_eq!(
                verifier.verify_certificate::<_, Sha256Digest>(
                    &mut rng,
                    subject,
                    &certificate,
                    &Sequential,
                ),
                S::TRANSFERABLE,
                "verify_certificate must agree with Scheme::TRANSFERABLE",
            );
        }
    }

    #[test]
    fn test_transferable_matches_verify_certificate_ed25519() {
        let mut rng = test_rng();
        let fx = ed25519::fixture(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_secp256r1() {
        let mut rng = test_rng();
        let fx = secp256r1::fixture(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_ml_dsa() {
        let mut rng = test_rng();
        let fx = ml_dsa::fixture::<MlDsa65, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_fn_dsa() {
        let mut rng = test_rng();
        let fx = fn_dsa::fixture::<FnDsa512, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_bls12381_multisig() {
        let mut rng = test_rng();
        let fx_pk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_bls12381_threshold_standard() {
        let mut rng = test_rng();
        let fx_pk = bls12381_threshold::standard::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_threshold::standard::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_bls12381_threshold_vrf() {
        let mut rng = test_rng();
        let fx_pk = bls12381_threshold::vrf::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_threshold::vrf::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_mock() {
        let mut rng = test_rng();
        let fx = mock_scheme::fixture(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_mock_receipt() {
        let mut rng = test_rng();
        let fx = receipt::fixture(&mut rng, NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_wrapped() {
        let mut rng = test_rng();
        let fx_signed = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let wrapped_signed: Vec<_> = fx_signed
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_signed = wrapped::Scheme::new(fx_signed.verifier, wrapped::Behavior::Honest);
        assert_transferable_matches_verify_certificate(&wrapped_signed, &verifier_signed);

        let fx_receipt = receipt::fixture(&mut rng, NAMESPACE, 4);
        let wrapped_receipt: Vec<_> = fx_receipt
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_receipt = wrapped::Scheme::new(fx_receipt.verifier, wrapped::Behavior::Honest);
        assert_transferable_matches_verify_certificate(&wrapped_receipt, &verifier_receipt);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_wrapped_unsigned() {
        let mut rng = test_rng();
        let fx_unsigned = unsigned::scheme::fixture(&mut rng, 4);
        let wrapped_unsigned: Vec<_> = fx_unsigned
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_unsigned =
            wrapped::Scheme::new(fx_unsigned.verifier, wrapped::Behavior::Honest);
        assert_transferable_matches_verify_certificate(&wrapped_unsigned, &verifier_unsigned);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_unsigned() {
        let mut rng = test_rng();
        let fx = unsigned::scheme::fixture(&mut rng, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }
}
