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

/// Certificate transferability for a simplex [`Scheme`].
///
/// Indicates which certificate kinds verify cryptographically for third parties that did not count
/// the votes directly over authenticated peer connections. Nullification certificates transfer
/// when notarization certificates transfer.
///
/// A scheme must reject every certificate of a kind that does not transfer:
/// [`Verifier::verify_certificate`] and the batch forms [`Verifier::verify_certificates`] and
/// [`Verifier::verify_certificates_bisect`] reject it.
///
/// [`Transfer::All`] also promises that consensus notarizes at most one payload for a round.
/// Marshal relies on this when it drops the certification gates of the other blocks of a round.
#[commonware_macros::stability(ALPHA)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transfer {
    /// Finalization and notarization certificates both verify for third parties.
    All,
    /// Finalization certificates verify for third parties and notarizations do not.
    Finalizations,
    /// Neither finalization nor notarization certificates verify for third parties.
    Nothing,
}

#[commonware_macros::stability(ALPHA)]
impl Transfer {
    /// Returns whether finalization certificates verify cryptographically for third parties.
    pub const fn finalizations(self) -> bool {
        match self {
            Self::All | Self::Finalizations => true,
            Self::Nothing => false,
        }
    }

    /// Returns whether notarization certificates verify cryptographically for third parties.
    pub const fn notarizations(self) -> bool {
        match self {
            Self::All => true,
            Self::Finalizations | Self::Nothing => false,
        }
    }
}

/// Signing scheme compatible with `simplex`.
///
/// Binds a [`CertificateScheme`] to the [`Subject`] subject type, [`N3f1`] fault model, and
/// certificate transferability used by `simplex` and `marshal`.
///
/// This trait has no blanket implementation: a scheme outside this repository needs an explicit
/// impl. Its `TRANSFER` item is ALPHA: mark it with `#[commonware_macros::stability(ALPHA)]`, as
/// the Ed25519 and BLS12-381 schemes of this repository do, so that the impl compiles at every
/// stability level. Set `Transfer::All` when certificates of every kind verify for any party and
/// consensus notarizes at most one payload for a round.
pub trait Scheme<D: Digest>: CertificateVerifier<D> + CertificateScheme {
    /// Certificate transferability for this scheme.
    ///
    /// The scheme must reject every certificate of a kind that this value declares as not
    /// transferable: [`Verifier::verify_certificate`] and the batch forms
    /// [`Verifier::verify_certificates`] and [`Verifier::verify_certificates_bisect`] reject
    /// it. Nullification certificates follow notarization certificates.
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: Transfer;
}

/// Returns whether finalization certificates verify cryptographically for `S`.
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
pub(crate) const fn transfer_finalizations<D: Digest, S: Scheme<D>>() -> bool {
    S::TRANSFER.finalizations()
}

/// Returns whether finalization certificates verify cryptographically for `S`.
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
pub(crate) const fn transfer_finalizations<D: Digest, S: Scheme<D>>() -> bool {
    true
}

/// Returns whether notarization certificates verify cryptographically for `S`.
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
pub(crate) const fn transfer_notarizations<D: Digest, S: Scheme<D>>() -> bool {
    S::TRANSFER.notarizations()
}

/// Returns whether notarization certificates verify cryptographically for `S`.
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
pub(crate) const fn transfer_notarizations<D: Digest, S: Scheme<D>>() -> bool {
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
            mocks::{scheme as mock_scheme, transfer, wrapped},
            types::{Proposal, Subject},
            unsigned::{self, scheme::Finalizer as _},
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

    /// Asserts that `S::TRANSFER` matches `verify_certificate` on a real quorum certificate for
    /// both notarization and finalization subjects.
    fn assert_transfer_matches_verify_certificate<S>(schemes: &[S], verifier: &S)
    where
        S: Scheme<Sha256Digest>,
    {
        let mut rng = test_rng();
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([9u8; 32]),
        );

        for (subject, expected) in [
            (
                Subject::Notarize {
                    proposal: &proposal,
                },
                S::TRANSFER.notarizations(),
            ),
            (
                Subject::Finalize {
                    proposal: &proposal,
                },
                S::TRANSFER.finalizations(),
            ),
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
                expected,
                "verify_certificate must agree with Scheme::TRANSFER",
            );
        }
    }

    #[test]
    fn test_transfer_matches_verify_certificate_ed25519() {
        let mut rng = test_rng();
        let fx = ed25519::fixture(&mut rng, NAMESPACE, 4);
        assert_eq!(
            <ed25519::Scheme as Scheme<Sha256Digest>>::TRANSFER,
            Transfer::All
        );
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_secp256r1() {
        let mut rng = test_rng();
        let fx = secp256r1::fixture(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_ml_dsa() {
        let mut rng = test_rng();
        let fx = ml_dsa::fixture::<MlDsa65, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_fn_dsa() {
        let mut rng = test_rng();
        let fx = fn_dsa::fixture::<FnDsa512, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_bls12381_multisig() {
        let mut rng = test_rng();
        let fx_pk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_bls12381_threshold_standard() {
        let mut rng = test_rng();
        let fx_pk = bls12381_threshold::standard::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_threshold::standard::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_bls12381_threshold_vrf() {
        let mut rng = test_rng();
        let fx_pk = bls12381_threshold::vrf::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_pk.schemes, &fx_pk.verifier);
        let fx_sig = bls12381_threshold::vrf::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx_sig.schemes, &fx_sig.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_mock() {
        let mut rng = test_rng();
        let fx = mock_scheme::fixture(&mut rng, NAMESPACE, 4);
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_mock_nothing() {
        let mut rng = test_rng();
        let fx = transfer::fixture::<transfer::Nothing, _>(&mut rng, NAMESPACE, 4);
        assert_eq!(
            <transfer::Scheme<transfer::Nothing> as Scheme<Sha256Digest>>::TRANSFER,
            Transfer::Nothing
        );
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    /// Asserts that `TRANSFER` of the `Transfer::Finalizations` mock matches `verify_certificate`
    /// on a notarization built on the generic certificate path and on a finalization built by
    /// its finalization constructor.
    #[test]
    fn test_transfer_matches_verify_certificate_mock_finalizations() {
        type Mock = transfer::Scheme<transfer::Finalizations>;
        let mut rng = test_rng();
        let fx = transfer::fixture::<transfer::Finalizations, _>(&mut rng, NAMESPACE, 4);
        assert_eq!(
            <Mock as Scheme<Sha256Digest>>::TRANSFER,
            Transfer::Finalizations
        );
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([9u8; 32]),
        );

        let notarize = Subject::Notarize {
            proposal: &proposal,
        };
        let attestations: Vec<_> = fx
            .schemes
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(notarize).unwrap())
            .collect();
        let notarization = fx
            .verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        assert_eq!(
            fx.verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                notarize,
                &notarization,
                &Sequential
            ),
            <Mock as Scheme<Sha256Digest>>::TRANSFER.notarizations(),
        );

        let attestations: Vec<_> = fx
            .schemes
            .iter()
            .map(|scheme| scheme.sign_finalization(&proposal).unwrap())
            .collect();
        let finalization = fx
            .verifier
            .assemble_finalization(non_empty![@attestations])
            .unwrap();
        assert_eq!(
            fx.verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                Subject::Finalize {
                    proposal: &proposal,
                },
                &finalization,
                &Sequential
            ),
            <Mock as Scheme<Sha256Digest>>::TRANSFER.finalizations(),
        );
    }

    #[test]
    fn test_transfer_matches_verify_certificate_wrapped() {
        let mut rng = test_rng();
        let fx_signed = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let wrapped_signed: Vec<_> = fx_signed
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_signed = wrapped::Scheme::new(fx_signed.verifier, wrapped::Behavior::Honest);
        assert_transfer_matches_verify_certificate(&wrapped_signed, &verifier_signed);

        let fx_nothing = transfer::fixture::<transfer::Nothing, _>(&mut rng, NAMESPACE, 4);
        let wrapped_nothing: Vec<_> = fx_nothing
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_nothing = wrapped::Scheme::new(fx_nothing.verifier, wrapped::Behavior::Honest);
        assert_eq!(
            <wrapped::Scheme<transfer::Scheme<transfer::Nothing>> as Scheme<Sha256Digest>>::TRANSFER,
            Transfer::Nothing
        );
        assert_transfer_matches_verify_certificate(&wrapped_nothing, &verifier_nothing);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_wrapped_unsigned() {
        let mut rng = test_rng();
        let fx_unsigned = unsigned::scheme::fixture(&mut rng, 4);
        let wrapped_unsigned: Vec<_> = fx_unsigned
            .schemes
            .into_iter()
            .map(|s| wrapped::Scheme::new(s, wrapped::Behavior::Honest))
            .collect();
        let verifier_unsigned =
            wrapped::Scheme::new(fx_unsigned.verifier, wrapped::Behavior::Honest);
        assert_transfer_matches_verify_certificate(&wrapped_unsigned, &verifier_unsigned);
    }

    /// Asserts that `S::TRANSFER` matches `verify_certificate` for a signed-finalize scheme
    /// on both a real notarization receipt and a real cryptographic finalization certificate.
    fn assert_transfer_matches_verify_certificate_signed_finalize<I>(
        schemes: &[unsigned::Scheme<I::PublicKey, unsigned::scheme::Signed<I>>],
        verifier: &unsigned::Scheme<I::PublicKey, unsigned::scheme::Signed<I>>,
    ) where
        I: CertificateScheme
            + for<'a> Verifier<
                Subject<'a, Sha256Digest> = unsigned::scheme::FinalizeSubject<'a>,
                Faults = N3f1,
            >,
        I::Certificate: 'static,
    {
        let mut rng = test_rng();
        let parent_id = unsigned::Id::new(Sha256Digest::from([4u8; 32]));
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256Digest::from([9u8; 32]),
        );
        let candidate =
            unsigned::Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
        let id = candidate.id();

        let notarize_atts: Vec<_> = schemes
            .iter()
            .map(|scheme| {
                scheme
                    .sign::<Sha256Digest>(Subject::Notarize {
                        proposal: &proposal,
                    })
                    .expect("participant signs subject")
            })
            .collect();
        let notarization_cert = verifier
            .assemble(non_empty![@notarize_atts], &Sequential)
            .expect("notarization receipt assembles");
        assert_eq!(
            verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                Subject::Notarize {
                    proposal: &proposal,
                },
                &notarization_cert,
                &Sequential,
            ),
            <unsigned::Scheme<I::PublicKey, unsigned::scheme::Signed<I>> as Scheme<Sha256Digest>>::TRANSFER
                .notarizations(),
            "notarization verify_certificate must agree with Scheme::TRANSFER",
        );

        let finalize_votes: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, scheme)| {
                let sig = scheme
                    .finalizer()
                    .sign(&id)
                    .expect("participant signs finalize id");
                (commonware_utils::Participant::from_usize(i), sig)
            })
            .collect();
        let inner_cert = verifier
            .finalizer()
            .assemble(finalize_votes.into_iter())
            .expect("finalization certificate assembles");
        let finalization_cert = unsigned::Certificate::finalization(parent_id, inner_cert);
        assert_eq!(
            verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                Subject::Finalize {
                    proposal: &proposal,
                },
                &finalization_cert,
                &Sequential,
            ),
            <unsigned::Scheme<I::PublicKey, unsigned::scheme::Signed<I>> as Scheme<Sha256Digest>>::TRANSFER
                .finalizations(),
            "finalization verify_certificate must agree with Scheme::TRANSFER",
        );
    }

    #[test]
    fn test_transfer_matches_verify_certificate_unsigned() {
        let mut rng = test_rng();
        let fx = unsigned::scheme::fixture(&mut rng, 4);
        assert_eq!(
            <unsigned::Scheme<commonware_cryptography::ed25519::PublicKey> as Scheme<
                Sha256Digest,
            >>::TRANSFER,
            Transfer::Nothing
        );
        assert_transfer_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transfer_matches_verify_certificate_unsigned_signed_finalize() {
        let mut rng = test_rng();

        let fx_ed = unsigned::scheme::signed_ed25519_fixture(&mut rng, NAMESPACE, 4);
        assert_eq!(
            <unsigned::Scheme<
                commonware_cryptography::ed25519::PublicKey,
                unsigned::scheme::Signed<unsigned::scheme::ed25519::Scheme>,
            > as Scheme<Sha256Digest>>::TRANSFER,
            Transfer::Finalizations
        );
        assert_transfer_matches_verify_certificate_signed_finalize(&fx_ed.schemes, &fx_ed.verifier);

        let fx_secp = unsigned::scheme::secp256r1::fixture(&mut rng, NAMESPACE, 4);
        let secp_schemes: Vec<_> = fx_secp
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let secp_verifier = unsigned::Scheme::signed(fx_secp.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&secp_schemes, &secp_verifier);

        let fx_mpk =
            unsigned::scheme::bls12381_multisig::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        let mpk_schemes: Vec<_> = fx_mpk
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let mpk_verifier = unsigned::Scheme::signed(fx_mpk.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&mpk_schemes, &mpk_verifier);

        let fx_msig =
            unsigned::scheme::bls12381_multisig::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        let msig_schemes: Vec<_> = fx_msig
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let msig_verifier = unsigned::Scheme::signed(fx_msig.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&msig_schemes, &msig_verifier);

        let fx_tpk =
            unsigned::scheme::bls12381_threshold::fixture::<MinPk, _>(&mut rng, NAMESPACE, 4);
        let tpk_schemes: Vec<_> = fx_tpk
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let tpk_verifier = unsigned::Scheme::signed(fx_tpk.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&tpk_schemes, &tpk_verifier);

        let fx_tsig =
            unsigned::scheme::bls12381_threshold::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
        let tsig_schemes: Vec<_> = fx_tsig
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let tsig_verifier = unsigned::Scheme::signed(fx_tsig.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&tsig_schemes, &tsig_verifier);

        let fx_ml = unsigned::scheme::ml_dsa::fixture::<MlDsa65, _>(&mut rng, NAMESPACE, 4);
        let ml_schemes: Vec<_> = fx_ml
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let ml_verifier = unsigned::Scheme::signed(fx_ml.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&ml_schemes, &ml_verifier);

        let fx_fn = unsigned::scheme::fn_dsa::fixture::<FnDsa512, _>(&mut rng, NAMESPACE, 4);
        let fn_schemes: Vec<_> = fx_fn
            .schemes
            .into_iter()
            .map(unsigned::Scheme::signed)
            .collect();
        let fn_verifier = unsigned::Scheme::signed(fx_fn.verifier);
        assert_transfer_matches_verify_certificate_signed_finalize(&fn_schemes, &fn_verifier);
    }
}
