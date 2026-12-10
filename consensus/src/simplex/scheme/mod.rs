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

use crate::{simplex::types::Subject, types::Epoch};
use bytes::Bytes;
use commonware_codec::{Encode, Read};
use commonware_cryptography::{
    Digest,
    certificate::{
        Namespace as CertificateNamespace, Scheme as CertificateScheme, ScopeCfg,
        Subject as CertificateSubject, Verifier,
    },
};
use commonware_macros::stability_mod;
use commonware_utils::{N3f1, union};

pub mod bls12381_multisig;
pub mod bls12381_threshold;
pub mod ed25519;
stability_mod!(ALPHA, pub mod secp256r1);
stability_mod!(ALPHA, pub mod fn_dsa);
stability_mod!(ALPHA, pub mod ml_dsa);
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
    for<'a> Verifier<
        Subject<'a, D> = Subject<'a, D>,
        Faults = N3f1,
        Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    >
{
}

impl<D: Digest, S> CertificateVerifier<D> for S where
    S: for<'a> Verifier<
            Subject<'a, D> = Subject<'a, D>,
            Faults = N3f1,
            Certificate: Read<Cfg: ScopeCfg<Epoch>>,
        >
{
}

/// Marker trait for signing schemes compatible with `simplex`.
///
/// This trait binds a [`CertificateScheme`] to the [`Subject`] subject type and
/// [`N3f1`] fault model used by the simplex protocol. It is automatically
/// implemented for any compatible scheme.
pub trait Scheme<D: Digest>: CertificateVerifier<D> + CertificateScheme {}

impl<D: Digest, S> Scheme<D> for S where S: CertificateVerifier<D> + CertificateScheme {}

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
mod multi_tests {
    use super::*;
    use crate::{
        simplex::{
            scheme::{
                bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            },
            types::{
                Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
                verify_certificates,
            },
        },
        types::{Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Hasher as _, Sha256,
        bls12381::primitives::variant::MinPk,
        certificate::{
            ConstantProvider, Provider as _,
            mocks::Fixture,
            multi::{Schedule, Signature},
        },
        ed25519::PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    mod three_era {
        use super::*;

        commonware_cryptography::impl_certificate_multi!(
            Epoch;
            Ed25519 => ed25519::Scheme,
            Multisig => bls12381_multisig::Scheme<PublicKey, MinPk>,
            Threshold => bls12381_threshold_vrf::Scheme<PublicKey, MinPk>,
        );
    }

    type ThreeProvider = three_era::Provider<
        ConstantProvider<ed25519::Scheme, Epoch>,
        ConstantProvider<bls12381_multisig::Scheme<PublicKey, MinPk>, Epoch>,
        ConstantProvider<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>, Epoch>,
    >;

    fn finalization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
        payload: &[u8],
    ) -> Bytes {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(view)),
            View::new(0),
            Sha256::hash(&[payload]),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    fn notarization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
        payload: &[u8],
    ) -> Bytes {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(view)),
            View::new(0),
            Sha256::hash(&[payload]),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    fn nullification<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
    ) -> Bytes {
        let round = Round::new(Epoch::new(epoch), View::new(view));
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round).unwrap())
            .collect();
        Nullification::from_nullifies(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    type Fixtures = (
        Fixture<ed25519::Scheme>,
        Fixture<bls12381_multisig::Scheme<PublicKey, MinPk>>,
        Fixture<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>>,
    );

    fn fixtures() -> Fixtures {
        let mut rng = test_rng();
        (
            ed25519::fixture(&mut rng, b"multi-ed25519", 4),
            bls12381_multisig::fixture::<MinPk, _>(&mut rng, b"multi-multisig", 4),
            bls12381_threshold_vrf::fixture::<MinPk, _>(&mut rng, b"multi-threshold", 4),
        )
    }

    fn make_provider(
        schedule: Schedule<Epoch, three_era::Era>,
        ed: &Fixture<ed25519::Scheme>,
        ms: &Fixture<bls12381_multisig::Scheme<PublicKey, MinPk>>,
        th: &Fixture<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>>,
    ) -> ThreeProvider {
        three_era::Provider::new(
            schedule,
            ConstantProvider::new(ed.verifier.clone()),
            ConstantProvider::new(ms.verifier.clone()),
            ConstantProvider::new(th.verifier.clone()),
        )
    }

    #[test]
    fn decodes_and_verifies_three_flat_eras_without_tag() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
        schedule.set(Epoch::new(2), three_era::Era::Threshold);

        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let bytes = [
            (0, finalization(&ed.schemes, 0, 1, b"a")),
            (1, finalization(&ms.schemes, 1, 2, b"b")),
            (2, finalization(&th.schemes, 2, 3, b"c")),
        ];

        let mut rng = test_rng();
        for (epoch, raw) in bytes {
            let decoded =
                Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
                    .unwrap();
            assert_eq!(decoded.encode(), raw);

            let scoped = provider.scoped(Epoch::new(epoch)).unwrap();
            assert!(decoded.verify(&mut rng, &scoped, &Sequential));

            // Wrong era verifier must reject.
            let other = provider.scoped(Epoch::new((epoch + 1) % 3)).unwrap();
            assert!(!decoded.verify(&mut rng, &other, &Sequential));
        }

        // Notarization and nullification also decode by epoch.
        let n = notarization(&ms.schemes, 1, 4, b"n");
        let dn =
            Notarization::<three_era::Scheme, Sha256Digest>::decode_cfg(n.clone(), &cfg).unwrap();
        assert_eq!(dn.encode(), n);
        assert!(dn.verify(
            &mut rng,
            &provider.scoped(Epoch::new(1)).unwrap(),
            &Sequential
        ));

        let nu = nullification(&th.schemes, 2, 5);
        let dnu = Nullification::<three_era::Scheme>::decode_cfg(nu.clone(), &cfg).unwrap();
        assert_eq!(dnu.encode(), nu);
        assert!(dnu.verify::<_, Sha256Digest>(
            &mut rng,
            &provider.scoped(Epoch::new(2)).unwrap(),
            &Sequential,
        ));
    }

    #[test]
    fn rejects_unknown_epoch_and_unresolved_raw_certificate() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        let provider = make_provider(schedule.clone(), &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let raw = finalization(&ed.schemes, 0, 1, b"unknown");
        assert!(
            Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw.clone(), &cfg).is_err()
        );

        // Decoding a bare Certificate directly with Config::Select fails.
        assert!(three_era::Certificate::decode_cfg(raw.clone(), &cfg).is_err());

        // Once the epoch is recorded, decoding succeeds.
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        assert!(Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw, &cfg).is_ok());
    }

    #[test]
    fn batch_verify_checks_all_certificates_and_rejects_mismatched_era() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let f0 = Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(
            finalization(&ed.schemes, 0, 1, b"0"),
            &cfg,
        )
        .unwrap();
        let f1 = Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(
            finalization(&ms.schemes, 1, 2, b"1"),
            &cfg,
        )
        .unwrap();
        let s0 = provider.scoped(Epoch::new(0)).unwrap();
        let batch = [&f0, &f1].map(|f| {
            (
                Subject::Finalize {
                    proposal: &f.proposal,
                },
                &f.certificate,
            )
        });
        assert_eq!(
            verify_certificates(&mut test_rng(), &s0, &batch, &Sequential),
            [true, false]
        );
    }

    #[test]
    #[should_panic(expected = "schedule must not change the era")]
    fn schedule_panics_on_conflicting_era() {
        let schedule = Schedule::new();
        schedule.set(Epoch::new(1), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
    }

    #[test]
    fn static_properties_and_non_signing_contract() {
        assert_eq!(
            three_era::Scheme::is_batchable(),
            ed25519::Scheme::is_batchable()
                && bls12381_multisig::Scheme::<PublicKey, MinPk>::is_batchable()
                && bls12381_threshold_vrf::Scheme::<PublicKey, MinPk>::is_batchable()
        );
        assert!(!three_era::Scheme::is_attributable());
        assert_eq!(
            three_era::Scheme::max_certificate_size(10),
            ed25519::Scheme::max_certificate_size(10)
                .max(bls12381_multisig::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
                .max(bls12381_threshold_vrf::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
        );
        assert!(Signature::decode(Bytes::new()).is_err());
    }
}
