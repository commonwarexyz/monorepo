//! Signing scheme implementations for `simplex`.
//!
//! # Attributable Schemes and Fault Evidence
//!
//! Signing schemes differ in whether per-validator activities can be used as evidence of either
//! liveness or of committing a fault:
//!
//! - With [`ed25519`], [`bls12381_multisig`], [`secp256r1`], [`ml_dsa`], [`fn_dsa`], [`faest`],
//!   [`slh_dsa`] and [`wots_c`], a validator's signed vote is **attributable**. A third party can
//!   verify it as evidence of participation or a fault. Certificates identify the signers. BLS
//!   multisignatures aggregate their signatures. The other schemes retain each signature.
//!
//! - **Non-Attributable schemes** ([`bls12381_threshold`]): Individual signatures cannot be presented
//!   to some third party as evidence of either liveness or of committing a fault because they can be forged
//!   by other players (often after some quorum of partial signatures are collected). With [`bls12381_threshold`],
//!   possession of any `t` valid partial signatures can be used to forge a partial signature for any other player.
//!   Because peer connections are authenticated, evidence can be used locally (as it must be sent by said participant)
//!   but can't be used by an external observer.
//!
//! [`Attester::is_attributable`](commonware_cryptography::certificate::Attester::is_attributable)
//! indicates whether a third party can verify evidence against a signer.
//! [`reporter::AttributableReporter`] can verify peer activity before forwarding it.
//! It drops votes and fault proofs that cannot be attributed to a signer.
//!
//! Implement [`crate::Reporter`] directly to observe all exported [activity].
//! Simplex drops votes below the activity window before reporting them.
//!
//! [activity]: crate::simplex::types::Activity
//!
//! # Verifiers and Schemes
//!
//! Implement [`CertificateVerifier`] explicitly for an indexed verifier. All its schemes must
//! use the same value of `TRANSFER`.
//!
//! An indexed verifier can check a typed proof without knowing how to decode it. Marshal
//! also needs the certificate configuration to implement [`ScopeCfg<Epoch>`](ScopeCfg)
//! so it can select a decoder from the epoch in the message.
//!
//! ```text
//!   operation                    required capability
//!   hold a certificate           Verifier
//!   verify a typed certificate   CertificateVerifier<D>
//!   verify a vote                CertificateVerifier<D> + Attester
//!   sign a vote                  CertificateVerifier<D> + StatefulSigner
//!   run standard marshal         CertificateVerifier<D> + epoch decoder
//!   run coding marshal           CertificateVerifier<D> + epoch decoder + Roster
//!   run the signed engine        Scheme<D>
//!   run the unsigned engine      unsigned::Verifier<P, F> with F = Unsigned or Signed<I>
//! ```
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
        Namespace as CertificateNamespace, ScopeCfg, Scoped, StatefulSigner,
        Subject as CertificateSubject, Verifier,
    },
};
use commonware_utils::{N3f1, union};

pub mod bls12381_multisig;
pub mod bls12381_threshold;
pub mod ed25519;
pub mod ml_dsa;
commonware_macros::stability_mod!(ALPHA, pub mod secp256r1);
commonware_macros::stability_mod!(ALPHA, pub mod faest);
commonware_macros::stability_mod!(ALPHA, pub mod fn_dsa);
commonware_macros::stability_mod!(ALPHA, pub mod slh_dsa);
commonware_macros::stability_mod!(ALPHA, pub mod wots_c);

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

/// The certificate kinds that a peer can verify without observing the votes.
///
/// Marshal uses a single policy across the epochs served by a verifier.
/// Nullifications follow the policy for notarizations.
#[commonware_macros::stability(ALPHA)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// Every certificate transfers. Only one payload can be notarized in a round.
    All,
    /// Only finalizations transfer. Every finalization reported to Marshal must verify
    /// for a peer. A round can have several notarized payloads.
    Finalizations,
    /// All certificates are local receipts.
    Nothing,
}

#[commonware_macros::stability(ALPHA)]
impl Transfer {
    /// Returns whether a peer can verify a finalization.
    pub const fn finalizations(self) -> bool {
        matches!(self, Self::All | Self::Finalizations)
    }

    /// Returns whether a peer can verify a notarization or nullification.
    pub const fn notarizations(self) -> bool {
        matches!(self, Self::All)
    }
}

/// Verifies typed Simplex certificates under the protocol's [Subject] and [N3f1] fault model.
/// Reading a proof from bytes also requires [ScopeCfg] for its [Epoch].
///
/// Implement this trait explicitly. An indexed verifier must use one policy for all its eras.
/// At BETA and above, Marshal assumes all certificates transfer. If an implementation builds at
/// BETA, mark its constant with `#[commonware_macros::stability(ALPHA)]`. Keep implementations
/// with any other policy in ALPHA modules or mark the whole implementation ALPHA.
pub trait CertificateVerifier<D: Digest>:
    for<'a> Verifier<Subject<'a, D> = Subject<'a, D>, Faults = N3f1>
{
    /// The certificate kinds that peers can verify.
    ///
    /// Both individual and batch verification must reject local receipts.
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: Transfer;
}

impl<D: Digest, S: CertificateVerifier<D>> CertificateVerifier<D> for Scoped<S> {
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: Transfer = S::TRANSFER;
}

/// Simplex journals local votes before publication and restores signing state on replay.
/// It accepts both stateful and stateless signers.
pub trait Scheme<D: Digest>:
    CertificateVerifier<D> + StatefulSigner<Certificate: Read<Cfg: ScopeCfg<Epoch>>>
{
}

impl<D: Digest, S> Scheme<D> for S where
    S: CertificateVerifier<D> + StatefulSigner<Certificate: Read<Cfg: ScopeCfg<Epoch>>>
{
}

#[cfg(not(target_arch = "wasm32"))]
cfg_if::cfg_if! {
    if #[cfg(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))] {
        pub(crate) const fn transfer_finalizations<D: Digest, S: CertificateVerifier<D>>() -> bool {
            true
        }

        pub(crate) const fn transfer_notarizations<D: Digest, S: CertificateVerifier<D>>() -> bool {
            true
        }
    } else {
        pub(crate) const fn transfer_finalizations<D: Digest, S: CertificateVerifier<D>>() -> bool {
            S::TRANSFER.finalizations()
        }

        pub(crate) const fn transfer_notarizations<D: Digest, S: CertificateVerifier<D>>() -> bool {
            S::TRANSFER.notarizations()
        }
    }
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
mod indexed_tests {
    use super::*;
    use crate::{
        simplex::{
            scheme::{
                bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            },
            types::{
                Certificate, Finalization, Finalize, Notarization, Notarize, Nullification,
                Nullify, Proposal, verify_certificates,
            },
        },
        types::{Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{
        Hasher as _, Sha256,
        bls12381::primitives::variant::MinPk,
        certificate::{ConstantProvider, Provider as _, indexed::Index, mocks::Fixture},
        ed25519::PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    mod three_era {
        use super::*;

        commonware_cryptography::impl_certificate_indexed!(
            Epoch;
            Ed25519 => ed25519::Scheme<PublicKey>,
            Multisig => bls12381_multisig::Scheme<PublicKey, MinPk>,
            Threshold => bls12381_threshold_vrf::CertificateVerifier<MinPk>,
        );

        impl<D: Digest> CertificateVerifier<D> for Verifier {
            const TRANSFER: Transfer = Transfer::All;
        }
    }

    mod numbered {
        use super::*;

        commonware_cryptography::impl_certificate_indexed!(
            u64;
            Ed25519 => ed25519::Scheme<PublicKey>,
        );

        impl<D: Digest> CertificateVerifier<D> for Verifier {
            const TRANSFER: Transfer = Transfer::All;
        }
    }

    type ThreeProvider = three_era::Provider<
        ConstantProvider<ed25519::Scheme<PublicKey>, Epoch>,
        ConstantProvider<bls12381_multisig::Scheme<PublicKey, MinPk>, Epoch>,
        ConstantProvider<bls12381_threshold_vrf::CertificateVerifier<MinPk>, Epoch>,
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
        Fixture<ed25519::Scheme<PublicKey>>,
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
        schedule: Index<Epoch, three_era::Kind>,
        ed: &Fixture<ed25519::Scheme<PublicKey>>,
        ms: &Fixture<bls12381_multisig::Scheme<PublicKey, MinPk>>,
        th: &Fixture<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>>,
    ) -> ThreeProvider {
        three_era::Provider::new(
            schedule,
            ConstantProvider::new(ed.verifier.clone()),
            ConstantProvider::new(ms.verifier.clone()),
            ConstantProvider::new(bls12381_threshold_vrf::CertificateVerifier::new(
                b"multi-threshold",
                *th.verifier.identity(),
            )),
        )
    }

    #[test]
    fn typed_verification_needs_no_epoch_decoder() {
        // Decode the native proof before selecting a verifier indexed by number.
        let mut rng = test_rng();
        let ed = ed25519::fixture(&mut rng, b"numbered", 4);
        let proof = Finalization::<ed25519::Scheme<PublicKey>, Sha256Digest>::decode_cfg(
            finalization(&ed.schemes, 7, 1, b"payload"),
            &ed.verifier.certificate_codec_config(),
        )
        .unwrap();
        let index = Index::new();
        index.set(7, numbered::Kind::Ed25519);
        let provider = numbered::Provider::new(index, ConstantProvider::new(ed.verifier));
        let verifier = provider.scoped(proof.round().epoch().get()).unwrap();

        // Neither the single nor the batch check reads certificate bytes.
        let proof = Finalization::<numbered::Verifier, _> {
            proposal: proof.proposal,
            certificate: numbered::Certificate::Ed25519(proof.certificate),
        };
        assert!(proof.verify(&mut rng, &verifier, &Sequential));
        let subject = Subject::Finalize {
            proposal: &proof.proposal,
        };
        assert_eq!(
            verify_certificates(
                &mut rng,
                &verifier,
                &[(subject, &proof.certificate)],
                &Sequential
            ),
            [true]
        );
    }

    #[test]
    fn certificate_roundtrips_with_only_a_group_key() {
        let (ed, ms, th) = fixtures();
        let schedule = Index::new();
        schedule.set(Epoch::zero(), three_era::Kind::Ed25519);
        schedule.set(Epoch::new(1), three_era::Kind::Threshold);
        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();
        let threshold = provider.scoped(Epoch::new(1)).unwrap();
        let other = provider.scoped(Epoch::zero()).unwrap();
        let mut rng = test_rng();

        // Each native tag precedes a proof whose epoch selects the threshold decoder.
        for (tag, proof) in [
            (0u8, notarization(&th.schemes, 1, 1, b"a")),
            (1, nullification(&th.schemes, 1, 2)),
            (2, finalization(&th.schemes, 1, 3, b"b")),
        ] {
            let raw = Bytes::from([&[tag][..], &proof].concat());
            let decoded =
                Certificate::<three_era::Verifier, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
                    .unwrap();
            assert_eq!(decoded.encode(), raw);
            let bounded = threshold.certificate_codec_config();
            assert_eq!(decoded, Certificate::decode_cfg(raw, &bounded).unwrap());
            assert!(decoded.verify(&mut rng, &threshold, &Sequential));
            assert!(!decoded.verify(&mut rng, &other, &Sequential));
        }
    }

    #[test]
    fn decodes_and_verifies_three_flat_eras_without_tag() {
        let (ed, ms, th) = fixtures();
        let schedule = Index::new();
        schedule.set(Epoch::new(0), three_era::Kind::Ed25519);
        schedule.set(Epoch::new(1), three_era::Kind::Multisig);
        schedule.set(Epoch::new(2), three_era::Kind::Threshold);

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
                Finalization::<three_era::Verifier, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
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
            Notarization::<three_era::Verifier, Sha256Digest>::decode_cfg(n.clone(), &cfg).unwrap();
        assert_eq!(dn.encode(), n);
        assert!(dn.verify(
            &mut rng,
            &provider.scoped(Epoch::new(1)).unwrap(),
            &Sequential
        ));

        let nu = nullification(&th.schemes, 2, 5);
        let dnu = Nullification::<three_era::Verifier>::decode_cfg(nu.clone(), &cfg).unwrap();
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
        let schedule = Index::new();
        let provider = make_provider(schedule.clone(), &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        // Neither the network verifier nor the storage decoder knows this epoch yet.
        assert!(provider.scoped(Epoch::zero()).is_none());
        let raw = finalization(&ed.schemes, 0, 1, b"unknown");
        assert!(
            Finalization::<three_era::Verifier, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
                .is_err()
        );

        // Decoding a bare Certificate directly with Config::Select fails.
        assert!(three_era::Certificate::decode_cfg(raw.clone(), &cfg).is_err());

        // Registering the epoch makes both decoders available.
        schedule.set(Epoch::zero(), three_era::Kind::Ed25519);
        let bounded = provider
            .scoped(Epoch::zero())
            .unwrap()
            .certificate_codec_config();
        let stored =
            Finalization::<three_era::Verifier, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
                .unwrap();
        assert_eq!(Finalization::decode_cfg(raw, &bounded).unwrap(), stored);
    }

    #[test]
    fn batch_verify_checks_all_certificates_and_rejects_mismatched_era() {
        let (ed, ms, th) = fixtures();
        let schedule = Index::new();
        schedule.set(Epoch::new(0), three_era::Kind::Ed25519);
        schedule.set(Epoch::new(1), three_era::Kind::Multisig);
        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let f0 = Finalization::<three_era::Verifier, Sha256Digest>::decode_cfg(
            finalization(&ed.schemes, 0, 1, b"0"),
            &cfg,
        )
        .unwrap();
        let f1 = Finalization::<three_era::Verifier, Sha256Digest>::decode_cfg(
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
    #[should_panic(expected = "index must not change the kind")]
    fn schedule_panics_on_conflicting_era() {
        let schedule = Index::new();
        schedule.set(Epoch::new(1), three_era::Kind::Ed25519);
        schedule.set(Epoch::new(1), three_era::Kind::Ed25519);
        schedule.set(Epoch::new(1), three_era::Kind::Multisig);
    }

    #[test]
    fn static_properties_and_non_signing_contract() {
        assert_eq!(
            three_era::Verifier::max_certificate_size(10),
            ed25519::Scheme::<PublicKey>::max_certificate_size(10)
                .max(bls12381_multisig::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
                .max(bls12381_threshold_vrf::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            mocks::{scheme as mock_scheme, wrapped},
            types::{Finalization, Proposal, verify_certificates},
            unsigned,
        },
        types::{Round, View},
    };
    use bytes::BufMut;
    use commonware_codec::{Buf, Decode as _, EncodeSize, Error, RangeCfg, Write};
    use commonware_cryptography::{
        Hasher as _, Sha256,
        bls12381::primitives::variant::{MinPk, MinSig},
        sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_faest::FaestEm128f;
    use commonware_cryptography_fn_dsa::FnDsa512;
    use commonware_cryptography_ml_dsa::MlDsa65;
    use commonware_cryptography_slh_dsa::SlhDsaBlake3_128f;
    use commonware_cryptography_wots_c::{TreeLayout, WotsCBlake3W16};
    use commonware_parallel::{Sequential, Strategy};
    use commonware_utils::{Participant, non_empty, test_rng};
    use rand_core::CryptoRng;

    /// Certificate of a scheme defined outside this workspace. Its encoding does not depend on
    /// the epoch, and it reads with a configuration that commonware-codec defines.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct Opaque(Vec<u8>);

    impl Write for Opaque {
        fn write(&self, buf: &mut impl BufMut) {
            self.0.write(buf);
        }
    }

    impl EncodeSize for Opaque {
        fn encode_size(&self) -> usize {
            self.0.encode_size()
        }
    }

    impl Read for Opaque {
        type Cfg = (RangeCfg<usize>, ());

        fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
            Ok(Self(Vec::read_cfg(buf, cfg)?))
        }
    }

    /// Verifier of [Opaque] certificates. A certificate is valid when it holds the message of
    /// its subject. The verifier signs nothing, so it is not a scheme.
    #[derive(Clone, Debug)]
    struct OpaqueVerifier;

    impl Verifier for OpaqueVerifier {
        type Subject<'a, D: Digest> = Subject<'a, D>;
        type Faults = N3f1;
        type Certificate = Opaque;

        fn verify_certificate<R, D>(
            &self,
            _: &mut R,
            subject: Self::Subject<'_, D>,
            certificate: &Self::Certificate,
            _: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            certificate.0 == subject.message()
        }

        fn max_certificate_size(_: u32) -> usize {
            64
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            (RangeCfg::new(..=64), ())
        }
    }

    impl<D: Digest> CertificateVerifier<D> for OpaqueVerifier {
        const TRANSFER: Transfer = Transfer::All;
    }

    /// Selects the certificate decoder for `epoch`.
    fn config_of<S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>>(
        verifier: &S,
        epoch: Epoch,
    ) -> <<S as Verifier>::Certificate as Read>::Cfg {
        verifier
            .certificate_codec_config()
            .for_scope(epoch)
            .expect("configuration must resolve for the epoch")
    }

    #[test]
    fn codec_configuration_satisfies_the_certificate_bound() {
        // A single-scheme certificate decodes with the same configuration in every epoch.
        let verifier = OpaqueVerifier;
        for epoch in [0, 7] {
            assert_eq!(
                config_of(&verifier, Epoch::new(epoch)),
                verifier.certificate_codec_config()
            );
        }
    }

    /// Checks that the certificate types work with a verifier that is not a scheme: a
    /// finalization encodes, decodes with the configuration of its epoch, and verifies.
    #[test]
    fn certificate_types_take_a_verifier_that_is_not_a_scheme() {
        let verifier = OpaqueVerifier;
        let proposal = Proposal::new(
            Round::new(Epoch::new(7), View::new(3)),
            View::new(2),
            Sha256::hash(&[b"payload"]),
        );
        let finalization = Finalization::<OpaqueVerifier, Sha256Digest> {
            proposal: proposal.clone(),
            certificate: Opaque(proposal.encode().to_vec()),
        };

        // It decodes with the configuration of the verifier, within the size bound.
        let encoded = finalization.encode();
        assert!(encoded.len() <= Finalization::<OpaqueVerifier, Sha256Digest>::max_encode_size(4));
        let decoded = Finalization::<OpaqueVerifier, Sha256Digest>::decode_cfg(
            encoded,
            &verifier.certificate_codec_config(),
        )
        .expect("finalization must decode");
        assert_eq!(decoded, finalization);

        // It verifies, alone and in a batch. A certificate over other bytes does not.
        let mut rng = test_rng();
        assert!(finalization.verify(&mut rng, &verifier, &Sequential));
        let forged = Opaque(vec![0; 8]);
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let verified = verify_certificates(
            &mut rng,
            &verifier,
            &[(subject, &finalization.certificate), (subject, &forged)],
            &Sequential,
        );
        assert_eq!(verified, [true, false]);
    }

    const NAMESPACE: &[u8] = b"simplex_scheme_transfer_conformance";

    /// Asserts that `S::TRANSFER` matches `verify_certificate` on a quorum certificate of
    /// every kind.
    fn assert_transferable_matches_verify_certificate<S>(schemes: &[S], verifier: &S)
    where
        S: Scheme<Sha256Digest>,
    {
        assert_transferable_matches(verifier, |subject| {
            let attestations: Vec<_> = schemes
                .iter()
                .map(|scheme| {
                    scheme
                        .sign_after::<Sha256Digest>(subject, 0)
                        .expect("participant signs subject")
                })
                .collect();
            verifier
                .assemble(non_empty![@attestations], &Sequential)
                .expect("quorum certificate assembles")
        });
    }

    /// Asserts that `S::TRANSFER` matches `verify_certificate` on the certificate that
    /// `certify` builds for a subject of every kind.
    fn assert_transferable_matches<S>(
        verifier: &S,
        certify: impl Fn(Subject<'_, Sha256Digest>) -> S::Certificate,
    ) where
        S: CertificateVerifier<Sha256Digest>,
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
            let certificate = certify(subject);
            assert_eq!(
                verifier.verify_certificate::<_, Sha256Digest>(
                    &mut rng,
                    subject,
                    &certificate,
                    &Sequential,
                ),
                match subject {
                    Subject::Finalize { .. } => S::TRANSFER.finalizations(),
                    Subject::Notarize { .. } | Subject::Nullify { .. } =>
                        S::TRANSFER.notarizations(),
                },
                "verify_certificate must agree with CertificateVerifier::TRANSFER",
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
    fn test_transferable_matches_verify_certificate_wots_c() {
        let fx =
            wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(&mut test_rng(), NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_slh_dsa() {
        let fx = slh_dsa::fixture::<SlhDsaBlake3_128f, _>(&mut test_rng(), NAMESPACE, 4);
        assert_transferable_matches_verify_certificate(&fx.schemes, &fx.verifier);
    }

    #[test]
    fn test_transferable_matches_verify_certificate_faest() {
        let fx = faest::fixture::<FaestEm128f, _>(&mut test_rng(), NAMESPACE, 4);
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
    fn test_transferable_matches_verify_certificate_unsigned() {
        let fx = unsigned::verifier::fixture(&mut test_rng(), 4);
        let certificate = fx
            .verifier
            .certificate([0, 1, 2].map(Participant::new))
            .expect("quorum certificate assembles");
        assert_transferable_matches(&fx.verifier, |_| certificate.clone());
        let wrapped = wrapped::Scheme::new(fx.verifier, wrapped::Behavior::Honest);
        assert_transferable_matches(&wrapped, |_| certificate.clone());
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
    }
}
