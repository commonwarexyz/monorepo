#![no_main]

use arbitrary::Arbitrary;
use commonware_codec::{
    Copying, Decode, DecodeExt, Encode, EncodeSize, FixedSize, MaxEncodeSize, Read,
};
use commonware_coding::{Config as CodingConfig, ReedSolomon};
#[cfg(feature = "mocks")]
use commonware_consensus::simplex::mocks::scheme as simplex_certificate_mock;
use commonware_consensus::{
    Epochable, Viewable,
    simplex::{
        scheme::{
            Scheme as SimplexScheme, bls12381_multisig,
            bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519, faest, fn_dsa, ml_dsa,
            secp256r1, slh_dsa, wots_c,
        },
        types::{
            Activity, Artifact, Certificate, ConflictingFinalize, ConflictingNotarize, Context,
            Finalization, Finalize, Notarization, Notarize, Nullification, Nullify,
            NullifyFinalize, Proposal, Subject, Vote,
        },
    },
    types::{
        Epoch, EpochDelta, EpochInfo, EpochPhase, Epocher, FixedEpocher, Height, HeightDelta,
        Round, View, ViewDelta, coding::Commitment,
    },
};
use commonware_consensus_fuzz_core::simplex::WotsCKeys;
use commonware_cryptography::{
    Digestible, Sha256,
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{Scheme as CertificateScheme, mocks::Fixture},
    ed25519::PublicKey,
    sha256,
};
use commonware_cryptography_faest::FaestEm128f;
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa44;
use commonware_cryptography_slh_dsa::SlhDsaBlake3_128f;
use commonware_cryptography_wots_c::{WotsCBlake3W16, consensus::Epoch2p4Roots2};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{TestRng, non_empty, sequence::U64};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::hash_map::DefaultHasher,
    fmt::Debug,
    hash::{Hash, Hasher},
    num::NonZeroU64,
    ops::Deref,
    sync::OnceLock,
};

/// Stand-in block: a [`Commitment`] only needs it to bind the block digest type.
#[derive(Clone)]
struct CommitmentBlock;

impl Digestible for CommitmentBlock {
    type Digest = sha256::Digest;

    fn digest(&self) -> Self::Digest {
        unreachable!("only binds the commitment's block digest type")
    }
}

type TestCommitment = Commitment<CommitmentBlock, ReedSolomon<Sha256>, Sha256>;

type Ed25519Scheme = ed25519::Scheme<PublicKey>;
type Bls12381MultisigMinPk = bls12381_multisig::Scheme<PublicKey, MinPk>;
type Bls12381MultisigMinSig = bls12381_multisig::Scheme<PublicKey, MinSig>;
type ThresholdSchemeMinPk = bls12381_threshold_vrf::Scheme<PublicKey, MinPk>;
type ThresholdSchemeMinSig = bls12381_threshold_vrf::Scheme<PublicKey, MinSig>;
type Secp256r1Scheme = secp256r1::Scheme<PublicKey>;
#[cfg(feature = "mocks")]
type CertificateMockScheme = simplex_certificate_mock::Scheme<PublicKey, false>;
type MlDsaScheme = ml_dsa::Scheme<PublicKey, MlDsa44>;
type FnDsaScheme = fn_dsa::Scheme<PublicKey, FnDsa512>;
type SlhDsaScheme = slh_dsa::Scheme<PublicKey, SlhDsaBlake3_128f>;
type FaestScheme = faest::Scheme<PublicKey, FaestEm128f>;
/// The smallest epoch tree: 16 one-time slots in two subtrees of 8. A fresh signer per input
/// builds only 16 one-time keys, and a signer past slot 7 signs under the second root.
type WotsCEpoch = Epoch2p4Roots2;
type WotsCScheme = wots_c::Scheme<PublicKey, WotsCBlake3W16, WotsCEpoch>;

/// Type tags `Artifact` writes: 0 to 6. Any other leading byte must be refused.
const ARTIFACT_TAGS: u8 = 7;
/// Type tags `Activity` writes: 0 to 9. Any other leading byte must be refused.
const ACTIVITY_TAGS: u8 = 10;
/// A leading byte below this is reduced to a written tag, so most raw inputs reach a
/// variant's body. A leading byte from here up is kept as an unknown tag.
const UNKNOWN_TAGS_FROM: u8 = 0x80;
/// Committee sizes of structured cases: `MIN_STRUCTURED_PARTICIPANTS` and the next
/// `STRUCTURED_SIZES - 1` sizes.
const MIN_STRUCTURED_PARTICIPANTS: u32 = 4;
const STRUCTURED_SIZES: u32 = 5;
/// Signing namespace of the post-quantum fixtures.
const NAMESPACE: &[u8] = b"simplex_messages";
/// Edits XORed into a valid post-quantum encoding.
const MAX_EDITS: usize = 8;

#[derive(Arbitrary, Debug)]
enum StructuredScheme {
    Ed25519,
    Secp256r1,
    MultisigMinPk,
    MultisigMinSig,
    ThresholdMinPk,
    ThresholdMinSig,
}

#[derive(Arbitrary, Debug)]
enum StructuredKind {
    VoteNotarize,
    VoteNullify,
    VoteFinalize,
    CertificateNotarization,
    CertificateNullification,
    CertificateFinalization,
    ArtifactVoteNotarize,
    ArtifactVoteNullify,
    ArtifactVoteFinalize,
    ArtifactCertificateNotarization,
    ArtifactCertificateNullification,
    ArtifactCertificateFinalization,
    ArtifactCertification,
    ActivityNotarize,
    ActivityNullify,
    ActivityFinalize,
    ActivityNotarization,
    ActivityNullification,
    ActivityFinalization,
    ActivityCertification,
    ActivityConflictingNotarize,
    ActivityConflictingFinalize,
    ActivityNullifyFinalize,
    Context,
}

#[derive(Arbitrary, Debug)]
enum ArbitraryKind {
    Context,
    Vote,
    Certificate,
    Artifact,
    Activity,
    Commitment,
}

#[derive(Arbitrary, Debug)]
enum PostQuantumScheme {
    MlDsa,
    FnDsa,
    SlhDsa,
    Faest,
    WotsC,
}

#[derive(Arbitrary, Debug)]
enum PostQuantumCase {
    Vote(Vec<u8>),
    Certificate {
        participants: u8,
        data: Vec<u8>,
    },
    Artifact {
        participants: u8,
        data: Vec<u8>,
    },
    Activity {
        participants: u8,
        data: Vec<u8>,
    },
    Structured {
        kind: StructuredKind,
        participants: u8,
        signer: u8,
        proposal: Proposal<sha256::Digest>,
    },
    /// A vote, certificate or conflict proof signed by the structured committee with `edits`
    /// XORed into its encoding. Raw bytes reach a signature decoder only at the length of a
    /// signature (hundreds to thousands of bytes); this case reaches it from a short input.
    /// `edits` comes first and `proposal` last, so a short input spends its bytes on the edits
    /// (on a `Notarize` vote by default) and the proposal falls back to defaults. An edit lands
    /// at `window * 65536 + offset` modulo the encoding's length: SLH-DSA certificates exceed
    /// 64 KiB, and one window byte per input keeps each edit at 3 bytes.
    Edited {
        edits: Vec<(u16, u8)>,
        message: EditedMessage,
        envelope: Envelope,
        participants: u8,
        signer: u8,
        window: u8,
        proposal: Proposal<sha256::Digest>,
    },
}

#[derive(Arbitrary, Clone, Copy, Debug)]
enum EditedMessage {
    Notarize,
    Nullify,
    Finalize,
    Notarization,
    Nullification,
    Finalization,
    ConflictingNotarize,
    ConflictingFinalize,
    NullifyFinalize,
}

/// The message type an edited encoding is decoded as: `Vote` or `Certificate`, `Artifact`,
/// or `Activity`. A conflict proof exists only as an `Activity`.
#[derive(Arbitrary, Clone, Copy, Debug)]
enum Envelope {
    Bare,
    Artifact,
    Activity,
}

/// The decoder an edited encoding goes to.
#[derive(Clone, Copy)]
enum Decoder {
    Vote,
    Certificate,
    Artifact,
    Activity,
}

#[derive(Arbitrary, Debug)]
enum FuzzInput {
    // Ed25519
    Ed25519Vote(Vec<u8>),
    Ed25519Certificate {
        participants: u8,
        data: Vec<u8>,
    },

    // BLS12-381 Multisig MinPk
    MultisigMinPkVote(Vec<u8>),
    MultisigMinPkCertificate {
        participants: u8,
        data: Vec<u8>,
    },

    // BLS12-381 Multisig MinSig
    MultisigMinSigVote(Vec<u8>),
    MultisigMinSigCertificate {
        participants: u8,
        data: Vec<u8>,
    },

    // BLS12-381 Threshold MinPk
    ThresholdMinPkVote(Vec<u8>),
    ThresholdMinPkCertificate(Vec<u8>),

    // BLS12-381 Threshold MinSig
    ThresholdMinSigVote(Vec<u8>),
    ThresholdMinSigCertificate(Vec<u8>),

    // Secp256r1
    Secp256r1Vote(Vec<u8>),
    Secp256r1Certificate {
        participants: u8,
        data: Vec<u8>,
    },

    // Certificate mock
    #[cfg(feature = "mocks")]
    CertificateMockVote(Vec<u8>),
    #[cfg(feature = "mocks")]
    CertificateMockCertificate(Vec<u8>),

    Structured {
        scheme: StructuredScheme,
        kind: StructuredKind,
        seed: u64,
        participants: u8,
        signer: u8,
        proposal: Proposal<sha256::Digest>,
    },

    Arbitrary {
        kind: ArbitraryKind,
        participants: u8,
        data: Vec<u8>,
    },
    CoreTypes {
        epoch: u64,
        height: u64,
        view: u64,
        delta: u64,
        range_span: u8,
        epoch_length: u64,
    },
    CommitmentSurface {
        seed: u64,
        data: Vec<u8>,
        minimum_shards: u16,
        extra_shards: u16,
    },

    // ML-DSA, FN-DSA, SLH-DSA, FAEST and WOTS+C. One variant, appended last: the derived
    // selector keeps about half of the existing inputs on their variant, and every existing
    // variant decodes its fields as before.
    PostQuantum {
        scheme: PostQuantumScheme,
        case: PostQuantumCase,
    },
}

fn roundtrip_vote<S: SimplexScheme<sha256::Digest>>(data: &[u8]) {
    if let Ok(vote) = Vote::<S, sha256::Digest>::decode(Copying(data)) {
        let encoded = vote.encode();
        assert_eq!(data, encoded.as_ref());
    }
}

fn roundtrip_certificate<S: SimplexScheme<sha256::Digest>>(
    data: &[u8],
    cfg: &<S::Certificate as Read>::Cfg,
) {
    if let Ok(cert) = Certificate::<S, sha256::Digest>::decode_cfg(Copying(data), cfg) {
        let encoded = cert.encode();
        assert_eq!(data, encoded.as_ref());
    }
}

/// Like [`roundtrip_vote`], and checks the size bound and decodes the deferred signature.
fn roundtrip_bounded_vote<S: SimplexScheme<sha256::Digest>>(data: &[u8]) {
    let Ok(vote) = Vote::<S, sha256::Digest>::decode(Copying(data)) else {
        return;
    };
    // Hashing decodes the deferred signature, as verification would.
    match &vote {
        Vote::Notarize(notarize) => assert_hash(notarize),
        Vote::Nullify(nullify) => assert_hash(nullify),
        Vote::Finalize(finalize) => assert_hash(finalize),
    }
    let encoded = vote.encode();
    assert_eq!(data, encoded.as_ref());
    assert_eq!(encoded.len(), vote.encode_size());
    assert_vote_size::<S>(encoded.len());
}

/// Like [`roundtrip_certificate`] for a configuration that bounds the signers, and checks the
/// size bounds for that many participants and decodes the deferred signatures.
fn roundtrip_bounded_certificate<S>(data: &[u8], participants: usize)
where
    S: SimplexScheme<sha256::Digest>,
    S::Certificate: Read<Cfg = usize>,
{
    let Ok(certificate) =
        Certificate::<S, sha256::Digest>::decode_cfg(Copying(data), &participants)
    else {
        return;
    };
    match &certificate {
        Certificate::Notarization(notarization) => assert_hash(notarization),
        Certificate::Nullification(nullification) => assert_hash(nullification),
        Certificate::Finalization(finalization) => assert_hash(finalization),
    }
    let encoded = certificate.encode();
    assert_eq!(data, encoded.as_ref());
    assert_eq!(encoded.len(), certificate.encode_size());
    let participants = u32::try_from(participants).expect("participant bound fits in u32");
    assert_certificate_size(&certificate, encoded.len(), participants);
}

fn participant_cfg(participants: u8) -> usize {
    participants.clamp(4, 255) as usize
}

fn structured_participants(participants: u8) -> u32 {
    MIN_STRUCTURED_PARTICIPANTS + u32::from(participants) % STRUCTURED_SIZES
}

fn assert_vote_size<S>(encoded_len: usize)
where
    S: SimplexScheme<sha256::Digest>,
{
    let bound = Vote::<S, sha256::Digest>::MAX_ENCODE_SIZE;
    assert!(
        encoded_len <= bound,
        "vote of {encoded_len} bytes exceeds MAX_ENCODE_SIZE {bound}"
    );
}

/// Checks a certificate that decodes for at most `participants` signers against
/// `max_certificate_size` and Simplex's bound on the whole certificate message.
fn assert_certificate_size<S>(
    certificate: &Certificate<S, sha256::Digest>,
    encoded_len: usize,
    participants: u32,
) where
    S: SimplexScheme<sha256::Digest>,
{
    let inner = match certificate {
        Certificate::Notarization(notarization) => &notarization.certificate,
        Certificate::Nullification(nullification) => &nullification.certificate,
        Certificate::Finalization(finalization) => &finalization.certificate,
    };
    let inner_len = inner.encode().len();
    let bound = S::max_certificate_size(participants);
    assert!(
        inner_len <= bound,
        "certificate of {inner_len} bytes exceeds max_certificate_size({participants}) = {bound}"
    );
    let bound = Certificate::<S, sha256::Digest>::max_encode_size(participants);
    assert!(
        encoded_len <= bound,
        "certificate message of {encoded_len} bytes exceeds max_encode_size({participants}) = {bound}"
    );
}

fn assert_vote_roundtrip<S>(vote: Vote<S, sha256::Digest>)
where
    S: SimplexScheme<sha256::Digest>,
{
    let encoded = vote.encode();
    assert_eq!(encoded.len(), vote.encode_size());
    assert_vote_size::<S>(encoded.len());
    let decoded = Vote::<S, sha256::Digest>::decode(Copying(encoded.as_ref())).expect("valid vote");
    assert_eq!(decoded.encode(), encoded);
}

fn assert_certificate_roundtrip<S>(scheme: &S, certificate: Certificate<S, sha256::Digest>)
where
    S: SimplexScheme<sha256::Digest>,
{
    let encoded = certificate.encode();
    assert_eq!(encoded.len(), certificate.encode_size());
    let participants =
        u32::try_from(scheme.participants().len()).expect("committee size fits in u32");
    assert_certificate_size(&certificate, encoded.len(), participants);
    let decoded = Certificate::<S, sha256::Digest>::decode_cfg(
        Copying(encoded.as_ref()),
        &scheme.certificate_codec_config(),
    )
    .expect("valid certificate");
    assert_eq!(decoded.encode(), encoded);
}

fn assert_hash<T: Hash>(value: &T) {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    let _ = hasher.finish();
}

fn assert_structural<T>(value: &T)
where
    T: Clone + Debug + Eq + Hash,
{
    let cloned = value.clone();
    assert_eq!(&cloned, value);
    assert_hash(value);
}

fn assert_activity_roundtrip<S>(scheme: &S, activity: Activity<S, sha256::Digest>)
where
    S: SimplexScheme<sha256::Digest>,
{
    let cfg = scheme.certificate_codec_config();
    let view = activity.view();
    let epoch = activity.epoch();
    let verified = activity.verified();
    let mut rng = TestRng::new(0);
    assert!(activity.verify(&mut rng, scheme, &Sequential));
    assert_hash(&activity);
    let encoded = activity.encode();
    assert_eq!(encoded.len(), activity.encode_size());
    let decoded = Activity::<S, sha256::Digest>::decode_cfg(Copying(encoded.as_ref()), &cfg)
        .expect("valid activity");
    assert_eq!(decoded, activity);
    assert_eq!(decoded.verified(), verified);
    assert_eq!(decoded.view(), view);
    assert_eq!(decoded.epoch(), epoch);
    assert_eq!(decoded.encode(), encoded);
}

fn assert_artifact_roundtrip<S>(scheme: &S, artifact: Artifact<S, sha256::Digest>)
where
    S: SimplexScheme<sha256::Digest>,
{
    let cfg = scheme.certificate_codec_config();
    let view = artifact.view();
    let epoch = artifact.epoch();
    let encoded = artifact.encode();
    assert_eq!(encoded.len(), artifact.encode_size());
    let decoded = Artifact::<S, sha256::Digest>::decode_cfg(Copying(encoded.as_ref()), &cfg)
        .expect("valid artifact");
    assert_eq!(decoded.view(), view);
    assert_eq!(decoded.epoch(), epoch);
    assert_eq!(decoded.encode(), encoded);
}

fn assert_context_roundtrip(context: Context<sha256::Digest, PublicKey>) {
    let view = context.view();
    let epoch = context.epoch();
    let encoded = context.encode();
    assert_eq!(encoded.len(), context.encode_size());
    let decoded = Context::<sha256::Digest, PublicKey>::decode(Copying(encoded.as_ref()))
        .expect("valid context");
    assert_eq!(decoded, context);
    assert_eq!(decoded.view(), view);
    assert_eq!(decoded.epoch(), epoch);
    assert_eq!(decoded.encode(), encoded);
}

fn conflicting_proposal(proposal: Proposal<sha256::Digest>) -> Proposal<sha256::Digest> {
    Proposal::new(
        proposal.round,
        View::new(proposal.parent.get().wrapping_add(1)),
        proposal.payload,
    )
}

fn assert_subject_views(proposal: &Proposal<sha256::Digest>) {
    let notarize = Subject::Notarize { proposal };
    let nullify: Subject<'_, sha256::Digest> = Subject::Nullify {
        round: proposal.round,
    };
    let finalize = Subject::Finalize { proposal };
    assert_eq!(notarize.view(), proposal.view());
    assert_eq!(nullify.view(), proposal.view());
    assert_eq!(finalize.view(), proposal.view());
}

fn assert_structured_surface<S>(schemes: &[S], signer: usize, proposal: Proposal<sha256::Digest>)
where
    S: SimplexScheme<sha256::Digest> + CertificateScheme<Name = PublicKey>,
{
    assert_subject_views(&proposal);

    let Some(notarize) = Notarize::sign(&schemes[signer], proposal.clone()) else {
        return;
    };
    let Some(nullify) = Nullify::sign::<sha256::Digest>(&schemes[signer], proposal.round) else {
        return;
    };
    let Some(finalize) = Finalize::sign(&schemes[signer], proposal.clone()) else {
        return;
    };

    assert_vote_roundtrip(Vote::Notarize(notarize.clone()));
    assert_vote_roundtrip(Vote::Nullify(nullify.clone()));
    assert_vote_roundtrip(Vote::Finalize(finalize.clone()));
    assert_artifact_roundtrip(&schemes[0], Vote::Notarize(notarize.clone()).into());
    assert_artifact_roundtrip(&schemes[0], Vote::Nullify(nullify.clone()).into());
    assert_artifact_roundtrip(&schemes[0], Vote::Finalize(finalize.clone()).into());
    assert_activity_roundtrip(&schemes[0], Activity::Notarize(notarize.clone()));
    assert_activity_roundtrip(&schemes[0], Activity::Nullify(nullify.clone()));
    assert_activity_roundtrip(&schemes[0], Activity::Finalize(finalize.clone()));

    let Some(notarizes) = schemes
        .iter()
        .map(|scheme| Notarize::sign(scheme, proposal.clone()))
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let Some(nullifies) = schemes
        .iter()
        .map(|scheme| Nullify::sign::<sha256::Digest>(scheme, proposal.round))
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let Some(finalizes) = schemes
        .iter()
        .map(|scheme| Finalize::sign(scheme, proposal.clone()))
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let Ok(notarization) =
        Notarization::from_notarizes(&schemes[0], non_empty![@notarizes.iter()], &Sequential)
    else {
        return;
    };
    let Ok(nullification) =
        Nullification::from_nullifies(&schemes[0], non_empty![@nullifies.iter()], &Sequential)
    else {
        return;
    };
    let Ok(finalization) =
        Finalization::from_finalizes(&schemes[0], non_empty![@finalizes.iter()], &Sequential)
    else {
        return;
    };

    assert_structural(&notarization);
    assert_structural(&nullification);
    assert_structural(&finalization);
    assert_certificate_roundtrip(&schemes[0], Certificate::Notarization(notarization.clone()));
    assert_certificate_roundtrip(
        &schemes[0],
        Certificate::Nullification(nullification.clone()),
    );
    assert_certificate_roundtrip(&schemes[0], Certificate::Finalization(finalization.clone()));
    assert_artifact_roundtrip(
        &schemes[0],
        Certificate::Notarization(notarization.clone()).into(),
    );
    assert_artifact_roundtrip(
        &schemes[0],
        Certificate::Nullification(nullification.clone()).into(),
    );
    assert_artifact_roundtrip(
        &schemes[0],
        Certificate::Finalization(finalization.clone()).into(),
    );
    assert_activity_roundtrip(&schemes[0], Activity::Notarization(notarization.clone()));
    assert_activity_roundtrip(&schemes[0], Activity::Certification(notarization.clone()));
    assert_activity_roundtrip(&schemes[0], Activity::Nullification(nullification.clone()));
    assert_activity_roundtrip(&schemes[0], Activity::Finalization(finalization));

    let Some(conflicting_notarize) =
        Notarize::sign(&schemes[signer], conflicting_proposal(proposal.clone()))
    else {
        return;
    };
    let Some(conflicting_finalize) =
        Finalize::sign(&schemes[signer], conflicting_proposal(proposal.clone()))
    else {
        return;
    };
    let conflicting_notarize = ConflictingNotarize::new(notarize, conflicting_notarize);
    let conflicting_finalize = ConflictingFinalize::new(finalize.clone(), conflicting_finalize);
    let nullify_finalize = NullifyFinalize::new(nullify, finalize);
    assert_structural(&conflicting_notarize);
    assert_structural(&conflicting_finalize);
    assert_structural(&nullify_finalize);
    assert_activity_roundtrip(
        &schemes[0],
        Activity::ConflictingNotarize(conflicting_notarize),
    );
    assert_activity_roundtrip(
        &schemes[0],
        Activity::ConflictingFinalize(conflicting_finalize),
    );
    assert_activity_roundtrip(&schemes[0], Activity::NullifyFinalize(nullify_finalize));
}

fn structured<S>(
    schemes: &[S],
    kind: StructuredKind,
    signer: u8,
    proposal: Proposal<sha256::Digest>,
) where
    S: SimplexScheme<sha256::Digest> + CertificateScheme<Name = PublicKey>,
{
    let signer = signer as usize % schemes.len();
    assert_structured_surface(schemes, signer, proposal.clone());
    match kind {
        StructuredKind::VoteNotarize => {
            let Some(vote) = Notarize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_vote_roundtrip(Vote::Notarize(vote));
        }
        StructuredKind::VoteNullify => {
            let Some(vote) = Nullify::sign::<sha256::Digest>(&schemes[signer], proposal.round)
            else {
                return;
            };
            assert_vote_roundtrip(Vote::Nullify(vote));
        }
        StructuredKind::VoteFinalize => {
            let Some(vote) = Finalize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_vote_roundtrip(Vote::Finalize(vote));
        }
        StructuredKind::CertificateNotarization => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Notarization::from_notarizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_certificate_roundtrip(&schemes[0], Certificate::Notarization(certificate));
        }
        StructuredKind::CertificateNullification => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Nullify::sign::<sha256::Digest>(scheme, proposal.round))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_certificate_roundtrip(&schemes[0], Certificate::Nullification(certificate));
        }
        StructuredKind::CertificateFinalization => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_certificate_roundtrip(&schemes[0], Certificate::Finalization(certificate));
        }
        StructuredKind::ArtifactVoteNotarize => {
            let Some(vote) = Notarize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_artifact_roundtrip(&schemes[0], Vote::Notarize(vote).into());
        }
        StructuredKind::ArtifactVoteNullify => {
            let Some(vote) = Nullify::sign::<sha256::Digest>(&schemes[signer], proposal.round)
            else {
                return;
            };
            assert_artifact_roundtrip(&schemes[0], Vote::Nullify(vote).into());
        }
        StructuredKind::ArtifactVoteFinalize => {
            let Some(vote) = Finalize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_artifact_roundtrip(&schemes[0], Vote::Finalize(vote).into());
        }
        StructuredKind::ArtifactCertificateNotarization => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Notarization::from_notarizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_artifact_roundtrip(&schemes[0], Certificate::Notarization(certificate).into());
        }
        StructuredKind::ArtifactCertificateNullification => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Nullify::sign::<sha256::Digest>(scheme, proposal.round))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_artifact_roundtrip(&schemes[0], Certificate::Nullification(certificate).into());
        }
        StructuredKind::ArtifactCertificateFinalization => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_artifact_roundtrip(&schemes[0], Certificate::Finalization(certificate).into());
        }
        StructuredKind::ArtifactCertification => {
            assert_artifact_roundtrip(
                &schemes[0],
                Artifact::Certification(proposal.round, signer.is_multiple_of(2)),
            );
        }
        StructuredKind::ActivityNotarize => {
            let Some(vote) = Notarize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_activity_roundtrip(&schemes[0], Activity::Notarize(vote));
        }
        StructuredKind::ActivityNullify => {
            let Some(vote) = Nullify::sign::<sha256::Digest>(&schemes[signer], proposal.round)
            else {
                return;
            };
            assert_activity_roundtrip(&schemes[0], Activity::Nullify(vote));
        }
        StructuredKind::ActivityFinalize => {
            let Some(vote) = Finalize::sign(&schemes[signer], proposal) else {
                return;
            };
            assert_activity_roundtrip(&schemes[0], Activity::Finalize(vote));
        }
        StructuredKind::ActivityNotarization | StructuredKind::ActivityCertification => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Notarization::from_notarizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            let activity = match kind {
                StructuredKind::ActivityNotarization => Activity::Notarization(certificate),
                StructuredKind::ActivityCertification => Activity::Certification(certificate),
                _ => unreachable!(),
            };
            assert_activity_roundtrip(&schemes[0], activity);
        }
        StructuredKind::ActivityNullification => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Nullify::sign::<sha256::Digest>(scheme, proposal.round))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_activity_roundtrip(&schemes[0], Activity::Nullification(certificate));
        }
        StructuredKind::ActivityFinalization => {
            let Some(votes) = schemes
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            let Ok(certificate) =
                Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            else {
                return;
            };
            assert_structural(&certificate);
            assert_activity_roundtrip(&schemes[0], Activity::Finalization(certificate));
        }
        StructuredKind::ActivityConflictingNotarize => {
            let Some(vote_1) = Notarize::sign(&schemes[signer], proposal.clone()) else {
                return;
            };
            let Some(vote_2) = Notarize::sign(&schemes[signer], conflicting_proposal(proposal))
            else {
                return;
            };
            let conflict = ConflictingNotarize::new(vote_1, vote_2);
            assert_structural(&conflict);
            assert_activity_roundtrip(&schemes[0], Activity::ConflictingNotarize(conflict));
        }
        StructuredKind::ActivityConflictingFinalize => {
            let Some(vote_1) = Finalize::sign(&schemes[signer], proposal.clone()) else {
                return;
            };
            let Some(vote_2) = Finalize::sign(&schemes[signer], conflicting_proposal(proposal))
            else {
                return;
            };
            let conflict = ConflictingFinalize::new(vote_1, vote_2);
            assert_structural(&conflict);
            assert_activity_roundtrip(&schemes[0], Activity::ConflictingFinalize(conflict));
        }
        StructuredKind::ActivityNullifyFinalize => {
            let Some(nullify) = Nullify::sign::<sha256::Digest>(&schemes[signer], proposal.round)
            else {
                return;
            };
            let Some(finalize) = Finalize::sign(&schemes[signer], proposal) else {
                return;
            };
            let conflict = NullifyFinalize::new(nullify, finalize);
            assert_structural(&conflict);
            assert_activity_roundtrip(&schemes[0], Activity::NullifyFinalize(conflict));
        }
        StructuredKind::Context => {
            let Some(leader) = schemes[0].participants().get(signer).cloned() else {
                return;
            };
            assert_context_roundtrip(Context {
                round: proposal.round,
                leader,
                parent: (proposal.parent, proposal.payload),
            });
        }
    }
}

fn assert_arbitrary_byte_roundtrip<T>(u: &mut arbitrary::Unstructured<'_>, cfg: &T::Cfg)
where
    T: for<'a> Arbitrary<'a> + Read + Encode,
{
    let Ok(value) = T::arbitrary(u) else {
        return;
    };
    let encoded = value.encode();
    assert_eq!(encoded.len(), value.encode_size());
    if let Ok(decoded) = T::decode_cfg(Copying(encoded.as_ref()), cfg) {
        assert_eq!(decoded.encode(), encoded);
    }
}

fn assert_tagged_decode<T>(data: &[u8], cfg: &T::Cfg, tags: u8) -> Option<T>
where
    T: Read + Encode,
{
    let mut bytes = data.to_vec();
    if let Some(tag) = bytes.first_mut()
        && *tag < UNKNOWN_TAGS_FROM
    {
        *tag %= tags;
    }
    // Trailing bytes are left unread rather than refused, so a valid prefix is enough.
    let mut reader = Copying(bytes.as_slice());
    let decoded = T::read_cfg(&mut reader, cfg);
    if let Some(&tag) = bytes.first()
        && tag >= tags
    {
        assert!(decoded.is_err(), "unknown type tag {tag} decoded");
    }
    let value = decoded.ok()?;
    let consumed = bytes.len() - reader.0.len();
    assert_eq!(value.encode().as_ref(), &bytes[..consumed]);
    Some(value)
}

fn assert_arbitrary_activity_value(
    activity: Activity<Ed25519Scheme, sha256::Digest>,
    participants: usize,
) {
    assert_hash(&activity);
    let encoded = activity.encode();
    assert_eq!(encoded.len(), activity.encode_size());
    if let Ok(decoded) = Activity::<Ed25519Scheme, sha256::Digest>::decode_cfg(
        Copying(encoded.as_ref()),
        &participants,
    ) {
        assert_eq!(decoded, activity);
        assert_hash(&decoded);
        assert_eq!(decoded.encode(), encoded);
    }
}

fn assert_arbitrary_activity(data: &[u8], participants: usize, selector: u8) {
    let mut u = arbitrary::Unstructured::new(data);
    let Ok(activity) = Activity::<Ed25519Scheme, sha256::Digest>::arbitrary(&mut u) else {
        let mut tagged = Vec::with_capacity(data.len() + 1);
        tagged.push(selector % 10);
        tagged.extend_from_slice(data);
        let mut u = arbitrary::Unstructured::new(&tagged);
        let Ok(activity) = Activity::<Ed25519Scheme, sha256::Digest>::arbitrary(&mut u) else {
            return;
        };
        assert_arbitrary_activity_value(activity, participants);
        return;
    };
    assert_arbitrary_activity_value(activity, participants);

    let mut tagged = Vec::with_capacity(data.len() + 1);
    tagged.push(selector % 10);
    tagged.extend_from_slice(data);
    let mut u = arbitrary::Unstructured::new(&tagged);
    if let Ok(activity) = Activity::<Ed25519Scheme, sha256::Digest>::arbitrary(&mut u) {
        assert_arbitrary_activity_value(activity, participants);
    };
}

fn arbitrary_case(kind: ArbitraryKind, participants: u8, data: Vec<u8>) {
    let selector = participants;
    let participants = participant_cfg(participants);
    let mut u = arbitrary::Unstructured::new(&data);
    match kind {
        ArbitraryKind::Context => {
            assert_arbitrary_byte_roundtrip::<Context<sha256::Digest, PublicKey>>(&mut u, &());
        }
        ArbitraryKind::Vote => {
            assert_arbitrary_byte_roundtrip::<Vote<Ed25519Scheme, sha256::Digest>>(&mut u, &());
        }
        ArbitraryKind::Certificate => {
            assert_arbitrary_byte_roundtrip::<Certificate<Ed25519Scheme, sha256::Digest>>(
                &mut u,
                &participants,
            );
        }
        ArbitraryKind::Artifact => {
            assert_arbitrary_byte_roundtrip::<Artifact<Ed25519Scheme, sha256::Digest>>(
                &mut u,
                &participants,
            );
            assert_tagged_decode::<Artifact<Ed25519Scheme, sha256::Digest>>(
                &data,
                &participants,
                ARTIFACT_TAGS,
            );
        }
        ArbitraryKind::Activity => {
            assert_arbitrary_activity(&data, participants, selector);
            assert_tagged_decode::<Activity<Ed25519Scheme, sha256::Digest>>(
                &data,
                &participants,
                ACTIVITY_TAGS,
            );
        }
        ArbitraryKind::Commitment => assert_arbitrary_byte_roundtrip::<TestCommitment>(&mut u, &()),
    }
}

fn assert_epoch_info(info: &EpochInfo, height: Height, epoch_length: NonZeroU64) {
    assert_eq!(info.height(), height);

    let expected_epoch = height.get() / epoch_length;
    assert_eq!(info.epoch().get(), expected_epoch);

    let expected_first = expected_epoch
        .checked_mul(epoch_length.get())
        .expect("containing returned valid bounds");
    let expected_last = expected_first
        .checked_add(epoch_length.get() - 1)
        .expect("containing returned valid bounds");

    assert_eq!(info.first().get(), expected_first);
    assert_eq!(info.last().get(), expected_last);
    assert_eq!(info.length().get(), epoch_length.get());
    assert_eq!(info.relative().get(), height.get() - expected_first);
}

fn consensus_types(
    epoch: u64,
    height: u64,
    view: u64,
    delta: u64,
    range_span: u8,
    epoch_length: u64,
) {
    let epoch = Epoch::new(epoch);
    let height = Height::new(height);
    let view = View::new(view);
    assert_eq!(epoch.is_zero(), epoch.get() == 0);
    if epoch.get() != u64::MAX {
        assert_eq!(epoch.next().get(), epoch.get() + 1);
    }
    assert_eq!(epoch.previous().map(Epoch::get), epoch.get().checked_sub(1));
    let epoch_delta = EpochDelta::new(delta);
    assert_eq!(
        epoch.checked_sub(epoch_delta).map(Epoch::get),
        epoch.get().checked_sub(delta)
    );
    assert_eq!(u64::from(U64::from(epoch)), epoch.get());

    let view_delta = ViewDelta::new(delta);
    assert_eq!(
        view.saturating_add(view_delta).get(),
        view.get().saturating_add(delta)
    );
    assert!(ViewDelta::zero().is_zero());

    let round = Round::new(epoch, view);
    assert_eq!(<Round as Epochable>::epoch(&round), epoch);
    assert_eq!(<Round as Viewable>::view(&round), view);
    assert_eq!(Round::from((epoch, view)), round);
    let (round_epoch, round_view): (Epoch, View) = round.into();
    assert_eq!((round_epoch, round_view), (epoch, view));

    let epoch_length = NonZeroU64::new((epoch_length % 16) + 3).unwrap();
    let epocher = FixedEpocher::new(epoch_length);
    if let Some(info) = epocher.containing(height) {
        assert_epoch_info(&info, height, epoch_length);
    }

    let epoch_offsets = [
        u64::from(range_span) % epoch_length,
        epoch_length.get() / 2,
        epoch_length.get() - 1,
    ];
    for offset in epoch_offsets {
        let epoch_height = Height::new(offset);
        let info = epocher
            .containing(epoch_height)
            .expect("offset within first epoch bounds");
        assert_epoch_info(&info, epoch_height, epoch_length);

        let relative = info.relative().get();
        let midpoint = info.length().get() / 2;
        let expected_phase = if relative < midpoint {
            EpochPhase::Early
        } else if relative == midpoint {
            EpochPhase::Midpoint
        } else {
            EpochPhase::Late
        };
        assert_eq!(info.phase(), expected_phase);
    }
    let expected_bounds = epoch
        .get()
        .checked_mul(epoch_length.get())
        .and_then(|first| {
            first
                .checked_add(epoch_length.get() - 1)
                .map(|last| (first, last))
        });
    let first = epocher.first(epoch);
    let last = epocher.last(epoch);
    assert_eq!(
        first.map(Height::get),
        expected_bounds.map(|(first, _)| first)
    );
    assert_eq!(last.map(Height::get), expected_bounds.map(|(_, last)| last));

    let range_span = u64::from(range_span);
    let view_end = view.saturating_add(ViewDelta::new(range_span));
    let mut views = View::range(view, view_end);
    assert_eq!(views.len(), (view_end.get() - view.get()) as usize);
    let expected_view_back = if view < view_end {
        view_end.previous()
    } else {
        None
    };
    assert_eq!(views.next_back(), expected_view_back);

    let height_end = height.saturating_add(HeightDelta::new(range_span));
    let mut heights = Height::range(height, height_end);
    let expected_heights = (height_end.get() - height.get()) as usize;
    assert_eq!(
        heights.size_hint(),
        (expected_heights, Some(expected_heights))
    );
    assert_eq!(heights.len(), expected_heights);
    let expected_height_back = if height < height_end {
        height_end.previous()
    } else {
        None
    };
    assert_eq!(heights.next_back(), expected_height_back);
}

fn commitment_surface(seed: u64, data: &[u8], minimum_shards: u16, extra_shards: u16) {
    let mut rng = TestRng::new(seed);
    let commitment = TestCommitment::random(&mut rng);
    assert_eq!(commitment.as_ref().len(), TestCommitment::SIZE);
    let decoded = TestCommitment::decode(Copying(commitment.as_ref()))
        .expect("random commitment should decode");
    assert_eq!(decoded.as_ref(), commitment.as_ref());
    assert_eq!(Deref::deref(&commitment).len(), TestCommitment::SIZE);
    let _ = format!("{commitment}");
    let _ = format!("{commitment:?}");
    assert_eq!(
        TestCommitment::default().as_ref().len(),
        TestCommitment::SIZE
    );

    let short_len = data.len() % TestCommitment::SIZE;
    assert!(TestCommitment::decode(Copying(&data[..short_len])).is_err());

    let mut buffer = [0u8; TestCommitment::SIZE];
    for (i, byte) in buffer.iter_mut().enumerate() {
        *byte = data.get(i).copied().unwrap_or_default();
    }
    let minimum_shards = minimum_shards % 4;
    let extra_shards = extra_shards % 4;
    let config_offset = TestCommitment::SIZE - CodingConfig::SIZE;
    buffer[config_offset..config_offset + u16::SIZE].copy_from_slice(&minimum_shards.to_be_bytes());
    buffer[config_offset + u16::SIZE..config_offset + CodingConfig::SIZE]
        .copy_from_slice(&extra_shards.to_be_bytes());
    let decoded = TestCommitment::decode(Copying(&buffer[..]));
    let valid = minimum_shards != 0 && extra_shards != 0;
    assert_eq!(decoded.is_ok(), valid);
    if let Ok(decoded) = decoded {
        assert_eq!(decoded.as_ref(), &buffer[..]);
    }

    let mut arbitrary = [0u8; TestCommitment::SIZE + 16];
    for (i, byte) in arbitrary.iter_mut().enumerate() {
        *byte = data.get(i).copied().unwrap_or_default();
    }
    let mut u = arbitrary::Unstructured::new(&arbitrary);
    if let Ok(commitment) = TestCommitment::arbitrary(&mut u) {
        let decoded = TestCommitment::decode(Copying(commitment.as_ref()))
            .expect("arbitrary commitment should decode");
        assert_eq!(decoded.as_ref(), commitment.as_ref());
    }
}

fn structured_case(
    scheme: StructuredScheme,
    kind: StructuredKind,
    seed: u64,
    participants: u8,
    signer: u8,
    proposal: Proposal<sha256::Digest>,
) {
    let mut rng = TestRng::new(seed);
    let n = structured_participants(participants);
    match scheme {
        StructuredScheme::Ed25519 => {
            let fixture = ed25519::fixture(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
        StructuredScheme::Secp256r1 => {
            let fixture = secp256r1::fixture(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
        StructuredScheme::MultisigMinPk => {
            let fixture = bls12381_multisig::fixture::<MinPk, _>(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
        StructuredScheme::MultisigMinSig => {
            let fixture = bls12381_multisig::fixture::<MinSig, _>(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
        StructuredScheme::ThresholdMinPk => {
            let fixture =
                bls12381_threshold_vrf::fixture::<MinPk, _>(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
        StructuredScheme::ThresholdMinSig => {
            let fixture =
                bls12381_threshold_vrf::fixture::<MinSig, _>(&mut rng, b"simplex_messages", n);
            structured(&fixture.schemes, kind, signer, proposal);
        }
    }
}

/// Signers of one scheme for each structured committee size, made on first use from a seed
/// fixed by the size: key generation costs more than an input, and a crash input replays with
/// the same keys in a fresh process. Only for signers that keep no state between signatures.
struct CachedSigners<S>([OnceLock<Vec<S>>; STRUCTURED_SIZES as usize]);

impl<S> CachedSigners<S> {
    const fn new() -> Self {
        Self([const { OnceLock::new() }; STRUCTURED_SIZES as usize])
    }

    fn get(&self, n: u32, fixture: fn(&mut TestRng, &[u8], u32) -> Fixture<S>) -> &[S] {
        self.0[(n - MIN_STRUCTURED_PARTICIPANTS) as usize]
            .get_or_init(|| fixture(&mut TestRng::new(u64::from(n)), NAMESPACE, n).schemes)
    }
}

static ML_DSA_SIGNERS: CachedSigners<MlDsaScheme> = CachedSigners::new();
static FN_DSA_SIGNERS: CachedSigners<FnDsaScheme> = CachedSigners::new();
static SLH_DSA_SIGNERS: CachedSigners<SlhDsaScheme> = CachedSigners::new();
static FAEST_SIGNERS: CachedSigners<FaestScheme> = CachedSigners::new();

/// WOTS+C keys per committee size. A WOTS+C signer spends a slot per signature, so only seeds
/// and roots are kept: each input builds fresh signers that start at slot 0.
static WOTS_C_KEYS: [OnceLock<WotsCKeys<WotsCEpoch>>; STRUCTURED_SIZES as usize] =
    [const { OnceLock::new() }; STRUCTURED_SIZES as usize];

fn wots_c_signers(n: u32) -> Vec<WotsCScheme> {
    WOTS_C_KEYS[(n - MIN_STRUCTURED_PARTICIPANTS) as usize]
        .get_or_init(|| WotsCKeys::generate(n))
        .signers(NAMESPACE)
}

fn post_quantum<S, L>(case: PostQuantumCase, signers: impl FnOnce(u32) -> L)
where
    S: SimplexScheme<sha256::Digest> + CertificateScheme<Name = PublicKey>,
    S::Certificate: Read<Cfg = usize>,
    L: Deref<Target = [S]>,
{
    match case {
        PostQuantumCase::Vote(data) => roundtrip_bounded_vote::<S>(&data),
        PostQuantumCase::Certificate { participants, data } => {
            roundtrip_bounded_certificate::<S>(&data, participant_cfg(participants))
        }
        PostQuantumCase::Artifact { participants, data } => {
            raw_artifact::<S>(&data, participant_cfg(participants))
        }
        PostQuantumCase::Activity { participants, data } => {
            raw_activity::<S>(&data, participant_cfg(participants))
        }
        PostQuantumCase::Structured {
            kind,
            participants,
            signer,
            proposal,
        } => {
            let signers = signers(structured_participants(participants));
            structured(&signers, kind, signer, proposal);
        }
        PostQuantumCase::Edited {
            message,
            envelope,
            participants,
            signer,
            window,
            proposal,
            edits,
        } => {
            let signers = signers(structured_participants(participants));
            let Some((decoder, mut bytes)) =
                edited_encoding(&signers, message, envelope, signer, proposal)
            else {
                return;
            };
            for (offset, value) in edits.into_iter().take(MAX_EDITS) {
                let index = ((usize::from(window) << 16) | usize::from(offset)) % bytes.len();
                bytes[index] ^= value;
            }
            match decoder {
                Decoder::Vote => roundtrip_bounded_vote::<S>(&bytes),
                Decoder::Certificate => roundtrip_bounded_certificate::<S>(&bytes, signers.len()),
                Decoder::Artifact => raw_artifact::<S>(&bytes, signers.len()),
                Decoder::Activity => raw_activity::<S>(&bytes, signers.len()),
            }
        }
    }
}

/// Checks `Artifact` bytes with [`assert_tagged_decode`] and decodes the deferred signatures of
/// a decoded vote or certificate.
fn raw_artifact<S>(data: &[u8], participants: usize)
where
    S: SimplexScheme<sha256::Digest>,
    S::Certificate: Read<Cfg = usize>,
{
    let Some(artifact) =
        assert_tagged_decode::<Artifact<S, sha256::Digest>>(data, &participants, ARTIFACT_TAGS)
    else {
        return;
    };
    // `Artifact` has no `Hash`: hash each vote and certificate to decode its deferred
    // signatures, as verification would.
    match &artifact {
        Artifact::Notarize(notarize) => assert_hash(notarize),
        Artifact::Notarization(notarization) => assert_hash(notarization),
        Artifact::Certification(..) => {}
        Artifact::Nullify(nullify) => assert_hash(nullify),
        Artifact::Nullification(nullification) => assert_hash(nullification),
        Artifact::Finalize(finalize) => assert_hash(finalize),
        Artifact::Finalization(finalization) => assert_hash(finalization),
    }
}

/// Checks `Activity` bytes with [`assert_tagged_decode`] and decodes the deferred signatures of
/// a decoded activity.
fn raw_activity<S>(data: &[u8], participants: usize)
where
    S: SimplexScheme<sha256::Digest>,
    S::Certificate: Read<Cfg = usize>,
{
    if let Some(activity) =
        assert_tagged_decode::<Activity<S, sha256::Digest>>(data, &participants, ACTIVITY_TAGS)
    {
        // Hashing decodes every deferred signature, as verification would.
        assert_hash(&activity);
    }
}

/// Signs `message` with the committee and encodes it in `envelope`; a conflict proof is always
/// encoded as an `Activity`. Returns the decoder for the encoding, after checking that the
/// encoding decodes on the same setup to the signed message.
fn edited_encoding<S>(
    schemes: &[S],
    message: EditedMessage,
    envelope: Envelope,
    signer: u8,
    proposal: Proposal<sha256::Digest>,
) -> Option<(Decoder, Vec<u8>)>
where
    S: SimplexScheme<sha256::Digest>,
    S::Certificate: Read<Cfg = usize>,
{
    type D = sha256::Digest;
    let signer = &schemes[signer as usize % schemes.len()];
    let activity: Activity<S, D> = match message {
        EditedMessage::Notarize => Activity::Notarize(Notarize::sign(signer, proposal)?),
        EditedMessage::Nullify => {
            Activity::Nullify(Nullify::sign::<sha256::Digest>(signer, proposal.round)?)
        }
        EditedMessage::Finalize => Activity::Finalize(Finalize::sign(signer, proposal)?),
        EditedMessage::Notarization => {
            let votes = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()?;
            Activity::Notarization(
                Notarization::from_notarizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .ok()?,
            )
        }
        EditedMessage::Nullification => {
            let votes = schemes
                .iter()
                .map(|scheme| Nullify::sign::<sha256::Digest>(scheme, proposal.round))
                .collect::<Option<Vec<_>>>()?;
            Activity::Nullification(
                Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .ok()?,
            )
        }
        EditedMessage::Finalization => {
            let votes = schemes
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal.clone()))
                .collect::<Option<Vec<_>>>()?;
            Activity::Finalization(
                Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .ok()?,
            )
        }
        EditedMessage::ConflictingNotarize => {
            let vote_1 = Notarize::sign(signer, proposal.clone())?;
            let vote_2 = Notarize::sign(signer, conflicting_proposal(proposal))?;
            Activity::ConflictingNotarize(ConflictingNotarize::new(vote_1, vote_2))
        }
        EditedMessage::ConflictingFinalize => {
            let vote_1 = Finalize::sign(signer, proposal.clone())?;
            let vote_2 = Finalize::sign(signer, conflicting_proposal(proposal))?;
            Activity::ConflictingFinalize(ConflictingFinalize::new(vote_1, vote_2))
        }
        EditedMessage::NullifyFinalize => {
            let nullify = Nullify::sign::<sha256::Digest>(signer, proposal.round)?;
            let finalize = Finalize::sign(signer, proposal)?;
            Activity::NullifyFinalize(NullifyFinalize::new(nullify, finalize))
        }
    };
    let signed = activity.clone();
    let (decoder, encoded) = match (envelope, activity) {
        (Envelope::Bare, Activity::Notarize(vote)) => {
            (Decoder::Vote, Vote::<S, D>::Notarize(vote).encode())
        }
        (Envelope::Bare, Activity::Nullify(vote)) => {
            (Decoder::Vote, Vote::<S, D>::Nullify(vote).encode())
        }
        (Envelope::Bare, Activity::Finalize(vote)) => {
            (Decoder::Vote, Vote::<S, D>::Finalize(vote).encode())
        }
        (Envelope::Bare, Activity::Notarization(certificate)) => (
            Decoder::Certificate,
            Certificate::<S, D>::Notarization(certificate).encode(),
        ),
        (Envelope::Bare, Activity::Nullification(certificate)) => (
            Decoder::Certificate,
            Certificate::<S, D>::Nullification(certificate).encode(),
        ),
        (Envelope::Bare, Activity::Finalization(certificate)) => (
            Decoder::Certificate,
            Certificate::<S, D>::Finalization(certificate).encode(),
        ),
        (Envelope::Artifact, Activity::Notarize(vote)) => {
            (Decoder::Artifact, Artifact::<S, D>::Notarize(vote).encode())
        }
        (Envelope::Artifact, Activity::Nullify(vote)) => {
            (Decoder::Artifact, Artifact::<S, D>::Nullify(vote).encode())
        }
        (Envelope::Artifact, Activity::Finalize(vote)) => {
            (Decoder::Artifact, Artifact::<S, D>::Finalize(vote).encode())
        }
        (Envelope::Artifact, Activity::Notarization(certificate)) => (
            Decoder::Artifact,
            Artifact::<S, D>::Notarization(certificate).encode(),
        ),
        (Envelope::Artifact, Activity::Nullification(certificate)) => (
            Decoder::Artifact,
            Artifact::<S, D>::Nullification(certificate).encode(),
        ),
        (Envelope::Artifact, Activity::Finalization(certificate)) => (
            Decoder::Artifact,
            Artifact::<S, D>::Finalization(certificate).encode(),
        ),
        (_, activity) => (Decoder::Activity, activity.encode()),
    };
    assert_honest_decode(decoder, &encoded, schemes.len(), &signed);
    Some((decoder, encoded.to_vec()))
}

/// Decodes an honest encoding and checks that it encodes back to the same bytes.
fn decode_honest<T: Read + Encode>(encoded: &[u8], cfg: &T::Cfg) -> T {
    let value = T::decode_cfg(Copying(encoded), cfg).expect("honest encoding decodes");
    assert_eq!(
        value.encode().as_ref(),
        encoded,
        "honest encoding round-trips"
    );
    value
}

/// The honest encoding decodes and round-trips on the same setup, and decodes to the signed
/// message. Equality decodes the deferred signatures, so a decoder that refuses honest
/// signatures fails here instead of leaving the edited checks with nothing to accept.
fn assert_honest_decode<S>(
    decoder: Decoder,
    encoded: &[u8],
    participants: usize,
    signed: &Activity<S, sha256::Digest>,
) where
    S: SimplexScheme<sha256::Digest>,
    S::Certificate: Read<Cfg = usize>,
{
    type D = sha256::Digest;
    let decoded = match decoder {
        Decoder::Vote => match decode_honest::<Vote<S, D>>(encoded, &()) {
            Vote::Notarize(vote) => Activity::Notarize(vote),
            Vote::Nullify(vote) => Activity::Nullify(vote),
            Vote::Finalize(vote) => Activity::Finalize(vote),
        },
        Decoder::Certificate => match decode_honest::<Certificate<S, D>>(encoded, &participants) {
            Certificate::Notarization(certificate) => Activity::Notarization(certificate),
            Certificate::Nullification(certificate) => Activity::Nullification(certificate),
            Certificate::Finalization(certificate) => Activity::Finalization(certificate),
        },
        Decoder::Artifact => match decode_honest::<Artifact<S, D>>(encoded, &participants) {
            Artifact::Notarize(vote) => Activity::Notarize(vote),
            Artifact::Notarization(certificate) => Activity::Notarization(certificate),
            Artifact::Nullify(vote) => Activity::Nullify(vote),
            Artifact::Nullification(certificate) => Activity::Nullification(certificate),
            Artifact::Finalize(vote) => Activity::Finalize(vote),
            Artifact::Finalization(certificate) => Activity::Finalization(certificate),
            Artifact::Certification(..) => unreachable!("no certification is built"),
        },
        Decoder::Activity => decode_honest::<Activity<S, D>>(encoded, &participants),
    };
    assert_eq!(
        &decoded, signed,
        "honest encoding decodes to another message"
    );
}

fn post_quantum_case(scheme: PostQuantumScheme, case: PostQuantumCase) {
    match scheme {
        PostQuantumScheme::MlDsa => post_quantum::<MlDsaScheme, _>(case, |n| {
            ML_DSA_SIGNERS.get(n, ml_dsa::fixture::<MlDsa44, _>)
        }),
        PostQuantumScheme::FnDsa => post_quantum::<FnDsaScheme, _>(case, |n| {
            FN_DSA_SIGNERS.get(n, fn_dsa::fixture::<FnDsa512, _>)
        }),
        PostQuantumScheme::SlhDsa => post_quantum::<SlhDsaScheme, _>(case, |n| {
            SLH_DSA_SIGNERS.get(n, slh_dsa::fixture::<SlhDsaBlake3_128f, _>)
        }),
        PostQuantumScheme::Faest => post_quantum::<FaestScheme, _>(case, |n| {
            FAEST_SIGNERS.get(n, faest::fixture::<FaestEm128f, _>)
        }),
        PostQuantumScheme::WotsC => post_quantum::<WotsCScheme, _>(case, wots_c_signers),
    }
}

fn fuzz(input: FuzzInput) {
    match input {
        FuzzInput::Ed25519Vote(data) => roundtrip_vote::<Ed25519Scheme>(&data),
        FuzzInput::Ed25519Certificate { participants, data } => {
            roundtrip_certificate::<Ed25519Scheme>(&data, &participant_cfg(participants))
        }

        FuzzInput::MultisigMinPkVote(data) => roundtrip_vote::<Bls12381MultisigMinPk>(&data),
        FuzzInput::MultisigMinPkCertificate { participants, data } => {
            roundtrip_certificate::<Bls12381MultisigMinPk>(&data, &participant_cfg(participants))
        }

        FuzzInput::MultisigMinSigVote(data) => roundtrip_vote::<Bls12381MultisigMinSig>(&data),
        FuzzInput::MultisigMinSigCertificate { participants, data } => {
            roundtrip_certificate::<Bls12381MultisigMinSig>(&data, &participant_cfg(participants))
        }

        FuzzInput::ThresholdMinPkVote(data) => roundtrip_vote::<ThresholdSchemeMinPk>(&data),
        FuzzInput::ThresholdMinPkCertificate(data) => {
            roundtrip_certificate::<ThresholdSchemeMinPk>(&data, &())
        }

        FuzzInput::ThresholdMinSigVote(data) => roundtrip_vote::<ThresholdSchemeMinSig>(&data),
        FuzzInput::ThresholdMinSigCertificate(data) => {
            roundtrip_certificate::<ThresholdSchemeMinSig>(&data, &())
        }

        FuzzInput::Secp256r1Vote(data) => roundtrip_vote::<Secp256r1Scheme>(&data),
        FuzzInput::Secp256r1Certificate { participants, data } => {
            roundtrip_certificate::<Secp256r1Scheme>(&data, &participant_cfg(participants))
        }

        #[cfg(feature = "mocks")]
        FuzzInput::CertificateMockVote(data) => roundtrip_vote::<CertificateMockScheme>(&data),
        #[cfg(feature = "mocks")]
        FuzzInput::CertificateMockCertificate(data) => {
            roundtrip_certificate::<CertificateMockScheme>(&data, &())
        }

        FuzzInput::Structured {
            scheme,
            kind,
            seed,
            participants,
            signer,
            proposal,
        } => structured_case(scheme, kind, seed, participants, signer, proposal),

        FuzzInput::Arbitrary {
            kind,
            participants,
            data,
        } => arbitrary_case(kind, participants, data),
        FuzzInput::CoreTypes {
            epoch,
            height,
            view,
            delta,
            range_span,
            epoch_length,
        } => consensus_types(epoch, height, view, delta, range_span, epoch_length),
        FuzzInput::CommitmentSurface {
            seed,
            data,
            minimum_shards,
            extra_shards,
        } => commitment_surface(seed, &data, minimum_shards, extra_shards),
        FuzzInput::PostQuantum { scheme, case } => post_quantum_case(scheme, case),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
