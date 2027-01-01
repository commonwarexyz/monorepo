//! Encoded-size maxima of bounded protocol objects under one [`CodecConfig`].
//!
//! Each protocol object states its largest encoding beside its `Write` impl as `max_encode_size`.
//! This module holds the varint arithmetic those bounds share and composes them into
//! [`EncodedBounds`], the artifact, ingress-group, and network-frame ceilings enforced before
//! decoding. All arithmetic is checked, and `None` means the epoch's shape does not fit the wire
//! format on this target.

use super::{
    CodecConfig, DaCertificate, DaVote, Lqc, NoVote, Nullification, Nullify, SignedLeaderBlock,
    SignedTransactionBlock, TipRecord, Vote, Vqc,
};
use crate::multimmit::scheme::{BundleOf, Scheme};
use commonware_codec::{
    Buf, EncodeSize as _, Error as CodecError, FixedSize as _, Read, varint::UInt,
};
use commonware_cryptography::{
    Digest,
    certificate::{Bundler, Verifier},
};
use std::num::NonZeroUsize;

/// Largest encoding of a `u64` varint.
pub(super) const MAX_U64_VARINT_SIZE: usize = 10;

/// Values at or above each boundary need one more varint byte than values below it.
pub(super) const VARINT_BOUNDARIES: [usize; 4] = [1 << 7, 1 << 14, 1 << 21, 1 << 28];

/// Encoded maxima derived from an immutable epoch codec configuration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct EncodedBounds {
    max_artifact_bytes: usize,
    max_ingress_group_bytes: usize,
    max_data_frame_bytes: usize,
    max_consensus_frame_bytes: usize,
    max_certificate_frame_bytes: usize,
}

impl EncodedBounds {
    pub(crate) const fn max_artifact_bytes(self) -> usize {
        self.max_artifact_bytes
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn max_ingress_group_bytes(self) -> usize {
        self.max_ingress_group_bytes
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn max_data_frame_bytes(self) -> usize {
        self.max_data_frame_bytes
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn max_consensus_frame_bytes(self) -> usize {
        self.max_consensus_frame_bytes
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn max_certificate_frame_bytes(self) -> usize {
        self.max_certificate_frame_bytes
    }
}

impl CodecConfig {
    /// Returns the largest canonical artifact this configuration can encode, or `None` when the
    /// committee's bounds do not fit the wire format.
    ///
    /// A deployment's artifact byte limit must cover this value. A V-QC whose votes all deviate
    /// carries every voter's positions and extensions for every chain, so the value grows with
    /// participants, chains, pipeline depth, and extension bound together.
    pub fn max_artifact_bytes<S: Scheme, D: Digest>(self) -> Option<NonZeroUsize> {
        NonZeroUsize::new(self.encoded_bounds::<S, D>()?.max_artifact_bytes())
    }

    /// Returns the largest frame on the data, consensus, or certificate plane, or `None` if the
    /// encoded bound overflows.
    ///
    /// The bound includes the envelope and the parent certificate a proposal may carry.
    pub fn max_frame_bytes<S: Scheme, D: Digest>(self) -> Option<NonZeroUsize> {
        let bounds = self.encoded_bounds::<S, D>()?;
        NonZeroUsize::new(
            bounds
                .max_data_frame_bytes
                .max(bounds.max_consensus_frame_bytes)
                .max(bounds.max_certificate_frame_bytes),
        )
    }

    /// Returns the largest Marshal proof response, or `None` if the encoded bound overflows.
    ///
    /// The response holds an L-QC and its tip record. The bound excludes resolver framing.
    pub fn max_proof_bytes<S: Scheme, D: Digest>(self) -> Option<NonZeroUsize> {
        let proof = Lqc::<S, D>::max_encode_size(self)?;
        NonZeroUsize::new(proof.checked_add(TipRecord::<D>::max_encode_size(self)?)?)
    }

    /// Computes encoded upper bounds for this epoch's bounded protocol objects.
    pub(crate) fn encoded_bounds<S: Scheme, D: Digest>(self) -> Option<EncodedBounds> {
        let sizes = ProtocolSizes::new::<S, D>(self)?;
        let envelope = checked_sum(&[1, MAX_U64_VARINT_SIZE])?;

        let max_artifact_bytes = sizes.max_artifact();
        let proposal_group = checked_sum(&[sizes.vqc, sizes.signed_leader])?;
        let max_ingress_group_bytes = max_artifact_bytes.max(proposal_group);
        let max_data_frame_bytes = checked_sum(&[
            envelope,
            1,
            sizes
                .signed_transaction
                .max(sizes.da_vote)
                .max(sizes.da_certificate),
        ])?;
        let proposal = checked_sum(&[1, proposal_group])?;
        let max_consensus_frame_bytes = checked_sum(&[
            envelope,
            1,
            proposal
                .max(sizes.vote)
                .max(sizes.no_vote)
                .max(sizes.nullify),
        ])?;
        let max_certificate_frame_bytes = checked_sum(&[
            envelope,
            1,
            sizes.nullification.max(sizes.vqc).max(sizes.lqc),
        ])?;

        Some(EncodedBounds {
            max_artifact_bytes,
            max_ingress_group_bytes,
            max_data_frame_bytes,
            max_consensus_frame_bytes,
            max_certificate_frame_bytes,
        })
    }
}

/// The largest encoding of every artifact a network plane carries.
struct ProtocolSizes {
    signed_transaction: usize,
    da_vote: usize,
    da_certificate: usize,
    signed_leader: usize,
    vote: usize,
    no_vote: usize,
    nullify: usize,
    nullification: usize,
    vqc: usize,
    lqc: usize,
}

impl ProtocolSizes {
    fn new<S: Scheme, D: Digest>(codec: CodecConfig) -> Option<Self> {
        Some(Self {
            signed_transaction: SignedTransactionBlock::<S, D>::max_encode_size(codec)?,
            da_vote: DaVote::<S, D>::max_encode_size(codec)?,
            da_certificate: DaCertificate::<S, D>::max_encode_size(codec)?,
            signed_leader: SignedLeaderBlock::<S, D>::max_encode_size(codec)?,
            vote: Vote::<S, D>::max_encode_size(codec)?,
            no_vote: NoVote::<S>::max_encode_size(codec)?,
            nullify: Nullify::<S>::max_encode_size(codec)?,
            nullification: Nullification::<S>::max_encode_size(codec)?,
            vqc: Vqc::<S, D>::max_encode_size(codec)?,
            lqc: Lqc::<S, D>::max_encode_size(codec)?,
        })
    }

    fn max_artifact(&self) -> usize {
        [
            self.signed_transaction,
            self.da_vote,
            self.da_certificate,
            self.signed_leader,
            self.vote,
            self.no_vote,
            self.nullify,
            self.nullification,
            self.vqc,
            self.lqc,
        ]
        .into_iter()
        .max()
        .expect("artifact set must be non-empty")
    }
}

/// Largest encoding of a suite's data-availability certificate under `codec`.
pub(super) fn max_da_certificate_size<S: Scheme>(codec: CodecConfig) -> Option<usize> {
    let participants = u32::try_from(codec.participants()).ok()?;
    Some(<S::Da as Verifier>::max_certificate_size(participants))
}

/// Largest encoding of a suite's nullification certificate under `codec`.
pub(super) fn max_nullification_size<S: Scheme>(codec: CodecConfig) -> Option<usize> {
    let participants = u32::try_from(codec.participants()).ok()?;
    Some(<S::Nullify as Verifier>::max_certificate_size(participants))
}

/// Largest encoding of a suite's bundle over `terms` transcript terms.
pub(super) fn max_bundle_size<S: Scheme>(terms: usize) -> Option<usize> {
    Some(<S::Ordinary as Bundler>::max_bundle_size(
        u32::try_from(terms).ok()?,
    ))
}

/// Decodes a suite's bundle over `terms` transcript terms.
pub(super) fn read_bundle<S: Scheme>(
    reader: &mut impl Buf,
    terms: usize,
) -> Result<BundleOf<S>, CodecError> {
    let terms = u32::try_from(terms).map_err(|_| CodecError::Invalid("Bundle", "terms"))?;
    BundleOf::<S>::read_cfg(
        reader,
        &<S::Ordinary as Bundler>::bundle_codec_config(terms),
    )
}

/// Returns the sum of `values`.
pub(super) fn checked_sum(values: &[usize]) -> Option<usize> {
    values
        .iter()
        .try_fold(0usize, |sum, value| sum.checked_add(*value))
}

/// Returns `left * right`.
pub(super) const fn checked_product(left: usize, right: usize) -> Option<usize> {
    left.checked_mul(right)
}

/// Returns the encoded size of a length or index `value`.
///
/// The wire format caps lengths and indices at `u32`, so a larger `value` returns `None`.
pub(super) fn encoded_len(value: usize) -> Option<usize> {
    let value = u32::try_from(value).ok()?;
    Some(UInt(value).encode_size())
}

/// Returns the encoded size of `count` items of `item_size` bytes behind a length prefix.
pub(super) fn encoded_vec(count: usize, item_size: usize) -> Option<usize> {
    checked_sum(&[encoded_len(count)?, checked_product(count, item_size)?])
}

/// Returns the encoded size of the largest index below `count`.
pub(super) fn max_index_width(count: usize) -> Option<usize> {
    encoded_len(count - 1)
}

/// Returns the encoded size of a signer bitmap over `participants`.
pub(super) fn signers_size(participants: usize) -> Option<usize> {
    // `Signers` wraps `BitMap<1>`. The bitmap prefixes its bit count with a fixed-width `u64`.
    checked_sum(&[u64::SIZE, participants.div_ceil(8)])
}

/// Returns the total encoded size of every index below `count`.
pub(super) fn encoded_index_sum(count: usize) -> Option<usize> {
    let count = u64::try_from(count).ok()?;
    let ends = VARINT_BOUNDARIES
        .map(|boundary| boundary as u64)
        .into_iter()
        .chain([u64::from(u32::MAX) + 1]);
    let mut start = 0u64;
    let mut total = 0usize;
    for (width, end) in (1..).zip(ends) {
        let indices = usize::try_from(count.min(end).saturating_sub(start)).ok()?;
        total = checked_sum(&[total, checked_product(indices, width)?])?;
        if count <= end {
            return Some(total);
        }
        start = end;
    }
    None
}

/// Returns the total encoded size of the `count` largest indices below `participants`.
pub(super) fn largest_index_width_sum(participants: usize, count: usize) -> Option<usize> {
    let first = participants.checked_sub(count)?;
    encoded_index_sum(participants)?.checked_sub(encoded_index_sum(first)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            mocks::{FnDsa, MlDsa, keys},
            types::{
                Anchor, Ballot, CertificateId, ChainId, ChainProposal, ConflictingVote,
                DaCertificate, DigestedLeader, Extension, LeaderBlock, Lqc, PathLimits, Position,
                Tally, TransactionBlockHeader, VoteBody, Vqc,
            },
        },
        types::{Epoch, Height, Participant, Round, View},
    };
    use commonware_codec::Encode;
    use commonware_cryptography::{
        Hasher, Sha256, certificate::Signers, sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024, Variant};

    /// Checks that the encoded bounds cover the largest L-QC and V-QC each committee shape can
    /// construct.
    fn assert_constructed_certificate_maxima<V: Variant>() {
        for (participants, chains, depth, bound) in [
            (1, 1, 1, 0),
            (6, 6, 2, 0),
            (6, 6, 2, 2),
            (6, 129, 129, 1),
            (129, 1, 1, 1),
        ] {
            // Build a leader whose every chain carries a certificate anchor and a full pipeline.
            let config =
                CodecConfig::new(participants, chains, PathLimits::new(depth, bound)).unwrap();
            let round = Round::new(Epoch::new(u64::MAX), View::new(u64::MAX));
            let digest = Sha256::hash(&[b"maximal certificate"]);
            let proposals = (0..chains)
                .map(|chain| {
                    let chain = ChainId::new(chain as u32);
                    let header = TransactionBlockHeader::new(
                        round.epoch(),
                        chain,
                        Height::new(u64::MAX - u64::from(depth) - u64::from(bound)),
                        digest,
                        digest,
                    )
                    .unwrap();
                    let anchor = Anchor::Certificate(DaCertificate::<FnDsa<V>, _>::new(
                        header,
                        keys::certificate(0, participants),
                    ));
                    ChainProposal::new(
                        chain,
                        anchor,
                        vec![digest; depth as usize],
                        config.pipeline_depth(),
                    )
                    .unwrap()
                })
                .collect();
            let leader = LeaderBlock::<FnDsa<V>, _>::new(
                round,
                CertificateId::new(digest),
                digest,
                proposals,
                config,
            )
            .unwrap();

            // Tally votes back off one position on every chain and carry full extensions.
            let extensions = |signer: usize| {
                (0..chains)
                    .map(|chain| {
                        Extension::new(
                            vec![
                                Sha256::hash(&[&signer.to_be_bytes(), &chain.to_be_bytes()]);
                                bound as usize
                            ],
                            bound as usize,
                        )
                        .unwrap()
                    })
                    .collect::<Vec<_>>()
            };
            let tally = |count: usize| {
                Tally::from_votes(
                    DigestedLeader::new::<Sha256>(&leader),
                    (participants - count..participants).map(|signer| {
                        (
                            Participant::from_usize(signer),
                            VoteBody::for_leader(
                                DigestedLeader::new::<Sha256>(&leader),
                                vec![Position::new(depth - 1); chains],
                                extensions(signer),
                                config,
                            )
                            .unwrap(),
                        )
                    }),
                    config,
                )
                .unwrap()
            };

            // A full-quorum L-QC fits its bound.
            let lqc = Lqc::new(
                leader.clone(),
                tally(config.view_quorum()),
                keys::bundle(0, config.view_quorum()),
                config,
            )
            .unwrap();
            let sizes = ProtocolSizes::new::<FnDsa<V>, Sha256Digest>(config).unwrap();
            assert!(
                lqc.encode().len() <= sizes.lqc,
                "L-QC must fit its bound for participants={participants} chains={chains} depth={depth} bound={bound}"
            );

            // The largest V-QC over every tally size, with the remaining signers conflicting, fits
            // its bound.
            let largest_vqc = (config.designation_quorum()..=participants)
                .map(|count| {
                    let conflicting = (0..participants - count)
                        .map(|signer| {
                            let ballot = Ballot::new(
                                digest,
                                vec![Position::new(depth); chains],
                                extensions(signer),
                                config,
                            )
                            .unwrap();
                            ConflictingVote::new(Participant::from_usize(signer), ballot, config)
                                .unwrap()
                        })
                        .collect();
                    Vqc::new(
                        leader.clone(),
                        tally(count),
                        Signers::new(u32::try_from(participants).unwrap(), []).unwrap(),
                        conflicting,
                        keys::bundle(0, participants),
                        config,
                    )
                    .unwrap()
                    .encode()
                    .len()
                })
                .max()
                .unwrap();
            assert!(
                largest_vqc <= sizes.vqc,
                "V-QC must fit its bound for participants={participants} chains={chains} depth={depth} bound={bound}"
            );
        }
    }

    #[test]
    fn encoded_bounds_cover_constructed_dense_certificates() {
        assert_constructed_certificate_maxima::<FnDsa512>();
        assert_constructed_certificate_maxima::<FnDsa1024>();
    }

    /// Committee shapes, and for each the per-artifact maxima and then the encoded bounds.
    type Recorded = [((usize, usize, u32, u32), [usize; 10], [usize; 5]); 7];

    fn assert_recorded<S: Scheme>(recorded: Recorded) {
        for ((participants, chains, depth, bound), artifacts, bounds) in recorded {
            let codec =
                CodecConfig::new(participants, chains, PathLimits::new(depth, bound)).unwrap();
            let sizes = ProtocolSizes::new::<S, Sha256Digest>(codec).unwrap();
            assert_eq!(
                [
                    sizes.signed_transaction,
                    sizes.da_vote,
                    sizes.da_certificate,
                    sizes.signed_leader,
                    sizes.vote,
                    sizes.no_vote,
                    sizes.nullify,
                    sizes.nullification,
                    sizes.vqc,
                    sizes.lqc,
                ],
                artifacts,
                "artifact maxima must match the record for participants={participants} chains={chains} depth={depth} bound={bound}"
            );
            let encoded = codec.encoded_bounds::<S, Sha256Digest>().unwrap();
            assert_eq!(
                [
                    encoded.max_artifact_bytes(),
                    encoded.max_ingress_group_bytes(),
                    encoded.max_data_frame_bytes(),
                    encoded.max_consensus_frame_bytes(),
                    encoded.max_certificate_frame_bytes(),
                ],
                bounds,
                "encoded bounds must match the record for participants={participants} chains={chains} depth={depth} bound={bound}"
            );
        }
    }

    #[test]
    fn encoded_bounds_match_the_wire_format() {
        // Any change here changes which frames an engine admits. That is a wire format change.
        assert_recorded::<FnDsa>([
            (
                (1, 1, 1, 0),
                [752, 752, 765, 1551, 723, 687, 687, 700, 1583, 1573],
                [1583, 3134, 777, 3147, 1595],
            ),
            (
                (4, 2, 2, 1),
                [752, 752, 2763, 6410, 789, 687, 687, 2698, 8816, 8728],
                [8816, 15226, 2775, 15239, 8828],
            ),
            (
                (6, 6, 2, 2),
                [752, 752, 4095, 25718, 1117, 687, 687, 4030, 31606, 30471],
                [31606, 57324, 4107, 57337, 31618],
            ),
            (
                (11, 7, 64, 32),
                [752, 752, 7426, 67084, 7903, 687, 687, 7361, 153090, 137269],
                [153090, 220174, 7438, 220187, 153102],
            ),
            (
                (50, 50, 4, 1),
                [
                    752, 752, 33405, 1677502, 2421, 687, 687, 33340, 1805175, 1782038,
                ],
                [1805175, 3482677, 33417, 3482690, 1805187],
            ),
            (
                (129, 3, 129, 1),
                [
                    753, 753, 86029, 271233, 827, 688, 688, 85964, 373571, 352335,
                ],
                [373571, 644804, 86041, 644817, 373583],
            ),
            (
                (200, 200, 8, 8),
                [
                    754, 754, 133324, 26717026, 52324, 688, 688, 133258, 37398636, 35315417,
                ],
                [37398636, 64115662, 133336, 64115675, 37398648],
            ),
        ]);
        assert_recorded::<FnDsa<FnDsa1024>>([
            (
                (1, 1, 1, 0),
                [1366, 1366, 1379, 2779, 1337, 1301, 1301, 1314, 2811, 2801],
                [2811, 5590, 1391, 5603, 2823],
            ),
            (
                (4, 2, 2, 1),
                [
                    1366, 1366, 5219, 11936, 1403, 1301, 1301, 5154, 16184, 16096,
                ],
                [16184, 28120, 5231, 28133, 16196],
            ),
            (
                (6, 6, 2, 2),
                [
                    1366, 1366, 7779, 48436, 1731, 1301, 1301, 7714, 57394, 55645,
                ],
                [57394, 105830, 7791, 105843, 57406],
            ),
            (
                (11, 7, 64, 32),
                [
                    1366, 1366, 14180, 114976, 8517, 1301, 1301, 14115, 207122, 190073,
                ],
                [207122, 322098, 14192, 322111, 207134],
            ),
            (
                (50, 50, 4, 1),
                [
                    1366, 1366, 64105, 3213116, 3035, 1301, 1301, 64040, 3370875, 3342212,
                ],
                [3370875, 6583991, 64117, 6584004, 3370887],
            ),
            (
                (129, 3, 129, 1),
                [
                    1367, 1367, 165235, 509465, 1441, 1302, 1302, 165170, 690395, 653809,
                ],
                [690395, 1199860, 165247, 1199873, 690407],
            ),
            (
                (200, 200, 8, 8),
                [
                    1368, 1368, 256124, 51277640, 52938, 1302, 1302, 256058, 62081436, 59974271,
                ],
                [62081436, 113359076, 256136, 113359089, 62081448],
            ),
        ]);
        assert_recorded::<MlDsa>([
            (
                (1, 1, 1, 0),
                [3395, 3395, 3408, 6837, 3366, 3330, 3330, 3343, 6869, 6859],
                [6869, 13706, 3420, 13719, 6881],
            ),
            (
                (4, 2, 2, 1),
                [
                    3395, 3395, 13335, 30197, 3432, 3330, 3330, 13270, 40532, 40444,
                ],
                [40532, 70729, 13347, 70742, 40544],
            ),
            (
                (6, 6, 2, 2),
                [
                    3395, 3395, 19953, 123509, 3760, 3330, 3330, 19888, 142612, 138834,
                ],
                [142612, 266121, 19965, 266134, 142624],
            ),
            (
                (11, 7, 64, 32),
                [
                    3395, 3395, 36499, 273238, 10546, 3330, 3330, 36434, 385674, 364567,
                ],
                [385674, 658912, 36511, 658925, 385686],
            ),
            (
                (50, 50, 4, 1),
                [
                    3395, 3395, 165555, 8287645, 5064, 3330, 3330, 165490, 8544825, 8497901,
                ],
                [8544825, 16832470, 165567, 16832483, 8544837],
            ),
            (
                (129, 3, 129, 1),
                [
                    3396, 3396, 426976, 1296717, 3470, 3331, 3331, 426911, 1737359, 1650048,
                ],
                [1737359, 3034076, 426988, 3034089, 1737371],
            ),
            (
                (200, 200, 8, 8),
                [
                    3397, 3397, 661924, 132439669, 54967, 3331, 3331, 661858, 143647236, 141460940,
                ],
                [143647236, 276086905, 661936, 276086918, 143647248],
            ),
        ]);
    }

    #[test]
    fn checked_encoded_bounds_reject_overflow_without_allocating() {
        let codec = CodecConfig::new(
            u32::MAX as usize,
            u32::MAX as usize,
            PathLimits::new(u32::MAX, u32::MAX),
        )
        .unwrap();

        assert_eq!(codec.encoded_bounds::<FnDsa, Sha256Digest>(), None);
        assert_eq!(
            codec.encoded_bounds::<FnDsa<FnDsa1024>, Sha256Digest>(),
            None
        );
        assert_eq!(codec.max_artifact_bytes::<FnDsa, Sha256Digest>(), None);
        assert_eq!(codec.max_frame_bytes::<FnDsa, Sha256Digest>(), None);
        assert_eq!(codec.max_proof_bytes::<FnDsa, Sha256Digest>(), None);
    }

    #[test]
    fn encoded_bounds_include_the_exact_largest_decoded_ingress_group() {
        for (participants, chains, pipeline_depth, extension_bound) in
            [(1, 1, 1, 0), (6, 2, 3, 1), (11, 7, 64, 32)]
        {
            let codec = CodecConfig::new(
                participants,
                chains,
                PathLimits::new(pipeline_depth, extension_bound),
            )
            .unwrap();
            let sizes = ProtocolSizes::new::<FnDsa, Sha256Digest>(codec).unwrap();
            let expected = sizes
                .max_artifact()
                .max(sizes.vqc.checked_add(sizes.signed_leader).unwrap());

            assert_eq!(
                codec
                    .encoded_bounds::<FnDsa, Sha256Digest>()
                    .unwrap()
                    .max_ingress_group_bytes(),
                expected,
            );
        }
    }

    #[test]
    fn index_sums_follow_varint_widths() {
        assert_eq!(encoded_index_sum(0), Some(0));
        assert_eq!(encoded_index_sum(128), Some(128));
        assert_eq!(encoded_index_sum(129), Some(130));
        assert_eq!(largest_index_width_sum(129, 2), Some(3));
        assert_eq!(largest_index_width_sum(1, 2), None);
    }
}
