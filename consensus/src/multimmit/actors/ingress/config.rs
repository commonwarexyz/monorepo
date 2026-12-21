//! Ingress actor configuration and buffering bounds.

use crate::{
    multimmit::{
        config::Profile,
        scheme::Scheme,
        types::{CodecConfig, EncodedBounds},
    },
    types::Epoch,
};
use commonware_cryptography::Digest;
use commonware_utils::{Array, Faults as _, N5f1, ordered::Set};
use std::{num::NonZeroUsize, sync::Arc};

/// Smallest byte bound of one lane.
///
/// Sets the lane size in small committees, where a maximum-size group is a few kilobytes.
const MIN_LANE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum-size groups one peer share must hold.
///
/// A proposal and its parent certificate form one whole group, and a correct peer's next group
/// can arrive before the voter has drained the first.
const PEER_SHARE_GROUPS: usize = 2;

/// Ingress buffering bounds.
///
/// Ingress enforces these ceilings before any reliable mailbox. A group that would exceed one is
/// dropped and counted by cause, so the buffered backlog stays bounded.
#[derive(Copy, Clone, Debug)]
pub(crate) struct IngressLimits {
    /// Target artifacts forwarded in one data-plane observation cohort.
    ///
    /// Consensus and certificate cohorts also observe `view_cohort_items`. A
    /// parent and proposal may exceed that target by one, within this bound.
    pub(crate) cohort_items: NonZeroUsize,
    /// Target artifacts forwarded in one consensus or certificate plane cohort.
    ///
    /// The voter merges queued view-critical cohorts only up to this bound.
    pub(crate) view_cohort_items: NonZeroUsize,
    /// Maximum artifacts buffered per ingress lane.
    pub(crate) lane_items: NonZeroUsize,
    /// Maximum encoded artifact bytes buffered per ingress lane.
    pub(crate) lane_bytes: NonZeroUsize,
}

impl IngressLimits {
    /// Target for batching view-critical messages independently of bulk traffic.
    pub(crate) const VIEW_COHORT_ITEMS: NonZeroUsize = NonZeroUsize::new(32).unwrap();

    /// Small bounds that tests start from and override field by field.
    #[cfg(test)]
    pub(crate) const TEST: Self = Self {
        cohort_items: NonZeroUsize::new(8).unwrap(),
        view_cohort_items: NonZeroUsize::new(4).unwrap(),
        lane_items: NonZeroUsize::new(16).unwrap(),
        lane_bytes: NonZeroUsize::new(64 * 1024).unwrap(),
    };

    /// Derives the bounds from the profile's committee, codec shape, and resource ceilings.
    pub(crate) fn from_profile<S: Scheme, D: Digest>(profile: &Profile<D>) -> Self {
        let resources = profile.resources();
        let batch = NonZeroUsize::new(resources.max_verification_batch())
            .expect("maximum verification batch must be non-zero");
        let codec = profile.codec();
        let fault_domains = (N5f1::max_faults(codec.participants()) + 1) as usize;
        let max_ingress_group_bytes = codec
            .encoded_bounds::<S, D>()
            .expect("profile must have validated its encoded protocol bounds")
            .max_ingress_group_bytes();
        Self {
            cohort_items: batch,
            // The last group can contain both a parent V-QC and its proposal.
            // Leave room for the second artifact inside the machine's hard limit.
            view_cohort_items: Self::VIEW_COHORT_ITEMS.min(
                NonZeroUsize::new(batch.get() - 1)
                    .expect("a verification batch must fit a parent and proposal"),
            ),
            lane_items: NonZeroUsize::new(resources.max_cached_artifacts())
                .expect("maximum cached artifacts must be non-zero"),
            // Each fault domain's share must hold `PEER_SHARE_GROUPS` maximum-size groups, as
            // `peer_share` explains.
            lane_bytes: NonZeroUsize::new(
                max_ingress_group_bytes
                    .saturating_mul(PEER_SHARE_GROUPS)
                    .saturating_mul(fault_domains)
                    .max(MIN_LANE_BYTES),
            )
            .expect("lane byte floor must be non-zero"),
        }
    }

    /// Returns one peer's item and byte share of a lane in a committee of `participants`.
    ///
    /// Splitting a lane across `f + 1` fault domains leaves a whole share for a correct peer no
    /// matter how the faulty ones fill theirs. `lane_bytes` is sized so each share holds
    /// `PEER_SHARE_GROUPS` maximum-size groups.
    pub(crate) fn peer_share(self, participants: usize) -> (usize, usize) {
        let fault_domains = (N5f1::max_faults(participants) + 1) as usize;
        (
            self.lane_items.get() / fault_domains,
            self.lane_bytes.get() / fault_domains,
        )
    }
}

/// Configuration for the ingress actor.
pub(crate) struct Config<P: Array, T, C> {
    /// The engine's immutable epoch. Frames naming another epoch are dropped.
    pub(crate) epoch: Epoch,
    /// The identity-key committee. Ingress drops a data-availability vote whose claimed signer is
    /// not the sending peer, because honest votes are sent only by their signer.
    pub(crate) participants: Arc<Set<P>>,
    /// Execution strategy for data-plane decoding and identification.
    pub(crate) strategy: T,
    /// Execution strategy for consensus- and certificate-plane decoding and identification.
    pub(crate) critical_strategy: C,
    /// Bounded decode configuration for the epoch.
    pub(crate) codec: CodecConfig,
    /// Encoded frame bounds for each plane, derived from `codec`.
    pub(crate) bounds: EncodedBounds,
    /// Hard ingress buffering bounds.
    pub(crate) limits: IngressLimits,
    /// Control mailbox capacity.
    pub(crate) mailbox_size: NonZeroUsize,
    /// Maximum observation cohorts awaiting voter consumption.
    ///
    /// Ready ingress completions are grouped into bounded cohorts and forwarded as soon as credit
    /// is free. While every credit is in flight, traffic accumulates in the fair lanes. The voter
    /// merges queued bulk cohorts up to one verification batch while keeping critical cohorts
    /// intact, so credits beyond one batch only move artifacts out of the fair lanes into a queue
    /// a single machine step cannot consume.
    pub(crate) observation_capacity: NonZeroUsize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            actors::ingress::lanes::{Group, LaneId, Lanes},
            config::{Protocol, Role, Tuning},
            mocks::{Committee, FnDsa},
            types::{Artifact, BlockRef, CertificateId, ChainId, EpochGenesis, PathLimits},
        },
        types::{Height, Participant, View},
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};

    /// Builds an epoch configuration of `participants` producers without generating keys.
    fn protocol(participants: u32, limits: PathLimits) -> Protocol<Sha256Digest> {
        let epoch = Epoch::new(1);
        let tips = (0..participants)
            .map(|chain| {
                BlockRef::new(
                    ChainId::new(chain),
                    Height::zero(),
                    Sha256::hash(&[&chain.to_be_bytes()]),
                )
            })
            .collect();
        let genesis = EpochGenesis::new(
            epoch,
            Sha256::hash(&[b"ingress leader genesis"]),
            CertificateId::new(Sha256::hash(&[b"ingress vqc genesis"])),
            CertificateId::new(Sha256::hash(&[b"ingress lqc genesis"])),
            tips,
        )
        .unwrap();
        Protocol::new(
            b"_COMMONWARE_CONSENSUS_MULTIMMIT_INGRESS_SHAPE_TEST",
            participants as usize,
            (0..participants).map(Participant::new).collect(),
            limits,
            genesis,
        )
        .unwrap()
    }

    fn observer_profile(protocol: Protocol<Sha256Digest>) -> Profile<Sha256Digest> {
        let bounds = protocol
            .codec_config()
            .encoded_bounds::<FnDsa, Sha256Digest>()
            .unwrap();
        Profile::new::<FnDsa>(
            protocol,
            Role::Observer,
            Tuning {
                max_artifact_bytes: NonZeroUsize::new(bounds.max_artifact_bytes()),
                ..Tuning::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn an_indivisible_proposal_fits_the_machine_batch_limit() {
        let committee = Committee::<FnDsa>::builder(21, 2).build();
        let profile = observer_profile(committee.config.clone());
        let limits = IngressLimits::from_profile::<FnDsa, _>(&profile);
        let batch = profile.resources().max_verification_batch();
        let mut lanes = Lanes::new(2, 2, limits);
        let peer = committee.identities[0].clone();
        let arrival = std::time::SystemTime::UNIX_EPOCH;
        let identify = |a: Artifact<FnDsa, Sha256Digest>| a.identify::<Sha256>(&mut Vec::new());

        // Leave exactly one place for a two-artifact proposal.
        for view in 1..batch {
            let vote = committee.novote(Participant::new(0), View::new(view as u64));
            let single = Group::one(identify(Artifact::NoVote(vote)), arrival);
            lanes
                .push_group(LaneId::Consensus, peer.clone(), single)
                .unwrap();
        }
        let parent = committee.vqc(View::new(1));
        let block = committee.leader_block_with_parent(View::new(2), &parent);
        let pair = Group::pair(
            [
                identify(Artifact::Vqc(parent)),
                identify(Artifact::LeaderBlock(block)),
            ],
            arrival,
        );
        lanes.push_group(LaneId::Consensus, peer, pair).unwrap();

        assert_eq!(lanes.flush(batch).unwrap().selected.len(), batch - 1);
        assert_eq!(lanes.flush(batch).unwrap().selected.len(), 2);
        assert!(lanes.flush(batch).is_none());
    }

    #[test]
    fn lanes_reserve_two_codec_groups_per_fault_domain() {
        let committee = Committee::<FnDsa>::builder(81, 6)
            .limits(PathLimits::new(25_000, 0))
            .build();
        let required = committee
            .codec()
            .encoded_bounds::<FnDsa, Sha256Digest>()
            .unwrap()
            .max_ingress_group_bytes();

        // Pick a shape whose group stays below the lane floor while four groups exceed it.
        assert!(required > 4 * 1024 * 1024);
        assert!(required < MIN_LANE_BYTES);
        let limits = IngressLimits::from_profile::<FnDsa, _>(&observer_profile(committee.config));

        // Six participants form two fault domains, and each holds two groups.
        assert_eq!(
            limits.lane_bytes.get(),
            required.saturating_mul(4).max(MIN_LANE_BYTES),
        );
        assert_eq!(limits.view_cohort_items, IngressLimits::VIEW_COHORT_ITEMS);
    }

    #[test]
    fn lanes_scale_large_codec_groups_by_fault_domains() {
        let committee = Committee::<FnDsa>::builder(82, 6)
            .limits(PathLimits::new(60_000, 0))
            .build();
        let required = committee
            .codec()
            .encoded_bounds::<FnDsa, Sha256Digest>()
            .unwrap()
            .max_ingress_group_bytes();
        let limits = IngressLimits::from_profile::<FnDsa, _>(&observer_profile(committee.config));

        assert!(required > MIN_LANE_BYTES);
        assert_eq!(limits.lane_bytes.get(), required.saturating_mul(4));
    }

    #[test]
    fn peer_share_holds_two_maximum_groups_at_every_shape() {
        // The deployed shape first, then the shapes the behavioural tests run at.
        for (participants, pipeline_depth, extension_bound) in [
            (50u32, 32u32, 16u32),
            (11, 3, 2),
            (7, 2, 1),
            (6, 2, 1),
            (1, 1, 0),
        ] {
            let protocol = protocol(
                participants,
                PathLimits::new(pipeline_depth, extension_bound),
            );
            let group = protocol
                .codec_config()
                .encoded_bounds::<FnDsa, Sha256Digest>()
                .unwrap()
                .max_ingress_group_bytes();
            let limits = IngressLimits::from_profile::<FnDsa, _>(&observer_profile(protocol));
            let (peer_items, peer_bytes) = limits.peer_share(participants as usize);

            assert!(
                peer_bytes >= group.saturating_mul(PEER_SHARE_GROUPS),
                "a correct peer's share must hold two maximum groups \
                 (participants={participants}, d={pipeline_depth}, e={extension_bound}): \
                 {peer_bytes} against {group}"
            );
            assert!(
                peer_items >= PEER_SHARE_GROUPS,
                "a correct peer's share must hold two artifacts \
                 (participants={participants})"
            );
            assert!(limits.lane_bytes.get() >= peer_bytes);
        }
    }
}
