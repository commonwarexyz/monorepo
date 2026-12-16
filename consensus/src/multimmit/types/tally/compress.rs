//! Building the canonical tally from expanded votes.

use super::{Deviation, ExtensionDeviation, PositionDeviation, Tally};
use crate::multimmit::{
    scheme::Scheme,
    types::{
        ChainId, CodecConfig, DigestedLeader, Error, Extension, LeaderBlock, Position, VoteBody,
    },
};
use commonware_cryptography::{Digest, certificate::Signers};
use commonware_utils::Participant;
use core::{cmp::Ordering, num::NonZeroUsize};
use std::collections::{BTreeMap, BTreeSet};

impl<D: Digest> Tally<D> {
    /// Builds the canonical tally for a collection of complete votes for `leader`.
    pub fn from_votes<S, I>(
        leader: DigestedLeader<'_, S, D>,
        votes: I,
        config: CodecConfig,
    ) -> Result<Self, Error>
    where
        S: Scheme,
        I: IntoIterator<Item = (Participant, VoteBody<D>)>,
    {
        let block = leader.block();
        let mut votes: Vec<_> = votes.into_iter().collect();
        votes.sort_by_key(|(signer, _)| *signer);
        if votes.is_empty() {
            return Err(Error::Quorum);
        }
        if block.proposals().len() != config.chains() {
            return Err(Error::Context);
        }
        if votes.windows(2).any(|pair| pair[0].0 == pair[1].0)
            || votes
                .iter()
                .any(|(signer, _)| usize::from(*signer) >= config.participants())
            || votes.iter().any(|(_, body)| {
                body.positions().len() != config.chains()
                    || body.extensions().len() != config.chains()
            })
        {
            return Err(Error::Participants);
        }
        if votes
            .iter()
            .any(|(_, body)| !body.valid_for(leader) || !body.valid_phase(config))
        {
            return Err(Error::Transcript);
        }

        let reference_extensions = canonical_reference(
            block,
            votes
                .iter()
                .map(|(_, body)| (body.positions(), body.extensions())),
        );
        let extension_paths: Vec<_> = votes
            .iter()
            .flat_map(|(_, body)| body.extensions().iter().zip(&reference_extensions))
            .filter_map(|(extension, reference)| {
                (!extension.is_empty() && extension != reference).then_some(extension)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect();
        let deviations = votes
            .iter()
            .filter_map(|(signer, body)| {
                deviation_for(
                    *signer,
                    body,
                    block,
                    &reference_extensions,
                    &extension_paths,
                )
            })
            .collect();

        let signers = Signers::new(
            config
                .participants()
                .try_into()
                .map_err(|_| Error::Participants)?,
            votes.iter().map(|(signer, _)| *signer),
        )
        .map_err(|_| Error::Participants)?;
        let reports = votes
            .iter()
            .filter_map(|(_, body)| body.reports().cloned())
            .collect();
        Ok(Self {
            reports,
            reference_extensions,
            signers,
            deviations,
            extension_paths,
        })
    }
}

/// Returns how `body` differs from `leader`'s proposal tips and `reference`, or `None` when it
/// is a standard vote.
///
/// Every nonempty extension that differs from the reference must be one of `paths`.
fn deviation_for<S: Scheme, D: Digest>(
    signer: Participant,
    body: &VoteBody<D>,
    leader: &LeaderBlock<S, D>,
    reference: &[Extension<D>],
    paths: &[Extension<D>],
) -> Option<Deviation> {
    let positions = {
        let mut tips = [0u32; crate::multimmit::simd::LANE_WIDTH];
        let chains = leader.proposals().len();
        if chains <= crate::multimmit::simd::LANE_WIDTH {
            for (i, proposal) in leader.proposals().iter().enumerate() {
                tips[i] = proposal.payloads().len() as u32;
            }
            crate::multimmit::simd::differing_position_mask(body.positions(), &tips[..chains])
                .map_or_else(
                    || {
                        body.positions()
                            .iter()
                            .zip(leader.proposals())
                            .enumerate()
                            .filter(|(_, (position, proposal))| {
                                position.get() < proposal.payloads().len() as u32
                            })
                            .map(|(chain, (position, _))| {
                                PositionDeviation::new(ChainId::new(chain as u32), *position)
                            })
                            .collect::<Vec<_>>()
                    },
                    |mut mask| {
                        let mut devs = Vec::with_capacity(mask.count_ones() as usize);
                        while mask != 0 {
                            let chain = mask.trailing_zeros() as usize;
                            mask &= mask - 1;
                            let position = body.positions()[chain];
                            if position.get() < tips[chain] {
                                devs.push(PositionDeviation::new(
                                    ChainId::new(chain as u32),
                                    position,
                                ));
                            }
                        }
                        devs
                    },
                )
        } else {
            body.positions()
                .iter()
                .zip(leader.proposals())
                .enumerate()
                .filter(|(_, (position, proposal))| {
                    position.get() < proposal.payloads().len() as u32
                })
                .map(|(chain, (position, _))| {
                    PositionDeviation::new(ChainId::new(chain as u32), *position)
                })
                .collect::<Vec<_>>()
        }
    };
    let extensions = body
        .extensions()
        .iter()
        .zip(reference)
        .enumerate()
        .filter(|(_, (extension, reference))| extension != reference)
        .map(|(chain, (extension, _))| {
            let path = (!extension.is_empty()).then(|| {
                let index = paths.binary_search(extension).expect("collected extension");
                NonZeroUsize::MIN.saturating_add(index)
            });
            ExtensionDeviation::new(ChainId::new(chain as u32), path)
        })
        .collect::<Vec<_>>();
    if positions.is_empty() && extensions.is_empty() {
        return None;
    }
    Some(Deviation::new(signer, positions, extensions))
}

/// Compares two extension payload slices by canonical tie-break preference.
///
/// Shorter extensions win; ties of equal length break lexicographically smaller.
pub(super) fn compare_extension_preference<D: Digest>(left: &[D], right: &[D]) -> Ordering {
    right.len().cmp(&left.len()).then_with(|| right.cmp(left))
}

/// Selects the per-chain reference extension vector: for each chain independently, the most common
/// extension among votes at that chain's proposal tip (or among all votes when none reached that
/// tip), breaking ties by shorter length then lexicographically smaller payloads.
pub(super) fn canonical_reference<'a, S: Scheme, D: Digest>(
    leader: &LeaderBlock<S, D>,
    votes: impl IntoIterator<Item = (&'a [Position], &'a [Extension<D>])>,
) -> Vec<Extension<D>> {
    let chains = leader.proposals().len();
    let tip_lengths: Vec<u32> = leader
        .proposals()
        .iter()
        .map(|proposal| proposal.payloads().len() as u32)
        .collect();
    let mut standard_counts: Vec<BTreeMap<&'a [D], usize>> =
        (0..chains).map(|_| BTreeMap::new()).collect();
    let mut all_counts: Vec<BTreeMap<&'a [D], usize>> =
        (0..chains).map(|_| BTreeMap::new()).collect();
    for (positions, extensions) in votes {
        for chain in 0..chains {
            let ext = extensions[chain].payloads();
            *all_counts[chain].entry(ext).or_default() += 1;
            if positions[chain].get() == tip_lengths[chain] {
                *standard_counts[chain].entry(ext).or_default() += 1;
            }
        }
    }

    let mut reference = Vec::with_capacity(chains);
    for chain in 0..chains {
        let candidates = if standard_counts[chain].is_empty() {
            &all_counts[chain]
        } else {
            &standard_counts[chain]
        };
        let best = candidates
            .iter()
            .max_by(|(left_ext, left_count), (right_ext, right_count)| {
                left_count
                    .cmp(right_count)
                    .then_with(|| compare_extension_preference(left_ext, right_ext))
            })
            .map(|(ext, _)| *ext)
            .expect("a tally always contains at least one vote");
        reference.push(
            Extension::new(best.to_vec(), best.len()).expect("extension came from a valid vote"),
        );
    }
    reference
}
