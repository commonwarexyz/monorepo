//! Building the canonical tally from expanded votes.

use super::{Deviation, ExtensionDeviation, PositionDeviation, Tally};
use crate::multimmit::{
    scheme::Scheme,
    simd::differing_position_mask,
    types::{ChainId, CodecConfig, DigestedLeader, Error, Extension, Position, VoteBody},
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, certificate::Signers};
use commonware_utils::Participant;
use core::num::NonZeroUsize;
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
        // Sort votes by signer and reject any set that cannot form a transcript for this leader.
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

        // Describe each vote against the reference extensions and the distinct replacement paths.
        let tips: Vec<_> = block
            .proposals()
            .iter()
            .map(|proposal| proposal.payloads().len() as u32)
            .collect();
        let reference_extensions = canonical_reference(
            &tips,
            votes
                .iter()
                .map(|(_, body)| (body.positions(), body.extensions(), 1)),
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
                    &tips,
                    &reference_extensions,
                    &extension_paths,
                )
            })
            .collect();

        // Record the signers and, in closing views, their payment reports.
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

/// Returns how `body` differs from the proposal `tips` and `reference`, or `None` when it
/// is a standard vote.
///
/// Every nonempty extension that differs from the reference must be one of `paths`.
fn deviation_for<D: Digest>(
    signer: Participant,
    body: &VoteBody<D>,
    tips: &[u32],
    reference: &[Extension<D>],
    paths: &[Extension<D>],
) -> Option<Deviation> {
    // Vote validation already established that every position is at or below its tip.
    let position =
        |chain: usize| PositionDeviation::new(ChainId::new(chain as u32), body.positions()[chain]);
    let positions = differing_position_mask(body.positions(), tips).map_or_else(
        || {
            body.positions()
                .iter()
                .zip(tips)
                .enumerate()
                .filter(|(_, (position, tip))| position.get() < **tip)
                .map(|(chain, _)| position(chain))
                .collect()
        },
        |mut mask| {
            let mut positions = Vec::with_capacity(mask.count_ones() as usize);
            while mask != 0 {
                positions.push(position(mask.trailing_zeros() as usize));
                mask &= mask - 1;
            }
            positions
        },
    );
    let extensions = body
        .extensions()
        .iter()
        .zip(reference)
        .enumerate()
        .filter(|(_, (extension, reference))| extension != reference)
        .map(|(chain, (extension, _))| {
            let path = (!extension.is_empty()).then(|| {
                let index = paths
                    .binary_search(extension)
                    .expect("deviating extension must be a collected path");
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

/// Selects the reference extension vector, the most common among votes at every proposal tip.
///
/// When no vote is at every tip, the most common among all votes is selected. Ties go to the
/// smallest encoding. Each vote carries its multiplicity so identical votes need only be counted once.
pub(super) fn canonical_reference<'a, D: Digest>(
    tips: &[u32],
    votes: impl IntoIterator<Item = (&'a [Position], &'a [Extension<D>], usize)>,
) -> Vec<Extension<D>> {
    let mut standard_candidates = BTreeMap::<&[Extension<D>], usize>::new();
    let mut all_candidates = BTreeMap::<&[Extension<D>], usize>::new();
    for (positions, extensions, count) in votes {
        *all_candidates.entry(extensions).or_default() += count;
        let at_tips = positions
            .iter()
            .zip(tips)
            .all(|(position, tip)| position.get() == *tip);
        if at_tips {
            *standard_candidates.entry(extensions).or_default() += count;
        }
    }

    let candidates = if standard_candidates.is_empty() {
        all_candidates
    } else {
        standard_candidates
    };
    candidates
        .into_iter()
        .max_by(|(left_value, left_count), (right_value, right_count)| {
            left_count
                .cmp(right_count)
                .then_with(|| right_value.encode().cmp(&left_value.encode()))
        })
        .map(|(extensions, _)| extensions.to_vec())
        .expect("a tally must contain at least one vote")
}
