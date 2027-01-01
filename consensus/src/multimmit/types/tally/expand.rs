//! Reconstructing each signer's vote from a tally and checking that a tally is canonical.

use super::{Deviation, Tally, compress::canonical_reference};
use crate::{
    Viewable,
    multimmit::{
        scheme::Scheme,
        types::{
            CodecConfig, DigestedLeader, Error, Extension, LeaderBlock, Position, VoteBody,
            vote::paths_valid_for,
        },
    },
};
use commonware_cryptography::Digest;
use commonware_utils::Participant;

/// One signer's positions and extensions reconstructed from a tally.
struct Paths<D: Digest> {
    positions: Vec<Position>,
    extensions: Vec<Extension<D>>,
}

impl<D: Digest> Tally<D> {
    fn check_vote_context<S: Scheme>(
        &self,
        block: &LeaderBlock<S, D>,
        config: CodecConfig,
    ) -> Result<(), Error> {
        if block.proposals().len() != config.chains()
            || self.reference_extensions.len() != config.chains()
            || self.signers.len() != config.participants()
        {
            return Err(Error::Context);
        }
        Ok(())
    }

    /// Expands one signer's vote body for `leader`.
    pub fn vote<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        signer: Participant,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        self.check_vote_context(leader.block(), config)?;
        let index = self
            .signers
            .iter()
            .position(|candidate| candidate == signer)
            .ok_or(Error::Participants)?;
        let body = self.vote_body(leader, signer, config)?;
        self.with_report(body, index, config)
    }

    /// Expands every signer's vote body for `leader`, in signer order.
    ///
    /// Each body is the one [`Self::vote`] returns for that signer.
    pub(crate) fn votes<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        config: CodecConfig,
    ) -> Result<Vec<(Participant, VoteBody<D>)>, Error> {
        self.check_vote_context(leader.block(), config)?;
        let mut votes = Vec::with_capacity(self.signers.count());
        let mut deviations = self.deviations.iter().peekable();
        let mut standard: Option<VoteBody<D>> = None;
        for (index, signer) in self.signers.iter().enumerate() {
            let shared = deviations.next_if(|d| d.signer() == signer).is_none();
            let body = if shared && let Some(body) = &standard {
                body.clone()
            } else {
                let body = self.vote_body(leader, signer, config)?;
                if shared {
                    standard = Some(body.clone());
                }
                body
            };
            votes.push((signer, self.with_report(body, index, config)?));
        }
        Ok(votes)
    }

    fn vote_body<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        signer: Participant,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        let paths = self.expand(leader.block(), signer, config)?;
        VoteBody::for_leader(leader, paths.positions, paths.extensions, config)
    }

    /// Closing votes share the ballot paths but each carries its own report in signer order.
    fn with_report(
        &self,
        vote: VoteBody<D>,
        index: usize,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        if config.closing(vote.view()) {
            Ok(vote.with_reports(self.reports.get(index).ok_or(Error::Transcript)?.clone()))
        } else {
            Ok(vote)
        }
    }

    /// Applies `signer`'s deviation, if any, to the proposal tips and reference extensions.
    fn expand<S: Scheme>(
        &self,
        leader: &LeaderBlock<S, D>,
        signer: Participant,
        config: CodecConfig,
    ) -> Result<Paths<D>, Error> {
        let mut positions = leader
            .proposals()
            .iter()
            .map(|proposal| Position::new(proposal.payloads().len() as u32))
            .collect::<Vec<_>>();
        let mut extensions = self.reference_extensions.clone();
        if let Ok(index) = self
            .deviations
            .binary_search_by_key(&signer, Deviation::signer)
        {
            let deviation = &self.deviations[index];
            for position in &deviation.positions {
                let Some(current) = positions.get_mut(position.chain.get() as usize) else {
                    return Err(Error::Transcript);
                };
                *current = position.position;
            }
            for replacement in &deviation.extensions {
                let Some(current) = extensions.get_mut(replacement.chain.get() as usize) else {
                    return Err(Error::Transcript);
                };
                *current = Extension::new(
                    self.extension(replacement.extension)?.to_vec(),
                    config.extension_bound(),
                )?;
            }
        }
        Ok(Paths {
            positions,
            extensions,
        })
    }

    /// Checks that this tally is the canonical transcript of valid votes for `leader`.
    pub(crate) fn validate<S: Scheme>(
        &self,
        leader: &LeaderBlock<S, D>,
        config: CodecConfig,
    ) -> Result<(), Error> {
        // A closing view carries one bounded report per signer, and no extensions or deviations.
        if config.closing(leader.view()) {
            let limit = config.report_limit().ok_or(Error::Transcript)?;
            if self.reports.len() != self.signers.count()
                || self.reports.iter().any(|r| r.is_empty() || r.len() > limit)
                || self
                    .reference_extensions
                    .iter()
                    .any(|extension| !extension.is_empty())
                || !self.deviations.is_empty()
            {
                return Err(Error::Transcript);
            }
        } else if !self.reports.is_empty() {
            return Err(Error::Transcript);
        }

        // The reference extensions, signer set, and deviation order fit the configuration.
        if self.reference_extensions.len() != config.chains()
            || self
                .reference_extensions
                .iter()
                .any(|extension| extension.len() > config.extension_bound())
            || self.signers.len() != config.participants()
            || self.signers.count() == 0
        {
            return Err(Error::Transcript);
        }
        if self
            .deviations
            .windows(2)
            .any(|pair| pair[0].signer >= pair[1].signer)
        {
            return Err(Error::Transcript);
        }

        // Replacement paths are sorted, distinct, nonempty, within bounds, and each one is used by
        // a well-formed deviation.
        if self
            .extension_paths
            .iter()
            .any(|path| path.is_empty() || path.len() > config.extension_bound())
            || self
                .extension_paths
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Transcript);
        }
        let mut used = vec![false; self.extension_paths.len()];
        for deviation in &self.deviations {
            if !self.signers.iter().any(|signer| signer == deviation.signer)
                || deviation.positions.is_empty() && deviation.extensions.is_empty()
                || deviation
                    .positions
                    .windows(2)
                    .any(|pair| pair[0].chain >= pair[1].chain)
                || deviation
                    .extensions
                    .windows(2)
                    .any(|pair| pair[0].chain >= pair[1].chain)
            {
                return Err(Error::Transcript);
            }
            for position in &deviation.positions {
                let Some(proposal) = leader.proposals().get(position.chain.get() as usize) else {
                    return Err(Error::Transcript);
                };
                if position.position.get() >= proposal.payloads().len() as u32 {
                    return Err(Error::Transcript);
                }
            }
            for replacement in &deviation.extensions {
                let Some(reference) = self
                    .reference_extensions
                    .get(replacement.chain.get() as usize)
                else {
                    return Err(Error::Transcript);
                };
                let path = self.extension(replacement.extension)?;
                if path == reference.payloads() {
                    return Err(Error::Transcript);
                }
                if let Some(index) = replacement.extension {
                    used[index.get() - 1] = true;
                }
            }
        }
        if used.iter().any(|used| !used) {
            return Err(Error::Transcript);
        }

        // Expand and validate the common vote once, retaining its full weight in the
        // choice of reference. A tally may consist entirely of deviations.
        let tips: Vec<_> = leader
            .proposals()
            .iter()
            .map(|proposal| proposal.payloads().len() as u32)
            .collect();
        let shared = self.signers.count() - self.deviations.len();
        let mut expanded = Vec::with_capacity(self.deviations.len() + usize::from(shared > 0));
        if shared > 0 {
            expanded.push((
                Paths {
                    positions: tips.iter().copied().map(Position::new).collect(),
                    extensions: self.reference_extensions.clone(),
                },
                shared,
            ));
        }
        for deviation in &self.deviations {
            expanded.push((self.expand(leader, deviation.signer, config)?, 1));
        }
        if expanded
            .iter()
            .any(|(paths, _)| !paths_valid_for(leader, &paths.positions, &paths.extensions))
        {
            return Err(Error::Transcript);
        }
        if canonical_reference(
            &tips,
            expanded.iter().map(|(paths, count)| {
                (
                    paths.positions.as_slice(),
                    paths.extensions.as_slice(),
                    *count,
                )
            }),
        ) != self.reference_extensions
        {
            return Err(Error::Transcript);
        }
        Ok(())
    }
}
