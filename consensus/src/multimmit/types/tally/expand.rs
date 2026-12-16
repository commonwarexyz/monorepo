//! Reconstructing each signer's vote from a tally and checking that a tally is canonical.

use super::{Deviation, Tally, compress::compare_extension_preference};
use crate::{
    Viewable,
    multimmit::{
        scheme::Scheme,
        types::{CodecConfig, DigestedLeader, Error, Extension, LeaderBlock, Position, VoteBody},
    },
};
use commonware_cryptography::Digest;
use commonware_utils::Participant;
use core::cmp::Ordering;

/// One signer's positions and extensions reconstructed from a tally.
struct Paths<D: Digest> {
    positions: Vec<Position>,
    extensions: Vec<Extension<D>>,
}

impl<D: Digest> Tally<D> {
    /// Expands one signer's vote body for `leader`.
    pub fn vote<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        signer: Participant,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        let block = leader.block();
        if block.proposals().len() != config.chains()
            || self.reference_extensions.len() != config.chains()
            || self.signers.len() != config.participants()
        {
            return Err(Error::Context);
        }
        let index = self
            .signers
            .iter()
            .position(|candidate| candidate == signer)
            .ok_or(Error::Participants)?;
        let paths = self.expand(block, signer, config)?;
        let vote = VoteBody::for_leader(leader, paths.positions, paths.extensions, config)?;
        if config.closing(block.view()) {
            Ok(vote.with_reports(self.reports.get(index).ok_or(Error::Transcript)?.clone()))
        } else {
            Ok(vote)
        }
    }

    /// Builds the common non-deviating vote body for `leader` (without closing reports).
    pub(crate) fn reference_vote<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        let block = leader.block();
        if block.proposals().len() != config.chains()
            || self.reference_extensions.len() != config.chains()
            || self.signers.len() != config.participants()
        {
            return Err(Error::Context);
        }
        let positions = block
            .proposals()
            .iter()
            .map(|proposal| Position::new(proposal.payloads().len() as u32))
            .collect::<Vec<_>>();
        VoteBody::for_leader(leader, positions, self.reference_extensions.clone(), config)
    }

    /// Expands one signer's vote body given its pre-resolved deviation and rank in `signers`.
    pub(crate) fn vote_with_deviation<S: Scheme>(
        &self,
        leader: DigestedLeader<'_, S, D>,
        deviation: Option<&Deviation>,
        rank: usize,
        reference: &VoteBody<D>,
        config: CodecConfig,
    ) -> Result<VoteBody<D>, Error> {
        let block = leader.block();
        let vote = match deviation {
            None => reference.clone(),
            Some(deviation) => {
                let paths = self.expand_deviation(block, deviation, config)?;
                VoteBody::for_leader(leader, paths.positions, paths.extensions, config)?
            }
        };
        if config.closing(block.view()) {
            Ok(vote.with_reports(self.reports.get(rank).ok_or(Error::Transcript)?.clone()))
        } else {
            Ok(vote)
        }
    }

    /// Applies one deviation to the proposal tips and reference extensions.
    fn expand_deviation<S: Scheme>(
        &self,
        leader: &LeaderBlock<S, D>,
        deviation: &Deviation,
        config: CodecConfig,
    ) -> Result<Paths<D>, Error> {
        let mut positions = leader
            .proposals()
            .iter()
            .map(|proposal| Position::new(proposal.payloads().len() as u32))
            .collect::<Vec<_>>();
        let mut extensions = self.reference_extensions.clone();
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
        Ok(Paths {
            positions,
            extensions,
        })
    }

    /// Applies `signer`'s deviation, if any, to the proposal tips and reference extensions.
    fn expand<S: Scheme>(
        &self,
        leader: &LeaderBlock<S, D>,
        signer: Participant,
        config: CodecConfig,
    ) -> Result<Paths<D>, Error> {
        if let Ok(index) = self
            .deviations
            .binary_search_by_key(&signer, Deviation::signer)
        {
            return self.expand_deviation(leader, &self.deviations[index], config);
        }
        let positions = leader
            .proposals()
            .iter()
            .map(|proposal| Position::new(proposal.payloads().len() as u32))
            .collect::<Vec<_>>();
        Ok(Paths {
            positions,
            extensions: self.reference_extensions.clone(),
        })
    }

    /// Checks that this tally is the canonical transcript of valid votes for `leader` directly
    /// from its compressed representation without expanding every signer's vote.
    pub(crate) fn validate<S: Scheme>(
        &self,
        leader: &LeaderBlock<S, D>,
        config: CodecConfig,
    ) -> Result<(), Error> {
        let chains = config.chains();
        let signer_count = self.signers.count();
        if config.closing(leader.view()) {
            let limit = config.report_limit().ok_or(Error::Transcript)?;
            if self.reports.len() != signer_count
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
        if leader.proposals().len() != chains
            || self.reference_extensions.len() != chains
            || self
                .reference_extensions
                .iter()
                .any(|extension| extension.len() > config.extension_bound())
            || self.signers.len() != config.participants()
            || signer_count == 0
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

        // Fast path: no deviations means every signer uses (proposal_tip, reference_extensions).
        if self.deviations.is_empty() {
            if !self.extension_paths.is_empty() {
                return Err(Error::Transcript);
            }
            for (proposal, reference) in leader.proposals().iter().zip(&self.reference_extensions) {
                let valid = proposal
                    .anchor()
                    .height()
                    .get()
                    .checked_add(proposal.payloads().len() as u64)
                    .and_then(|height| height.checked_add(reference.len() as u64))
                    .is_some();
                if !valid {
                    return Err(Error::Transcript);
                }
            }
            return Ok(());
        }

        let mut used = vec![false; self.extension_paths.len()];
        let mut short_count = vec![0usize; chains];
        let mut touched = vec![0usize; chains];
        // Per-chain sparse counts of extension deviations: (ext_key, at_tip_count, total_count),
        // where ext_key == 0 denotes the empty extension and ext_key == idx denotes
        // extension_paths[idx - 1].
        let mut chain_ext_devs: Vec<Vec<(usize, usize, usize)>> = vec![Vec::new(); chains];

        let mut signer_iter = self.signers.iter();
        let mut current_signer = signer_iter.next();

        for deviation in &self.deviations {
            while let Some(signer) = current_signer {
                if signer < deviation.signer {
                    current_signer = signer_iter.next();
                } else {
                    break;
                }
            }
            if current_signer != Some(deviation.signer)
                || (deviation.positions.is_empty() && deviation.extensions.is_empty())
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

            // Merge-walk strictly sorted position and extension deviations for this signer.
            let mut p_idx = 0usize;
            let mut e_idx = 0usize;
            while p_idx < deviation.positions.len() || e_idx < deviation.extensions.len() {
                let p_chain = deviation.positions.get(p_idx).map(|p| p.chain.get());
                let e_chain = deviation.extensions.get(e_idx).map(|e| e.chain.get());
                let (chain_u32, pos_dev, ext_dev) = match (p_chain, e_chain) {
                    (Some(pc), Some(ec)) if pc < ec => {
                        let p = &deviation.positions[p_idx];
                        p_idx += 1;
                        (pc, Some(p), None)
                    }
                    (Some(pc), Some(ec)) if ec < pc => {
                        let e = &deviation.extensions[e_idx];
                        e_idx += 1;
                        (ec, None, Some(e))
                    }
                    (Some(pc), Some(_)) => {
                        let p = &deviation.positions[p_idx];
                        let e = &deviation.extensions[e_idx];
                        p_idx += 1;
                        e_idx += 1;
                        (pc, Some(p), Some(e))
                    }
                    (Some(pc), None) => {
                        let p = &deviation.positions[p_idx];
                        p_idx += 1;
                        (pc, Some(p), None)
                    }
                    (None, Some(ec)) => {
                        let e = &deviation.extensions[e_idx];
                        e_idx += 1;
                        (ec, None, Some(e))
                    }
                    (None, None) => unreachable!(),
                };
                let chain = chain_u32 as usize;
                let Some(proposal) = leader.proposals().get(chain) else {
                    return Err(Error::Transcript);
                };
                let tip_len = proposal.payloads().len() as u32;
                let pos = match pos_dev {
                    Some(p) => {
                        if p.position.get() >= tip_len {
                            return Err(Error::Transcript);
                        }
                        short_count[chain] += 1;
                        p.position.get()
                    }
                    None => tip_len,
                };
                let ext_len = match ext_dev {
                    Some(e) => {
                        let path = self.extension(e.extension)?;
                        if path == self.reference_extensions[chain].payloads() {
                            return Err(Error::Transcript);
                        }
                        let ext_key = e.extension.map_or(0, |index| {
                            used[index.get() - 1] = true;
                            index.get()
                        });
                        let at_tip_inc = usize::from(pos_dev.is_none());
                        let entries = &mut chain_ext_devs[chain];
                        if let Some(entry) = entries.iter_mut().find(|(k, _, _)| *k == ext_key) {
                            entry.1 += at_tip_inc;
                            entry.2 += 1;
                        } else {
                            entries.push((ext_key, at_tip_inc, 1));
                        }
                        path.len()
                    }
                    None => self.reference_extensions[chain].len(),
                };
                let height_ok = proposal
                    .anchor()
                    .height()
                    .get()
                    .checked_add(u64::from(pos))
                    .and_then(|height| height.checked_add(ext_len as u64))
                    .is_some();
                if !height_ok {
                    return Err(Error::Transcript);
                }
                touched[chain] += 1;
            }
        }
        if used.iter().any(|used| !used) {
            return Err(Error::Transcript);
        }

        // Verify untouched (tip, reference_extension) height overflow and per-chain mode canonicality.
        for chain in 0..chains {
            let proposal = &leader.proposals()[chain];
            let reference = &self.reference_extensions[chain];
            if touched[chain] < signer_count {
                let height_ok = proposal
                    .anchor()
                    .height()
                    .get()
                    .checked_add(proposal.payloads().len() as u64)
                    .and_then(|height| height.checked_add(reference.len() as u64))
                    .is_some();
                if !height_ok {
                    return Err(Error::Transcript);
                }
            }
            let devs = &chain_ext_devs[chain];
            if devs.is_empty() {
                continue;
            }
            let at_tip = signer_count - short_count[chain];
            let (eligible_total, use_at_tip) = if at_tip > 0 {
                (at_tip, true)
            } else {
                (signer_count, false)
            };
            let deviated: usize = devs
                .iter()
                .map(|&(_, tip_cnt, all_cnt)| if use_at_tip { tip_cnt } else { all_cnt })
                .sum();
            let ref_count = eligible_total - deviated;
            for &(ext_key, tip_cnt, all_cnt) in devs {
                let cand_count = if use_at_tip { tip_cnt } else { all_cnt };
                if cand_count == 0 {
                    continue;
                }
                if cand_count > ref_count {
                    return Err(Error::Transcript);
                }
                if cand_count == ref_count {
                    let cand_payloads = if ext_key == 0 {
                        &[][..]
                    } else {
                        self.extension_paths[ext_key - 1].payloads()
                    };
                    if compare_extension_preference(reference.payloads(), cand_payloads)
                        != Ordering::Greater
                    {
                        return Err(Error::Transcript);
                    }
                }
            }
        }
        Ok(())
    }
}
