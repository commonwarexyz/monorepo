//! Reconstruction of the ordinary subjects a V-QC or L-QC aggregates.

use super::{Error, batch::CertificateVotes};
use crate::{
    Viewable as _,
    multimmit::{
        scheme::{OrdinarySubject, Scheme},
        types::{CodecConfig, DigestedLeader, LeaderBlock, Tally, Vqc},
    },
};
use commonware_cryptography::{Digest, Hasher};
use commonware_utils::Participant;

/// One signed subject of an aggregate transcript.
pub(super) struct Entry {
    pub(super) signer: Participant,
    pub(super) subject: OrdinarySubject,
}

/// The signed subjects of a V-QC or L-QC in ascending signer order, the order its aggregate is
/// formed in, and the vote bodies they expand to.
pub(super) struct Transcript<D: Digest> {
    pub(super) entries: Vec<Entry>,
    pub(super) votes: CertificateVotes<D>,
}

/// Reconstructs the designated votes of a tally, in ascending signer order.
pub(super) fn tally_transcript<S, D, H>(
    leader: &LeaderBlock<S, D>,
    tally: &Tally<D>,
    config: CodecConfig,
) -> Result<Transcript<D>, Error>
where
    S: Scheme,
    D: Digest,
    H: Hasher<Digest = D>,
{
    if !leader.valid_history::<H>() {
        return Err(Error::Transcript);
    }
    let leader = DigestedLeader::new::<H>(leader);
    let signer_count = tally.signers().count();
    let reference = tally.reference_vote(leader, config)?;
    let closing = config.closing(leader.block().view());
    let ref_subject = (!closing).then(|| OrdinarySubject::vote(&reference));
    let mut votes = CertificateVotes {
        leader: leader.digest(),
        designated: Vec::with_capacity(signer_count),
        conflicting: Vec::new(),
    };
    let mut entries = Vec::with_capacity(signer_count.max(config.view_quorum()));
    let deviations = tally.deviations();
    let mut dev_idx = 0usize;
    for (rank, signer) in tally.signers().iter().enumerate() {
        while dev_idx < deviations.len() && deviations[dev_idx].signer() < signer {
            dev_idx += 1;
        }
        let deviation = deviations
            .get(dev_idx)
            .filter(|deviation| deviation.signer() == signer);
        let body = tally.vote_with_deviation(leader, deviation, rank, &reference, config)?;
        let subject = match (&ref_subject, deviation) {
            (Some(shared), None) => shared.clone(),
            _ => OrdinarySubject::vote(&body),
        };
        entries.push(Entry { signer, subject });
        votes.designated.push((signer, body));
    }
    Ok(Transcript { entries, votes })
}

/// Reconstructs every signed view message of a V-QC, in ascending signer order.
pub(super) fn vqc_transcript<S, D, H>(
    certificate: &Vqc<S, D>,
    config: CodecConfig,
) -> Result<Transcript<D>, Error>
where
    S: Scheme,
    D: Digest,
    H: Hasher<Digest = D>,
{
    let leader = certificate.leader();
    let Transcript {
        mut entries,
        mut votes,
    } = tally_transcript::<S, D, H>(leader, certificate.tally(), config)?;
    let leader_digest = votes.leader;
    for signer in certificate.novoters().iter() {
        entries.push(Entry {
            signer,
            subject: OrdinarySubject::novote(leader.round()),
        });
    }
    for vote in certificate.conflicting_votes() {
        if vote.leader() == leader_digest {
            return Err(Error::Transcript);
        }
        let body = vote.vote_body(leader.round())?;
        if !body.valid_phase(config) {
            return Err(Error::Transcript);
        }
        entries.push(Entry {
            signer: vote.signer(),
            subject: OrdinarySubject::vote(&body),
        });
        votes.conflicting.push((vote.signer(), body));
    }
    entries.sort_by_key(|entry| entry.signer);
    if !(config.view_quorum()..=config.vqc_max_messages()).contains(&entries.len())
        || entries
            .windows(2)
            .any(|pair| pair[0].signer == pair[1].signer)
    {
        return Err(Error::Transcript);
    }
    Ok(Transcript { entries, votes })
}
