//! Reconstructs the signer and subject of each term in a V-QC or L-QC bundle.

use super::{Error, batch::CertificateVotes};
use crate::{
    multimmit::{
        scheme::{OrdinarySubject, RoleDigest, Scheme, Verified},
        types::{CodecConfig, DigestedLeader, LeaderBlock, Tally, VoteBody, Vqc},
    },
    types::Attributable as _,
};
use commonware_cryptography::{Digest, Hasher, certificate::Term};

/// The terms of a V-QC or L-QC in assembly order and the vote bodies they expand to.
pub(super) struct Transcript<'k, S: Scheme, D: Digest> {
    pub(super) terms: Vec<Term<'k, S::Ordinary, RoleDigest>>,
    pub(super) votes: CertificateVotes<D>,
}

impl<'k, S: Scheme, D: Digest> Transcript<'k, S, D> {
    /// Attaches each known message to the transcript term it reproduces, without encoding it
    /// again. A known signature that does not decode is ignored, so it cannot invalidate an
    /// otherwise valid certificate.
    pub(super) fn attach_known(&mut self, known: &[Verified<'k, S, D>]) {
        // Each of the three lists is in signer order. A held vote must match the whole body,
        // including any closing report. A novote for the same signer cannot replace it.
        for &message in known {
            let attestation = match message {
                Verified::Vote(vote) => {
                    let bodies = if vote.body().leader() == self.votes.leader {
                        &self.votes.designated
                    } else {
                        &self.votes.conflicting
                    };
                    let Ok(index) =
                        bodies.binary_search_by_key(&vote.signer(), |(signer, _)| *signer)
                    else {
                        continue;
                    };
                    if &bodies[index].1 != vote.body() {
                        continue;
                    }
                    vote.attestation()
                }
                Verified::NoVote(novote) => novote.attestation(),
                Verified::DaCertificate(_) => continue,
            };
            let Ok(index) = self
                .terms
                .binary_search_by_key(&attestation.signer, |term| term.signer)
            else {
                continue;
            };
            let term = &mut self.terms[index];
            if let Verified::NoVote(novote) = message
                && term.subject != OrdinarySubject::novote(novote.round())
            {
                continue;
            }
            if attestation.signature.get().is_some() {
                term.known = Some(attestation);
            }
        }
    }
}

/// Reconstructs the designated votes of a tally, in ascending signer order.
pub(super) fn tally_transcript<'k, S, D, H>(
    leader: &LeaderBlock<S, D>,
    tally: &Tally<D>,
    config: CodecConfig,
) -> Result<Transcript<'k, S, D>, Error>
where
    S: Scheme,
    D: Digest,
    H: Hasher<Digest = D>,
{
    // Every vote in the tally commits to the same leader and history.
    if !leader.valid_history::<H>() {
        return Err(Error::Transcript);
    }
    let closing = config.closing(leader.round().view());
    let leader = DigestedLeader::new::<H>(leader);
    let mut votes = CertificateVotes {
        leader: leader.digest(),
        designated: Vec::with_capacity(tally.signers().count()),
        conflicting: Vec::new(),
    };
    let mut terms = Vec::with_capacity(config.view_quorum());

    // Signers and deviations are both in signer order. Outside closing views, every signer
    // without a deviation signed the same vote. Closing reports are specific to each signer.
    let mut deviations = tally.deviations().iter().peekable();
    let mut standard: Option<(VoteBody<D>, OrdinarySubject)> = None;
    for signer in tally.signers().iter() {
        let shared = !closing && deviations.next_if(|d| d.signer() == signer).is_none();
        let (body, subject) = if shared && let Some(vote) = &standard {
            vote.clone()
        } else {
            let body = tally.vote(leader, signer, config)?;
            let subject = OrdinarySubject::vote(&body);
            if shared {
                standard = Some((body.clone(), subject.clone()));
            }
            (body, subject)
        };
        terms.push(Term {
            signer,
            subject,
            known: None,
        });
        votes.designated.push((signer, body));
    }
    Ok(Transcript { terms, votes })
}

/// Reconstructs every signed view message of a V-QC, in ascending signer order.
pub(super) fn vqc_transcript<'k, S, D, H>(
    certificate: &Vqc<S, D>,
    config: CodecConfig,
) -> Result<Transcript<'k, S, D>, Error>
where
    S: Scheme,
    D: Digest,
    H: Hasher<Digest = D>,
{
    let leader = certificate.leader();
    let Transcript {
        mut terms,
        mut votes,
    } = tally_transcript::<S, D, H>(leader, certificate.tally(), config)?;
    let leader_digest = votes.leader;
    for signer in certificate.novoters().iter() {
        terms.push(Term {
            signer,
            subject: OrdinarySubject::novote(leader.round()),
            known: None,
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
        terms.push(Term {
            signer: vote.signer(),
            subject: OrdinarySubject::vote(&body),
            known: None,
        });
        votes.conflicting.push((vote.signer(), body));
    }
    terms.sort_by_key(|term| term.signer);
    if !(config.view_quorum()..=config.vqc_max_messages()).contains(&terms.len())
        || terms
            .windows(2)
            .any(|pair| pair[0].signer == pair[1].signer)
    {
        return Err(Error::Transcript);
    }
    Ok(Transcript { terms, votes })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            epoch::fixtures::{leader, payment_committee, vote_body},
            mocks::{Committee, Mock, keys::digest},
            types::{Extension, Position},
        },
        types::View,
    };
    use bytes::Bytes;
    use commonware_codec::Encode;
    use commonware_cryptography::{Sha256, certificate::Subject as _};
    use commonware_utils::Participant;

    #[test]
    fn standard_votes_share_the_body_and_encoded_subject() {
        // The first signer and a signer between standard votes report different extensions.
        let committee = Committee::<Mock>::builder(7, 6)
            .producers(vec![Participant::new(0)])
            .build();
        let config = committee.codec();
        let block = committee.leader_block(View::new(1));
        let leader = DigestedLeader::new::<Sha256>(block.block());
        let votes = [0, 1, 3, 4, 5].map(|i| {
            let extension = if i == 0 || i == 3 {
                Extension::new(vec![digest(b"extension", u64::from(i))], 1).unwrap()
            } else {
                Extension::empty()
            };
            let body =
                VoteBody::for_leader(leader, vec![Position::new(0)], vec![extension], config)
                    .unwrap();
            (Participant::new(i), body)
        });
        let tally = Tally::from_votes(leader, votes.iter().cloned(), config).unwrap();

        // Every signer keeps its exact message, including those on either side of a deviation.
        let mut transcript =
            tally_transcript::<_, _, Sha256>(block.block(), &tally, config).unwrap();
        assert_eq!(transcript.votes.designated, votes);
        for (term, (signer, body)) in transcript.terms.iter().zip(&votes) {
            assert_eq!(term.signer, *signer);
            assert_eq!(term.subject.message(), body.encode());
        }

        // Standard votes share one body and one encoding. Equal bytes alone would also pass if
        // each body were reconstructed and encoded afresh.
        let standard = &transcript.votes.designated[1].1;
        let message = transcript.terms[1].subject.message();
        for index in [3, 4] {
            let body = &transcript.votes.designated[index].1;
            assert!(core::ptr::eq(standard.positions(), body.positions()));
            assert!(core::ptr::eq(standard.extensions(), body.extensions()));
            assert_eq!(
                message.as_ptr(),
                transcript.terms[index].subject.message().as_ptr()
            );
        }

        // Only signer 1's held vote matches its term. A later novote cannot displace it.
        let different = committee.vote(Participant::new(0), &block);
        let matching = committee.vote(Participant::new(1), &block);
        let novote = committee.novote(Participant::new(1), View::new(1));
        transcript.attach_known(&[
            Verified::Vote(&different),
            Verified::Vote(&matching),
            Verified::NoVote(&novote),
        ]);
        for term in &transcript.terms {
            let expected = (term.signer == matching.signer()).then_some(matching.attestation());
            assert_eq!(term.known, expected);
        }
    }

    #[test]
    fn closing_votes_keep_their_own_signed_reports() {
        // Closing votes have no deviations, but each signer can report different evidence.
        let committee = payment_committee::<Mock>(7, 1);
        let block = leader(&committee, 5);
        let leader = DigestedLeader::new::<Sha256>(&block);
        let votes = (0..committee.codec().view_quorum())
            .map(|i| {
                let report = Bytes::copy_from_slice(&i.to_be_bytes());
                (
                    Participant::from_usize(i),
                    vote_body(&committee, leader, Some(&report)),
                )
            })
            .collect::<Vec<_>>();
        let tally = Tally::from_votes(leader, votes.iter().cloned(), committee.codec()).unwrap();
        assert!(tally.deviations().is_empty());

        // Verify the exact bytes used for each term before report validation.
        let mut transcript =
            tally_transcript::<_, _, Sha256>(&block, &tally, committee.codec()).unwrap();
        assert_eq!(transcript.votes.designated, votes);
        for (term, (signer, body)) in transcript.terms.iter().zip(&votes) {
            assert_eq!(term.signer, *signer);
            assert_eq!(term.subject.message(), body.encode());
        }

        // A held vote that matches the round, leader, and paths but carries a different report
        // attaches to no term.
        let other = committee.signers[0].sign_vote(votes[1].1.clone()).unwrap();
        transcript.attach_known(&[Verified::Vote(&other)]);
        assert!(transcript.terms[0].known.is_none());
    }
}
