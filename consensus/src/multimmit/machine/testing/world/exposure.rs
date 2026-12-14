//! Check what a peer or reporter can see against the replica's journal prefix.
//! Rebuild the local contribution from the public vote transcript, independently
//! of the reducer's artifact cache and release policy.

use super::{Bls, DaVote, Digest, MinPk, Replica, SignatureSlot, sign, threshold_share};
use crate::{
    Viewable as _,
    multimmit::{
        config::Role,
        machine::durability::{Change, SignRequest},
        types::{Activity, Artifact, DaCertificate, VoteBody},
    },
    types::Participant,
};
use commonware_cryptography::Sha256;

impl Replica {
    pub(super) fn check_reports(&mut self, activities: &[Activity<Bls<MinPk>, Digest>]) {
        for activity in activities {
            match activity {
                Activity::ProtocolAccepted { artifact, .. } => self.expose(artifact),
                Activity::Proven { proof, .. } => self.expose(proof.artifact()),
                Activity::Receipt { receipt } => self.check_certificate(receipt),
                Activity::CandidateRequired { .. }
                | Activity::TransactionProposed { .. }
                | Activity::LeaderFinalized { .. }
                | Activity::LeaderFinalityUpdated { .. }
                | Activity::HistoryAccepted { .. }
                | Activity::Placed { .. }
                | Activity::CertificateRecorded { .. } => {}
            }
        }
    }

    pub(super) fn check_forward(&mut self, artifact: &Artifact<Bls<MinPk>, Digest>) {
        let Artifact::DaCertificate(certificate) = artifact else {
            panic!("only unplaced certificates use direct forwarding")
        };
        let profile = self.driver.runner.profile();
        let Role::Validator(local) = profile.role() else {
            unreachable!("World drives validators")
        };
        assert_ne!(
            profile.protocol().producer(certificate.header().chain()),
            Some(local),
            "producer bypassed durable publication"
        );

        // Threshold certificates hide the participants. Check any matching share
        // this replica contributed, without assuming the replica had to sign.
        let share = Artifact::DaVote(DaVote::new(
            certificate.header().clone(),
            threshold_share(local.get()),
        ));
        let id = share.id::<Sha256>();
        let oracle = &self.signature_oracle;
        if oracle.signing_events.contains_key(&id)
            || oracle
                .pending_signings
                .iter()
                .any(|pending| pending.artifacts.iter().any(|(signed, _)| *signed == id))
        {
            self.check_signature(local, &share);
        }
    }

    pub(super) fn expose(&mut self, artifact: &Artifact<Bls<MinPk>, Digest>) {
        let profile = self.driver.runner.profile();
        let Role::Validator(local) = profile.role() else {
            unreachable!("World drives validators")
        };
        let codec = profile.codec();
        let contribution = match artifact {
            Artifact::DaCertificate(certificate) => {
                if profile.protocol().producer(certificate.header().chain()) == Some(local)
                    && !self
                        .signature_oracle
                        .externally_injected
                        .contains(&artifact.id::<Sha256>())
                {
                    self.check_certificate(certificate);
                }
                return;
            }
            Artifact::Vqc(qc) if qc.novoters().iter().any(|signer| signer == local) => {
                SignRequest::NoVote {
                    round: qc.leader().round(),
                }
            }
            Artifact::Vqc(qc) => {
                let votes = qc
                    .expand_votes(qc.leader().digest::<Sha256>(), codec)
                    .unwrap();
                let conflicts = qc.conflicting_bodies().unwrap();
                let Some(vote) = local_vote(local, votes.into_iter().chain(conflicts)) else {
                    return;
                };
                SignRequest::Vote(vote)
            }
            Artifact::Lqc(qc) => {
                let votes = qc
                    .expand_votes(qc.leader().digest::<Sha256>(), codec)
                    .unwrap();
                let Some(vote) = local_vote(local, votes.into_iter()) else {
                    return;
                };
                SignRequest::Vote(vote)
            }
            // World obtains threshold nullifications from its peer resolver.
            Artifact::Nullification(_) => return,
            _ => {
                if artifact.signer() == Some(local) {
                    self.check_signature(local, artifact);
                }
                return;
            }
        };
        self.check_signature(local, &sign(&contribution, usize::from(local)));
    }

    fn check_certificate(&self, certificate: &DaCertificate<Bls<MinPk>, Digest>) {
        let header = certificate.header();
        let durable = self.driver.acknowledged_cursor;
        assert!(
            self.driver.runner.journal().iter().any(|event| {
                let Change::DaCertificateAdvanced { artifact, .. } = event.change() else {
                    return false;
                };
                let Artifact::DaCertificate(recorded) = artifact.as_ref() else {
                    unreachable!("certificate advance")
                };
                let recorded = recorded.header();
                event.cursor() <= durable
                    && (recorded == header
                        || (recorded.chain() == header.chain()
                            && recorded.height() > header.height()))
            }),
            "producer certificate escaped before its record was durable"
        );
    }

    fn check_signature(&mut self, local: Participant, artifact: &Artifact<Bls<MinPk>, Digest>) {
        let slot = match artifact {
            Artifact::TransactionBlock(block) => {
                SignatureSlot::TransactionBlock(block.header().chain(), block.header().height())
            }
            Artifact::DaVote(vote) => {
                SignatureSlot::DaVote(vote.header().chain(), vote.header().height())
            }
            Artifact::LeaderBlock(block) => SignatureSlot::Leader(block.view()),
            Artifact::Vote(vote) => SignatureSlot::Stance(vote.view()),
            Artifact::NoVote(vote) => SignatureSlot::Stance(vote.view()),
            Artifact::Nullify(vote) => SignatureSlot::Nullify(vote.view()),
            _ => unreachable!("only individual signatures have signing slots"),
        };
        let id = artifact.id::<Sha256>();
        let oracle = &mut self.signature_oracle;
        let Some(origin) = oracle.signing_events.get(&id) else {
            assert!(
                oracle.externally_injected.contains(&id),
                "same-key artifact {id:?} was neither locally signed nor fixture-injected"
            );
            return;
        };
        assert_eq!(sign(&origin.subject, usize::from(local)).id::<Sha256>(), id);
        assert!(origin.sign.get() <= origin.event_cursor.get());
        assert!(origin.event_cursor <= origin.covering_cursor);
        assert!(
            origin.covering_cursor <= self.driver.acknowledged_cursor,
            "signature escaped before its covering barrier: {id:?} at {:?}, acknowledged {:?}",
            origin.covering_cursor,
            self.driver.acknowledged_cursor
        );
        let prior = oracle.exposed_signatures.insert(slot, id);
        assert!(prior.is_none_or(|prior| prior == id));
    }
}

fn local_vote(
    local: Participant,
    mut votes: impl Iterator<Item = (Participant, VoteBody<Digest>)>,
) -> Option<VoteBody<Digest>> {
    votes
        .find(|(signer, _)| *signer == local)
        .map(|(_, vote)| vote)
}
