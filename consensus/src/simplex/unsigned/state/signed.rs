use super::*;

/// A peer's advertised floor can guide recovery but cannot establish finality.
#[derive(Clone, Debug, Default)]
pub(super) struct Peer {
    latest: View,
    sampled: View,
    answered: bool,
}

impl<D: Digest, F: Finalizer> CandidateState<D, F> {
    /// Returns the stored `Finalize` signatures in `state`, ordered by sender.
    fn signatures(&self, state: SignatureState) -> Vec<(Participant, &F::WireSignature)> {
        self.finalize
            .iter()
            .filter(|(_, (_, s))| *s == state)
            .map(|(&p, (sig, _))| (p, sig))
            .collect()
    }
}

impl<P, D, E, F> State<P, D, E, F>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
    E: Elector<Verifier<P, F>, Mode = Scheduled>,
{
    /// Ask at most one peer whose advertised floor stayed ahead for a full periodic interval.
    /// Start after the previous target even if newer hints arrived or our floor advanced.
    pub(super) fn recovery_target(&mut self) -> Option<Participant> {
        let floor = self.highest_finalized.view();
        let mut target = None;
        for i in (self.next_peer..self.peers.len()).chain(0..self.next_peer) {
            let peer = &mut self.peers[i];
            if target.is_none() && peer.sampled > floor {
                let sender = Participant::from_usize(i);
                if !self.blocked.contains(&sender) {
                    target = Some(sender);
                    self.next_peer = i + 1;
                }
            }
            peer.sampled = peer.latest;
            peer.answered = false;
        }
        target
    }

    /// Only the named peer answers. Use the current floor so a restored holder can reply
    /// before its first advertisement.
    pub fn have(
        &mut self,
        sender: Participant,
        round: Round,
        target: Option<Participant>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let Some(peer) = self.peers.get_mut(sender.get() as usize) else {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        };
        if sender == me
            || self.blocked.contains(&sender)
            || round.epoch() != self.epoch
            || round.view().get() == u64::MAX
        {
            return Vec::new();
        }
        peer.latest = round.view();
        // A lower advertisement can withdraw a hint. A fresh increase must wait for a tick.
        peer.sampled = peer.sampled.min(peer.latest);
        if target != Some(me) || round.view() >= self.highest_finalized.view() || peer.answered {
            return Vec::new();
        }
        peer.answered = true;
        let Some(certificate) = self.floor_cert.clone() else {
            return Vec::new();
        };
        vec![Output::SendFinalization {
            to: sender,
            finalization: Finalization {
                proposal: self.highest_finalized.proposal(),
                certificate,
            },
        }]
    }

    /// Install a newer signed floor, even if the peer replied to an earlier request.
    /// Check the proposal and parent before verifying the certificate. A proof carries
    /// no vote from the sender and implies no local certification result.
    pub fn finalization(
        &mut self,
        sender: Participant,
        finalization: Finalization<Verifier<P, F>, D>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        if self.verifier.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if self.me() == Some(sender) || self.blocked.contains(&sender) {
            return Vec::new();
        }
        let proposal = &finalization.proposal;
        if proposal.epoch() != self.epoch {
            return Vec::new();
        }
        let mut outputs = Vec::new();
        let view = proposal.view();
        let Certificate::Finalization {
            parent_id,
            certificate,
        } = &finalization.certificate
        else {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        };
        if view.is_zero() || view.get() == u64::MAX || proposal.parent >= view {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        }
        if view <= self.highest_finalized.view() {
            return outputs;
        }
        let candidate = Candidate::new(
            proposal.round,
            proposal.parent,
            *parent_id,
            proposal.payload,
        );
        let id = candidate.id();
        if !self.verifier.finalizer().verify_handover_certificate(
            &mut self.generator,
            &id,
            certificate,
        ) {
            self.block(sender, BlockReason::InvalidCertificate, &mut outputs);
            return outputs;
        }
        if let Some(cs) = self
            .views
            .get_mut(&view)
            .and_then(|vs| vs.candidates.get_mut(&id))
        {
            cs.is_finalized = true;
        }
        self.decide(candidate, finalization.certificate, &mut outputs);
        let _ = self.advance_views_and_settle(&mut outputs);
        self.evaluate_current_view(&mut outputs);
        outputs
    }

    /// R8 under the signed-finalize variant: looks for a certificate among the stored `Finalize`
    /// signatures of the candidate in `view` that is not finalized and holds a quorum of
    /// signatures not found invalid. A sender has one `Finalize` in a view and `2Q > n`, so at
    /// most one candidate qualifies.
    ///
    /// A quorum of verified signatures assembles at once. Otherwise, one quorum attempt runs.
    /// `Ok` returns an authenticated certificate. `Err` gives every pending signature a verdict
    /// and blocks each sender whose signature failed. A verified quorum after the verdicts
    /// assembles in the same step.
    pub(super) fn certificate_from_signatures(
        &mut self,
        view: View,
        outputs: &mut Vec<Output<P, D, F>>,
    ) -> Option<(Candidate<D>, Certificate<F::Certificate>)> {
        let id = self
            .views
            .get(&view)?
            .candidates
            .iter()
            .find_map(|(&id, cs)| {
                if cs.is_finalized || cs.finalize.len() < self.quorum {
                    return None;
                }
                let counted = cs
                    .finalize
                    .values()
                    .filter(|(_, state)| *state != SignatureState::Invalid)
                    .count();
                (counted >= self.quorum).then_some(id)
            })?;
        let cs = self.views.get(&view)?.candidates.get(&id)?;
        let candidate = cs.candidate.clone();
        let verified = cs.signatures(SignatureState::Verified);
        if verified.len() >= self.quorum {
            return Some(self.assemble_verified(candidate, verified));
        }
        let pending = cs.signatures(SignatureState::Pending);
        let (passed, failed) = match self.verifier.finalizer().optimistic_assemble(
            &mut self.generator,
            &id,
            &pending,
            &verified,
        ) {
            Ok(inner) => {
                let cert = Certificate::finalization(candidate.parent_id, inner);
                return Some((candidate, cert));
            }
            Err(verdicts) => verdicts,
        };
        let pending: Vec<Participant> = pending.into_iter().map(|(p, _)| p).collect();
        debug_assert!(
            pending
                .iter()
                .all(|p| passed.contains(p) || failed.contains(p)),
            "the inner scheme gives every pending signature a verdict"
        );
        let passed: BTreeSet<Participant> = passed.into_iter().collect();
        let cs = self.views.get_mut(&view)?.candidates.get_mut(&id)?;
        // The inner scheme gives every pending signature a verdict. A signature left without
        // one also becomes invalid, so that no attempt leaves a pending signature, but its
        // sender is not blocked because no check found it faulty.
        for signer in &pending {
            if let Some((_, state)) = cs.finalize.get_mut(signer) {
                *state = if passed.contains(signer) {
                    SignatureState::Verified
                } else {
                    SignatureState::Invalid
                };
            }
        }
        for sender in failed {
            self.block(sender, BlockReason::InvalidSignature, outputs);
        }
        let cs = self.views.get(&view)?.candidates.get(&id)?;
        let verified = cs.signatures(SignatureState::Verified);
        if verified.len() >= self.quorum {
            return Some(self.assemble_verified(candidate, verified));
        }
        None
    }

    /// Assembles a finalization certificate for `candidate` from a quorum of verified signatures.
    fn assemble_verified(
        &self,
        candidate: Candidate<D>,
        verified: Vec<(Participant, &F::WireSignature)>,
    ) -> (Candidate<D>, Certificate<F::Certificate>) {
        let inner = self
            .verifier
            .finalizer()
            .assemble(verified.into_iter().map(|(p, sig)| (p, sig.clone())))
            .expect("a quorum of verified Finalize signatures assembles");
        let cert = Certificate::finalization(candidate.parent_id, inner);
        (candidate, cert)
    }
}
