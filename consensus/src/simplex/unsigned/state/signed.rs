use super::*;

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
    E: Elector<Scheme<P, F>, Mode = Scheduled>,
{
    /// Handles `Have(round)` from `sender` (signed-finalize variant only).
    ///
    /// When the view of `round` is below the floor view held at the last periodic tick, sends
    /// the current floor certificate to `sender`, at most once for each peer and tick.
    pub fn have(&mut self, sender: Participant, round: Round) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        let Some(me) = self.scheme.me() else {
            return Vec::new();
        };
        if self.scheme.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if sender == me.index()
            || self.blocked.contains(&sender)
            || round.epoch() != self.epoch
            || round.view() >= self.held
            || !self.answered.insert(sender)
        {
            return Vec::new();
        }
        let Some(certificate) = self.floor_cert.clone() else {
            // A floor above genesis always holds its certificate, and held is at most the floor.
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

    /// Handles a finalization certificate that `sender` handed over (signed-finalize variant
    /// only).
    ///
    /// The node drops a certificate from another epoch. In its own epoch it blocks the sender of a
    /// receipt, a proposal at view zero or the last view, or a proposal whose parent view is at or
    /// above its view. It drops a structurally valid certificate at or below the floor. Above the
    /// floor it verifies once and blocks the sender if verification fails. A valid certificate
    /// moves the floor. It credits no sender with a vote and implies no certify result.
    pub fn finalization(
        &mut self,
        sender: Participant,
        finalization: Finalization<Scheme<P, F>, D>,
    ) -> Vec<Output<P, D, F>> {
        if !self.started || !F::TRANSFER.finalizations() {
            return Vec::new();
        }
        if self.scheme.participants().key(sender).is_none() {
            return vec![Output::Block {
                sender,
                reason: BlockReason::UnknownParticipant,
            }];
        }
        if self.scheme.me().is_some_and(|me| me.index() == sender) || self.blocked.contains(&sender)
        {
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
        if !self.scheme.finalizer().verify_handover_certificate(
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
                let counted = cs
                    .finalize
                    .values()
                    .filter(|(_, state)| *state != SignatureState::Invalid)
                    .count();
                (!cs.is_finalized && counted >= self.quorum).then_some(id)
            })?;
        let cs = self.views.get(&view)?.candidates.get(&id)?;
        let candidate = cs.candidate.clone();
        let verified = cs.signatures(SignatureState::Verified);
        if verified.len() >= self.quorum {
            return Some(self.assemble_verified(candidate, verified));
        }
        let pending = cs.signatures(SignatureState::Pending);
        let (passed, failed) = match self.scheme.finalizer().optimistic_assemble(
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
            .scheme
            .finalizer()
            .assemble(verified.into_iter().map(|(p, sig)| (p, sig.clone())))
            .expect("a quorum of verified Finalize signatures assembles");
        let cert = Certificate::finalization(candidate.parent_id, inner);
        (candidate, cert)
    }
}
