use super::{
    Verifier,
    verifier::{Batch, ProposalState},
    votes::{ObservedVote, Outcome, VoteTracker},
};
use crate::{
    Reporter,
    simplex::{
        actors::{offload::try_offload, span::ViewSpan},
        scheme::CertificateVerifier,
        types::{
            Activity, Certificate, ConflictingFinalize, ConflictingNotarize, Finalization, Kind,
            Notarization, Nullification, NullifyFinalize, Proposal, Subject, Vote,
        },
    },
    types::{Attributable, Participant, Round as Rnd},
};
use commonware_cryptography::{
    Digest,
    certificate::{Attestation, Attester},
};
use commonware_p2p::Blocker;
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, ordered::Quorum};
use rand::rngs::StdRng;
use rand_core::{CryptoRng, SeedableRng};
use std::{collections::BTreeSet, sync::Arc};
use tracing::{Span, info_span};

/// Per-view state for vote accumulation and certificate tracking.
pub struct Round<
    S: Attester,
    B: Blocker<Name = S::Name>,
    D: Digest,
    R: Reporter<Activity = Activity<S, D>>,
> {
    blocker: B,
    reporter: R,
    /// The verifier attempts to recover notarizations and finalizations only
    /// from votes for one proposal. It initially filters to the first proposal
    /// observed from the known leader. Independently authenticated proposal
    /// evidence is authoritative and switches the filter.
    verifier: Verifier<S, D>,
    /// At most one vote of each kind per signer.
    ///
    /// Includes locally constructed votes and network votes that may not be
    /// verified. Used for duplicate detection, conflict reporting, and
    /// proposal-switch recovery.
    votes: VoteTracker<S, D>,

    /// Whether we've already sent the selected proposal to the voter.
    proposal_sent: bool,

    /// Root span of the view, shared with the voter's round.
    ///
    /// Pending until the voter announces the view via an update.
    span: ViewSpan,
}

impl<
    S: Attester + CertificateVerifier<D>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    R: Reporter<Activity = Activity<S, D>>,
> Round<S, B, D, R>
{
    /// Creates a round that retains votes for certificate assembly.
    pub fn new(
        round: Rnd,
        scheme: Arc<S>,
        blocker: B,
        reporter: R,
        track_historical_votes: bool,
    ) -> Self {
        let votes = VoteTracker::new(scheme.participants().len(), track_historical_votes);
        Self::with_votes(round, scheme, blocker, reporter, votes)
    }

    /// Creates a round for a view this node skipped. Peers supply any
    /// certificate it needs, so votes are reported and deduplicated but never
    /// retained or assembled. Without retained votes, a sender is blocked only
    /// for a nullify/finalize pair or for changing its relation to the
    /// authoritative proposal, and no equivocation evidence is produced.
    pub fn skipped(round: Rnd, scheme: Arc<S>, blocker: B, reporter: R) -> Self {
        let votes = VoteTracker::skipped(scheme.participants().len());
        Self::with_votes(round, scheme, blocker, reporter, votes)
    }

    /// Creates a round over `votes`, which decides how its votes are tracked.
    fn with_votes(
        round: Rnd,
        scheme: Arc<S>,
        blocker: B,
        reporter: R,
        votes: VoteTracker<S, D>,
    ) -> Self {
        let quorum = scheme.participants().quorum::<N3f1>();
        Self {
            blocker,
            reporter,
            verifier: Verifier::new(round, scheme, quorum),
            votes,
            proposal_sent: false,
            span: ViewSpan::new(),
        }
    }

    /// Returns the root span of the view.
    pub fn span(&self) -> &Span {
        self.span.get()
    }

    /// Adopts the root span of the view from the voter.
    pub fn adopt_span(&mut self, span: Span) {
        self.span.adopt(span);
    }

    /// Closes the view's root span once the view is decided.
    ///
    /// The round is retained until it is no longer interesting, but its work no
    /// longer anchors a trace.
    pub fn close_span(&mut self) {
        self.span.close();
    }

    /// Returns true if we already have a certificate of `kind` for this view.
    pub const fn has_certificate(&self, kind: Kind) -> bool {
        self.verifier.has_certificate(kind)
    }

    /// Shrinks a verified inbound certificate using matching local votes with zero delay.
    ///
    /// ```text
    ///   verified inbound cert
    ///        |
    ///        +--> !can_shrink_certificate? -> return immediately (zero work)
    ///        |
    ///        v  take matching (pending, verified) from Verifier
    ///           + recover filtered votes from VoteTracker on leader equivocation
    ///        |
    ///        +--> pending empty?  -> run inline (no offload)
    ///        +-- pending present? -> offload verify of smaller candidates only
    ///        |
    ///        v
    ///   (shrunk cert, invalid pending signers to block) -> record_certificate -> voter
    /// ```
    ///
    /// Returns the (possibly smaller) certificate and any pending signers found invalid while
    /// checking candidate replacements. Call before [`Self::record_certificate`].
    pub async fn shrink_certificate<E: CryptoRng>(
        &mut self,
        rng: &mut E,
        strategy: &impl Strategy,
        certificate: Certificate<S, D>,
    ) -> (Certificate<S, D>, Vec<Participant>) {
        let scheme = self.verifier.scheme();
        let can_shrink = match &certificate {
            Certificate::Notarization(n) => scheme.can_shrink_certificate::<D>(
                Subject::Notarize {
                    proposal: &n.proposal,
                },
                &n.certificate,
            ),
            Certificate::Nullification(n) => scheme
                .can_shrink_certificate::<D>(Subject::Nullify { round: n.round }, &n.certificate),
            Certificate::Finalization(f) => scheme.can_shrink_certificate::<D>(
                Subject::Finalize {
                    proposal: &f.proposal,
                },
                &f.certificate,
            ),
        };
        if !can_shrink {
            return (certificate, Vec::new());
        }

        // Take matching votes from the verifier before record_certificate drops them.
        let (mut pending, verified) = self.verifier.take_for_shrink(&certificate);

        // If an equivocating leader previously selected a different proposal, matching votes
        // were filtered out of the verifier while VoteTracker still holds them.
        let collect_filtered = |iter: &mut dyn Iterator<Item = &Attestation<S>>,
                                pending: &mut Vec<Attestation<S>>,
                                verified: &[Attestation<S>]| {
            let mut seen: BTreeSet<Participant> = verified
                .iter()
                .chain(pending.iter())
                .map(|a| a.signer)
                .collect();
            for att in iter {
                if seen.insert(att.signer) {
                    pending.push(att.clone());
                }
            }
        };
        match &certificate {
            Certificate::Notarization(n) if matches!(self.verifier.proposal(), Some(p) if p != &n.proposal) =>
            {
                let mut iter = self
                    .votes
                    .iter_notarizes()
                    .filter(|v| v.proposal == n.proposal)
                    .map(|v| &v.attestation);
                collect_filtered(&mut iter, &mut pending, &verified);
            }
            Certificate::Finalization(f) if matches!(self.verifier.proposal(), Some(p) if p != &f.proposal) =>
            {
                let mut iter = self
                    .votes
                    .iter_finalizes()
                    .filter(|v| v.proposal == f.proposal)
                    .map(|v| &v.attestation);
                collect_filtered(&mut iter, &mut pending, &verified);
            }
            _ => {}
        }

        let scheme = Arc::clone(self.verifier.scheme());
        if pending.is_empty() {
            return run_shrink(
                scheme.as_ref(),
                rng,
                certificate,
                pending,
                verified,
                strategy,
            );
        }

        let len = pending.len();
        let span = info_span!(
            parent: self.span(),
            "simplex.batcher.shrink_certificate",
            kind = %certificate.kind(),
        );
        let mut rng = StdRng::from_rng(rng);
        let outcome = try_offload(len, span, strategy, move |strategy| {
            let (cert, invalid) = run_shrink(
                scheme.as_ref(),
                &mut rng,
                certificate,
                pending,
                verified,
                &strategy,
            );
            if invalid.is_empty() {
                Ok((cert, invalid))
            } else {
                Err((cert, invalid))
            }
        })
        .await;
        match outcome {
            Ok(result) | Err(result) => result,
        }
    }

    /// Records a verified certificate.
    ///
    /// Completes its verifier phase and applies the configured vote retention
    /// policy. A notarization or finalization also establishes authoritative
    /// proposal evidence. Returns `true` when a notarization selects a new proposal,
    /// making buffered finalize votes eligible for processing.
    pub fn record_certificate(&mut self, certificate: &Certificate<S, D>) -> bool {
        let process_votes = match certificate {
            Certificate::Notarization(notarization) => {
                self.set_authoritative_proposal(&notarization.proposal, Some(Kind::Notarization))
            }
            Certificate::Finalization(finalization) => {
                // A finalization may replace the leader-selected proposal. Its certificate
                // completes finalization, while matching notarizes filtered by the conflicting
                // leader proposal are restored so a later notarization can still shrink.
                self.set_authoritative_proposal(&finalization.proposal, Some(Kind::Finalization));
                false
            }
            Certificate::Nullification(_) => false,
        };
        self.verifier.record_certificate(certificate.kind());
        self.release_votes(certificate.kind());
        process_votes
    }

    /// Applies the configured retention policy to a certified vote phase.
    fn release_votes(&mut self, kind: Kind) {
        match kind {
            Kind::Notarization => {
                let proposal = self
                    .verifier
                    .proposal()
                    .expect("notarization must establish a proposal");
                self.votes.release_notarizes(proposal);
            }
            Kind::Nullification => self.votes.release_nullifies(),
            Kind::Finalization => {
                let proposal = self
                    .verifier
                    .proposal()
                    .expect("finalization must establish a proposal");
                self.votes.release_finalizes(proposal);
            }
        }
    }

    /// Records and reports a vote after source-specific admission checks.
    ///
    /// Retained votes are forwarded to the verifier for certificate assembly.
    /// Compacted phases preserve duplicate suppression and proposal forwarding
    /// without recreating their released vote maps.
    pub(super) fn accept_vote(&mut self, message: Vote<S, D>, constructed: bool) -> Outcome {
        if constructed && let Vote::Finalize(finalize) = &message {
            // The voter only constructs a finalize after independently
            // authenticating the proposal.
            self.set_authoritative_proposal(&finalize.proposal, None);
        }

        let retained = match self.votes.record(&message, self.verifier.proposal()) {
            Outcome::Added { retained } => retained,
            Outcome::Duplicate { retained } => {
                if constructed && retained {
                    // Nullify is reconstructed for each retry. Notarize and finalize
                    // are one-shot local actions, so constructing either twice is a bug.
                    match &message {
                        Vote::Notarize(_) => panic!("duplicate notarize"),
                        Vote::Nullify(_) => {}
                        Vote::Finalize(_) => panic!("duplicate finalize"),
                    }
                }
                return Outcome::Duplicate { retained };
            }
            Outcome::Conflicting => {
                assert!(!constructed, "conflicting constructed vote");
                return Outcome::Conflicting;
            }
        };

        // Retained votes are signer-unique and contribute to certificate
        // assembly. Compacted phases preserve only signer facts, so new activity
        // is reported without forwarding the full vote to the verifier.
        let verifier_message = retained.then(|| message.clone());
        let activity = match message {
            Vote::Notarize(notarize) => Activity::Notarize(notarize),
            Vote::Nullify(nullify) => Activity::Nullify(nullify),
            Vote::Finalize(finalize) => Activity::Finalize(finalize),
        };
        self.reporter.report(activity);
        if let Some(message) = verifier_message {
            self.verifier.add(message, constructed);
        }
        Outcome::Added { retained }
    }

    /// Makes an independently authenticated proposal authoritative, restoring
    /// tracked votes for incomplete phases filtered by a conflicting leader proposal.
    ///
    /// Returns whether the selected proposal changed.
    fn set_authoritative_proposal(
        &mut self,
        proposal: &Proposal<D>,
        completing: Option<Kind>,
    ) -> bool {
        let update = self
            .verifier
            .set_proposal(ProposalState::Certificate(proposal.clone()));
        if update.replaced {
            // Matching tracked votes are unverified network votes filtered by the conflicting
            // leader proposal. Constructed finalizes establish the proposal before entering the
            // tracker.
            if completing != Some(Kind::Notarization)
                && !self.verifier.has_certificate(Kind::Notarization)
            {
                for notarize in self
                    .votes
                    .iter_notarizes()
                    .filter(|notarize| &notarize.proposal == proposal)
                {
                    self.verifier.add(Vote::Notarize(notarize.clone()), false);
                }
            }
            if completing != Some(Kind::Finalization)
                && !self.verifier.has_certificate(Kind::Finalization)
            {
                for finalize in self
                    .votes
                    .iter_finalizes()
                    .filter(|finalize| &finalize.proposal == proposal)
                {
                    self.verifier.add(Vote::Finalize(finalize.clone()), false);
                }
            }
        }
        update.changed
    }

    /// Adds a vote from the network to this round's verifier.
    pub fn add_network(&mut self, sender: S::Name, message: Vote<S, D>) -> bool {
        // Check if sender is a participant
        let Some(index) = self.verifier.participants().index(&sender) else {
            commonware_p2p::block!(self.blocker, sender, "unknown participant");
            return false;
        };

        // Attempt to reserve
        match message {
            Vote::Notarize(notarize) => {
                // Verify sender is signer
                if index != notarize.signer() {
                    commonware_p2p::block!(self.blocker, sender, "notarize signer mismatch");
                    return false;
                }

                // Try to reserve
                match self.votes.notarize(index) {
                    Some(previous) => {
                        if previous.proposal != notarize.proposal {
                            let activity = ConflictingNotarize::new(previous.clone(), notarize);
                            self.reporter
                                .report(Activity::ConflictingNotarize(activity));
                            commonware_p2p::block!(self.blocker, sender, "conflicting notarize");
                        } else if previous != &notarize {
                            commonware_p2p::block!(self.blocker, sender, "invalid signature");
                        }
                        false
                    }
                    None => match self.accept_vote(Vote::Notarize(notarize), false) {
                        Outcome::Added { .. } => true,
                        Outcome::Duplicate { .. } => false,
                        Outcome::Conflicting => {
                            commonware_p2p::block!(self.blocker, sender, "conflicting notarize");
                            false
                        }
                    },
                }
            }
            Vote::Nullify(nullify) => {
                // Verify sender is signer
                if index != nullify.signer() {
                    commonware_p2p::block!(self.blocker, sender, "nullify signer mismatch");
                    return false;
                }

                // Check if finalized
                if let Some(previous) = self.votes.saw_finalize(index) {
                    if let ObservedVote::Retained(previous) = previous {
                        let activity = NullifyFinalize::new(nullify, previous.clone());
                        self.reporter.report(Activity::NullifyFinalize(activity));
                    }
                    commonware_p2p::block!(self.blocker, sender, "nullify after finalize");
                    return false;
                }

                // Try to reserve
                match self.votes.nullify(index) {
                    Some(previous) => {
                        if previous != &nullify {
                            commonware_p2p::block!(self.blocker, sender, "conflicting nullify");
                        }
                        false
                    }
                    None => match self.accept_vote(Vote::Nullify(nullify), false) {
                        Outcome::Added { .. } => true,
                        Outcome::Duplicate { .. } => false,
                        Outcome::Conflicting => {
                            unreachable!("nullify votes do not carry proposals")
                        }
                    },
                }
            }
            Vote::Finalize(finalize) => {
                // Verify sender is signer
                if index != finalize.signer() {
                    commonware_p2p::block!(self.blocker, sender, "finalize signer mismatch");
                    return false;
                }

                // Check if nullified
                if let Some(previous) = self.votes.saw_nullify(index) {
                    if let ObservedVote::Retained(previous) = previous {
                        let activity = NullifyFinalize::new(previous.clone(), finalize);
                        self.reporter.report(Activity::NullifyFinalize(activity));
                    }
                    commonware_p2p::block!(self.blocker, sender, "finalize after nullify");
                    return false;
                }

                // Try to reserve
                match self.votes.finalize(index) {
                    Some(previous) => {
                        if previous.proposal != finalize.proposal {
                            let activity = ConflictingFinalize::new(previous.clone(), finalize);
                            self.reporter
                                .report(Activity::ConflictingFinalize(activity));
                            commonware_p2p::block!(self.blocker, sender, "conflicting finalize");
                        } else if previous != &finalize {
                            commonware_p2p::block!(self.blocker, sender, "invalid signature");
                        }
                        false
                    }
                    None => match self.accept_vote(Vote::Finalize(finalize), false) {
                        Outcome::Added { .. } => true,
                        Outcome::Duplicate { .. } => false,
                        Outcome::Conflicting => {
                            commonware_p2p::block!(self.blocker, sender, "conflicting finalize");
                            false
                        }
                    },
                }
            }
        }
    }

    /// Sets the leader for this view. If the leader's notarize has already
    /// been received, this will also set the leader's proposal (filtering out
    /// votes for other proposals).
    pub fn set_leader(&mut self, leader: Participant) {
        // Certification drops the verifier's buffered notarizes, so read an
        // uncertified leader vote from the tracker.
        self.verifier
            .set_leader(leader, self.votes.notarize(leader));
    }

    /// Returns the proposal to forward to the voter, marking it sent (at most
    /// once per round). Returns `None` if we already forwarded one, the
    /// proposal is unknown, or the known leader is us.
    pub fn try_forward_proposal(&mut self, me: Participant) -> Option<Proposal<D>> {
        if self.proposal_sent {
            return None;
        }
        let proposal = self.verifier.proposal()?;
        if self.verifier.leader() == Some(me) {
            return None;
        }
        let proposal = proposal.clone();
        self.proposal_sent = true;
        Some(proposal)
    }

    /// Attempts to construct a certificate from the first ready kind (notarizes,
    /// nullifies, then finalizes), recording it before returning it to the caller.
    ///
    /// Once polled, construction moves the buffered votes into the worker. Do not
    /// cancel unless the round will also be discarded.
    pub async fn try_construct<E: CryptoRng>(
        &mut self,
        rng: &mut E,
        strategy: &impl Strategy,
    ) -> Option<Batch<Certificate<S, D>>> {
        let result = if let Some(result) = self
            .verifier
            .try_construct_notarization(rng, strategy)
            .await
        {
            result
        } else if let Some(result) = self
            .verifier
            .try_construct_nullification(rng, strategy)
            .await
        {
            result
        } else {
            self.verifier
                .try_construct_finalization(rng, strategy)
                .await?
        };
        if let Some(certificate) = &result.certificate {
            self.record_certificate(certificate);
        }
        Some(result)
    }

    /// Returns whether `signer` has a nullify vote.
    pub fn has_nullify(&self, signer: Participant) -> bool {
        self.votes.has_nullify(signer)
    }

    /// Returns whether `participant` has not voted for `proposal` locally.
    ///
    /// Uses tracker membership, including compact state, because verification stops
    /// after the first quorum. Matching votes received later still inform forwarding.
    ///
    /// Both notarize and finalize votes are checked: a participant who sent
    /// either for the same proposal already has the block and does not need
    /// it forwarded. Votes for a conflicting proposal are treated as missing
    /// because those peers still need the winning block forwarded.
    pub fn is_missing_voter(&self, proposal: &Proposal<D>, participant: Participant) -> bool {
        if self.votes.has_notarize_for(participant, proposal) {
            return false;
        }

        !self.votes.has_finalize_for(participant, proposal)
    }

    /// Returns participant indices for which [`Self::is_missing_voter`] is true.
    pub fn missing_voters(&self, proposal: &Proposal<D>) -> Vec<Participant> {
        (0..self.verifier.participants().len())
            .map(Participant::from_usize)
            .filter(|&p| self.is_missing_voter(proposal, p))
            .collect()
    }
}

fn run_shrink<S, D, R>(
    scheme: &S,
    rng: &mut R,
    certificate: Certificate<S, D>,
    pending: Vec<Attestation<S>>,
    verified: Vec<Attestation<S>>,
    strategy: &impl Strategy,
) -> (Certificate<S, D>, Vec<Participant>)
where
    S: Attester + CertificateVerifier<D>,
    D: Digest,
    R: CryptoRng,
{
    match certificate {
        Certificate::Notarization(n) => {
            let (certificate, invalid) = scheme.shrink_certificate::<_, D, _, _>(
                rng,
                Subject::Notarize {
                    proposal: &n.proposal,
                },
                n.certificate,
                pending,
                verified.iter(),
                strategy,
            );
            (
                Certificate::Notarization(Notarization {
                    proposal: n.proposal,
                    certificate,
                }),
                invalid,
            )
        }
        Certificate::Nullification(n) => {
            let (certificate, invalid) = scheme.shrink_certificate::<_, D, _, _>(
                rng,
                Subject::Nullify { round: n.round },
                n.certificate,
                pending,
                verified.iter(),
                strategy,
            );
            (
                Certificate::Nullification(Nullification {
                    round: n.round,
                    certificate,
                }),
                invalid,
            )
        }
        Certificate::Finalization(f) => {
            let (certificate, invalid) = scheme.shrink_certificate::<_, D, _, _>(
                rng,
                Subject::Finalize {
                    proposal: &f.proposal,
                },
                f.certificate,
                pending,
                verified.iter(),
                strategy,
            );
            (
                Certificate::Finalization(Finalization {
                    proposal: f.proposal,
                    certificate,
                }),
                invalid,
            )
        }
    }
}
