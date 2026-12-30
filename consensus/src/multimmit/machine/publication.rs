//! Publication discharges: the protocol facts that retire queued publications.

use super::{
    durability::{
        Discharge, DischargeKind, DurableEffect, EffectId, OutboxEntry, Publication, ReplayError,
        SignEffect, SignRequest, TransitionReason,
    },
    reducer::machine::Machine,
};
use crate::{
    Viewable,
    multimmit::{
        scheme::Scheme,
        types::{Artifact, ChainId},
    },
    types::{Height, View},
};
use commonware_cryptography::Hasher;

/// Outstanding DA publications per pipeline-window slot of a chain: a block, a DA vote, and a DA
/// certificate.
const DA_PUBLICATIONS_PER_SLOT: usize = 3;

/// Outstanding own-message publications per retained view: a leader block, a vote or no-vote, a
/// nullify share, and an L-QC.
const OWN_MESSAGES_PER_VIEW: usize = 4;

/// Outstanding discharges per bounded family, or the bound on them.
pub(crate) struct ObligationCounts {
    /// DA duties, by chain index.
    ///
    /// Each chain has its own bound, so a chain whose duties cannot retire (its certificates are
    /// late or lost) holds back signing for that chain alone.
    pub(crate) da: Vec<usize>,
    /// Own-message duties across every retained view.
    pub(crate) own_messages: usize,
}

/// A durable protocol fact evaluated against queued discharges.
#[derive(Copy, Clone)]
enum Successor {
    /// No new fact: discharges are evaluated against the durable state alone.
    Current,
    /// A DA certificate at this height on this chain.
    Da(ChainId, Height),
    /// A durable exit from this view.
    Exit(View),
    /// A retention floor raised to this view.
    Floor(View),
    /// A durable exit from `exited` that raises the retention floor to `floor`. `nullified`
    /// says whether the exit proof is a nullification.
    Advance {
        floor: View,
        exited: View,
        nullified: bool,
    },
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Returns the most outstanding discharges each bounded family may hold.
    ///
    /// Own messages are counted from the durable retired view. The retained window is therefore the
    /// larger of this profile's view retention and the views the durable state still holds below
    /// the current one. The two agree in steady state. After a restart with a smaller view
    /// retention, the durable window is larger until the next exit compacts it.
    ///
    /// A floor retires the messages of the views below it but not of its own view, since an L-QC
    /// that sets the floor is still published. The duties therefore span the retired view through
    /// the current one, one view more than the window.
    ///
    /// DA duties are bounded per chain, at three per slot of its pipeline window.
    pub(crate) fn obligation_family_bounds(&self) -> ObligationCounts {
        let da = self
            .profile
            .protocol()
            .chain_limits()
            .iter()
            .map(|limits| {
                (limits.pipeline_window() as usize).saturating_mul(DA_PUBLICATIONS_PER_SLOT)
            })
            .collect();
        let durable_window = self
            .durable
            .state
            .view
            .get()
            .saturating_sub(self.durable.state.retired_view.get())
            .saturating_sub(1);
        let retained_views =
            usize::try_from(self.profile.view_retention().get().max(durable_window))
                .ok()
                .and_then(|retention| retention.checked_add(2))
                .unwrap_or(usize::MAX);
        let own_messages = retained_views.saturating_mul(OWN_MESSAGES_PER_VIEW);
        ObligationCounts { da, own_messages }
    }

    /// Returns whether queuing `discharges` keeps every family within its bound.
    ///
    /// Outstanding duties count the queued publications and the signing reservations whose signed
    /// items will become publications. A reservation leaves the count when its signing completes,
    /// before its publication enters it, so a reservation that fits leaves room for its
    /// publication.
    pub(super) fn discharges_fit(&self, discharges: &[Discharge]) -> bool {
        self.family_fits(discharges.iter().map(|discharge| discharge.until()))
    }

    /// Returns whether reserving `sign` keeps every family within its bound once its items are
    /// signed and published.
    pub(super) fn sign_fits(&self, sign: &SignEffect<S, H::Digest>) -> bool {
        self.family_fits(
            sign.requests()
                .iter()
                .filter_map(|request| self.request_discharge(request)),
        )
    }

    /// Returns the duty an item signed for `request` will carry, or `None` when its fact already
    /// holds. It matches the duty [`Self::discharge_kind`] derives from the signed item.
    fn request_discharge(&self, request: &SignRequest<S, H::Digest>) -> Option<DischargeKind> {
        let certified = |chain| {
            self.durable
                .state
                .certified_height(chain)
                .unwrap_or_default()
        };
        match request {
            SignRequest::TransactionBlock(header) => {
                let (chain, height) = (header.chain(), header.height());
                (certified(chain) < height)
                    .then_some(DischargeKind::BlockCertifiedAtLeast { chain, height })
            }
            SignRequest::DaVote(block) => {
                let (chain, height) = (block.header().chain(), block.header().height());
                (certified(chain) < height)
                    .then_some(DischargeKind::VoteCertifiedAtLeast { chain, height })
            }
            SignRequest::LeaderBlock(proposal) => {
                self.own_message_discharge(proposal.block().view())
            }
            SignRequest::Vote(body) => self.own_message_discharge(body.view()),
            SignRequest::NoVote { round } | SignRequest::Nullify { round } => {
                self.own_message_discharge(round.view())
            }
        }
    }

    /// Returns how many more DA duties each chain's family admits, by chain index.
    ///
    /// A DA vote carries at most one duty, so this many more votes fit on the chain. With a carry
    /// horizon, the credit of a chain other than a payment chain is also capped at the heights
    /// between its DA safety height and its safe ordered height plus the horizon.
    pub(super) fn da_credit(&self) -> Vec<usize> {
        let bounds = self.obligation_family_bounds();
        let Some(counts) = self.obligation_counts(core::iter::empty()) else {
            return vec![0; bounds.da.len()];
        };
        let mut credit: Vec<usize> = bounds
            .da
            .iter()
            .zip(&counts.da)
            .map(|(bound, count)| bound.saturating_sub(*count))
            .collect();
        if let Some(horizon) = self.profile.carry_horizon() {
            let horizon = horizon as u64;
            for (index, room) in credit.iter_mut().enumerate() {
                let chain = ChainId::new(index as u32);
                if self.profile.protocol().payment_chain(chain) {
                    continue;
                }
                let max_height = self.durable.safe_ordered_heights[index]
                    .get()
                    .saturating_add(horizon);
                let safe = self.durable.state.da_safety_heights[index].get();
                let carry_room =
                    usize::try_from(max_height.saturating_sub(safe)).unwrap_or(usize::MAX);
                *room = (*room).min(carry_room);
            }
        }
        credit
    }

    /// Returns whether the outstanding duties plus `added` fit every family bound.
    fn family_fits(&self, added: impl Iterator<Item = DischargeKind>) -> bool {
        let bounds = self.obligation_family_bounds();
        self.obligation_counts(added).is_some_and(|counts| {
            counts.own_messages <= bounds.own_messages
                && counts
                    .da
                    .iter()
                    .zip(&bounds.da)
                    .all(|(count, bound)| count <= bound)
        })
    }

    /// Returns the outstanding duties plus `added`, or `None` when one names a chain outside the
    /// epoch.
    fn obligation_counts(
        &self,
        added: impl Iterator<Item = DischargeKind>,
    ) -> Option<ObligationCounts> {
        let chains = self.profile.protocol().chain_limits().iter().count();
        let mut counts = ObligationCounts {
            da: vec![0; chains],
            own_messages: 0,
        };

        // A batch can outlive its certified items. Family limits count outstanding duties, and the
        // artifact cache separately bounds every payload the whole batch retains.
        let queued = self
            .durable
            .state
            .outbox
            .values()
            .flat_map(OutboxEntry::discharges)
            .map(|discharge| discharge.until());
        let reserved = self
            .durable
            .state
            .signing_reservations
            .values()
            .flat_map(|sign| sign.requests())
            .filter_map(|request| self.request_discharge(request));
        for until in queued
            .chain(reserved)
            .chain(added)
            .filter(|until| !self.discharge_satisfied(*until, Successor::Current))
        {
            match until {
                DischargeKind::BlockCertifiedAtLeast { chain, .. }
                | DischargeKind::VoteCertifiedAtLeast { chain, .. }
                | DischargeKind::CertificateSupersededAbove { chain, .. } => {
                    let count = counts.da.get_mut(chain.index())?;
                    *count = count.saturating_add(1);
                }

                // Exit publications are already bounded by the durable outbox. Their proofs may
                // outlive compacted forwarding history until a higher exit replaces them.
                DischargeKind::ExitReplacedAfter { .. } => {}
                DischargeKind::ViewRetired { .. } => {
                    counts.own_messages = counts.own_messages.saturating_add(1);
                }
            }
        }
        Some(counts)
    }

    /// Returns the fact that ends the publication of `artifact`, or `None` when it already holds.
    fn discharge_kind(&self, artifact: &Artifact<S, H::Digest>) -> Option<DischargeKind> {
        let certified = |chain| {
            self.durable
                .state
                .certified_height(chain)
                .unwrap_or_default()
        };
        match artifact {
            Artifact::TransactionBlock(block) => {
                let (chain, height) = (block.header().chain(), block.header().height());
                (certified(chain) < height)
                    .then_some(DischargeKind::BlockCertifiedAtLeast { chain, height })
            }
            Artifact::DaVote(vote) => {
                let (chain, height) = (vote.header().chain(), vote.header().height());
                (certified(chain) < height)
                    .then_some(DischargeKind::VoteCertifiedAtLeast { chain, height })
            }
            Artifact::DaCertificate(certificate) => {
                let (chain, height) = (certificate.header().chain(), certificate.header().height());
                (certified(chain) <= height)
                    .then_some(DischargeKind::CertificateSupersededAbove { chain, height })
            }
            Artifact::Vqc(certificate) => Some(DischargeKind::ExitReplacedAfter {
                view: certificate.view(),
            }),
            Artifact::Nullification(certificate) => Some(DischargeKind::ExitReplacedAfter {
                view: certificate.view(),
            }),
            Artifact::LeaderBlock(block) => self.own_message_discharge(block.view()),
            Artifact::Vote(vote) => self.own_message_discharge(vote.view()),
            Artifact::NoVote(vote) => self.own_message_discharge(vote.view()),
            Artifact::Nullify(vote) => self.own_message_discharge(vote.view()),
            Artifact::Lqc(certificate) => self.own_message_discharge(certificate.view()),
        }
    }

    /// Returns the discharge of an own message in `view`, or `None` once the durably retired
    /// view covers it.
    ///
    /// It uses the durable floor, not the profile's view retention, so replay reaches the same
    /// decision after the view retention changes across a restart.
    fn own_message_discharge(&self, view: View) -> Option<DischargeKind> {
        (self.durable.state.retired_view <= view && !self.view_nullified(view, Successor::Current))
            .then_some(DischargeKind::ViewRetired { view })
    }

    /// Returns whether `view` was exited through a nullification, durably or by `successor`.
    ///
    /// Under the fault bound a nullification and an L-QC never form in one view, so the view's
    /// leader can never be finalized, and the nullification supersedes every share that could
    /// have formed either certificate. This node forwards the nullification and its resolver
    /// serves it, so publishing its own messages for the view helps no peer.
    fn view_nullified(&self, view: View, successor: Successor) -> bool {
        matches!(successor, Successor::Advance { exited, nullified: true, .. } if exited == view)
            || matches!(
                self.durable
                    .state
                    .exits
                    .get(&view)
                    .map(|proof| proof.as_ref()),
                Some(Artifact::Nullification(_))
            )
    }

    /// Returns the discharges of `publication`'s outstanding items, in item order, or `None`
    /// when no item is outstanding.
    pub(super) fn discharges(
        &self,
        publication: &Publication<S, H::Digest>,
    ) -> Option<Vec<Discharge>> {
        let discharges = match publication {
            Publication::Propose(proposal) => self
                .own_message_discharge(proposal.block().view())
                .map(|until| Discharge::new(0, until))
                .into_iter()
                .collect(),
            Publication::Broadcast(_) | Publication::Send(_) => publication
                .artifacts()
                .enumerate()
                .filter_map(|(item, artifact)| {
                    let item = u32::try_from(item).ok()?;
                    let until = self.discharge_kind(artifact)?;
                    Some(Discharge::new(item, until))
                })
                .collect::<Vec<_>>(),
        };
        (!discharges.is_empty()).then_some(discharges)
    }

    /// Returns whether `until` holds in the durable state extended by `successor`.
    fn discharge_satisfied(&self, until: DischargeKind, successor: Successor) -> bool {
        let certified = |chain: ChainId| match successor {
            Successor::Da(successor, height) if successor == chain => height,
            _ => self
                .durable
                .state
                .certified_height(chain)
                .unwrap_or_default(),
        };
        match until {
            DischargeKind::BlockCertifiedAtLeast { chain, height }
            | DischargeKind::VoteCertifiedAtLeast { chain, height } => certified(chain) >= height,
            DischargeKind::CertificateSupersededAbove { chain, height } => {
                certified(chain) > height
            }
            DischargeKind::ExitReplacedAfter { view } => {
                matches!(successor, Successor::Exit(exit) if exit > view)
            }
            DischargeKind::ViewRetired { view } => {
                let floor = match successor {
                    Successor::Floor(floor) | Successor::Advance { floor, .. } => floor,
                    _ => self.durable.state.retired_view,
                };
                floor > view || self.view_nullified(view, successor)
            }
        }
    }

    /// Returns the queued publications whose every discharge holds given `successor`.
    fn obligations_satisfied(&self, successor: Successor) -> Vec<EffectId> {
        self.durable
            .state
            .outbox
            .iter()
            .filter_map(|(id, entry)| {
                entry
                    .discharges()
                    .iter()
                    .all(|discharge| self.discharge_satisfied(discharge.until(), successor))
                    .then_some(*id)
            })
            .collect()
    }

    pub(super) fn obligations_retired_by_da(
        &self,
        chain: ChainId,
        height: Height,
    ) -> Vec<EffectId> {
        self.obligations_satisfied(Successor::Da(chain, height))
    }

    pub(super) fn obligations_retired_by_exit(&self, view: View) -> Vec<EffectId> {
        self.obligations_satisfied(Successor::Exit(view))
    }

    pub(super) fn obligations_retired_by_floor(&self, floor: View) -> Vec<EffectId> {
        self.obligations_satisfied(Successor::Floor(floor))
    }

    /// Returns the publications retired by exiting `exited` through `proof` and raising the
    /// retention floor to `floor`.
    pub(super) fn obligations_retired_by_advance(
        &self,
        floor: View,
        exited: View,
        proof: &Artifact<S, H::Digest>,
    ) -> Vec<EffectId> {
        self.obligations_satisfied(Successor::Advance {
            floor,
            exited,
            nullified: matches!(proof, Artifact::Nullification(_)),
        })
    }

    /// Queues `publication` with its outstanding discharges when they fit their family bounds.
    pub(super) fn install_publication(
        &mut self,
        id: EffectId,
        publication: Publication<S, H::Digest>,
    ) -> bool {
        let Some(discharges) = self.discharges(&publication) else {
            return false;
        };
        if !self.discharges_fit(&discharges) {
            return false;
        }
        publication.visit_retained(|item| self.retain_history(item));
        self.durable
            .state
            .outbox
            .insert(id, OutboxEntry::new(publication, discharges))
            .is_none()
    }

    /// Removes the `retired` publications from the outbox and releases them. The identifiers must
    /// be strictly ascending.
    pub(super) fn retire_publication_obligations(
        &mut self,
        retired: &[EffectId],
    ) -> Result<(), ReplayError> {
        if retired.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ReplayError::Transition(TransitionReason::Obligation));
        }
        for id in retired {
            let entry = self
                .durable
                .state
                .outbox
                .remove(id)
                .ok_or(ReplayError::Transition(TransitionReason::Obligation))?;
            self.release_durable_effect(*id, &DurableEffect::Publish(entry.into_publication()))?;
        }
        Ok(())
    }
}
