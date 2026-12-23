//! Staging durable changes and the journal barrier pipeline.

use super::{machine::Machine, step::history_accepted, store::ArtifactState};
use crate::{
    Epochable as _,
    multimmit::{
        config::Role,
        machine::{
            capability::{Capabilities, Capability, ResolverCommand, TimerCommand},
            da::released,
            durability::{
                BarrierAck, BatchId, Change, Cursor, DomainEvent, DurableEffect, DurableJob,
                EffectId, PersistDirective, PersistJob, ReplayError, SendRequest, TransitionReason,
            },
            finality::FinalityUpdate,
            input::{Step, StepError, StepStatus},
            job::{Generation, Issued},
            scheduler::{ProtocolComponent, WorkKey},
            view::ViewTimer,
        },
        scheme::Scheme,
        types::{Activity, Artifact, ArtifactId, BlockRef, DaCertificate},
    },
    types::{Round, View},
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Digest, Hasher};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
};

/// Emitted-but-unacknowledged barriers allowed before ordinary batches stop entering the
/// journal pipeline. The journal must flush by this limit to release the core's capacity.
pub(crate) const MAX_INFLIGHT_BARRIERS: usize = 4;

/// The most events one barrier may carry. The journal derives its record limits from this and
/// [`MAX_BATCH_BYTES`].
pub(crate) const MAX_BATCH_EVENTS: usize = 32;

/// The byte target that closes a barrier's batch. One indivisible event may exceed it, and the
/// journal's record limit leaves room for that event.
pub(crate) const MAX_BATCH_BYTES: usize = 1 << 20;

/// Total unacknowledged batches retained by the synchronous owner: the journal pipeline, one
/// coalescing batch, and one successor whose external release requires journal admission.
pub(crate) const MAX_STAGED_BARRIERS: usize = MAX_INFLIGHT_BARRIERS + 2;

/// Process-local publication released once its own-signature exposure floor is durable.
#[derive(Clone, Debug)]
pub(crate) enum DeferredRelease<S: Scheme, D: Digest> {
    Outbox(EffectId),
    Forward(Vec<SendRequest<S, D>>),
    Retain(Arc<Artifact<S, D>>),
}

/// Acknowledgement work frozen when a batch enters the journal pipeline.
///
/// The work is derived before later transitions can retire the outbox entries it references, and
/// runs once the batch is durable: resolver retention to install, publication attempts to retire,
/// and forwarded nullifications to count.
#[derive(Clone, Debug)]
pub(crate) struct FrozenAcknowledgement<S: Scheme, D: Digest> {
    /// View proofs and DA certificates for the resolver to retain once the batch is durable.
    pub(crate) retention: Vec<Arc<Artifact<S, D>>>,
    /// Outbox entries the batch retires, sorted and deduplicated.
    pub(crate) retirements: Vec<EffectId>,
    /// The number of nullifications the batch forwards.
    pub(crate) forwarded_nullifications: usize,
    /// Blocks whose DA certificates the batch records, reported once they are durable.
    pub(crate) certified: Vec<BlockRef<D>>,
}

/// One group-commit batch of staged events awaiting durability.
///
/// The machine applies events as it stages them. Work that needs a durable record waits for
/// the journal acknowledgement. While a sync is in flight, new events can share the open
/// batch at the back of the queue.
#[derive(Clone, Debug)]
pub(crate) struct PendingPersistence<S: Scheme, D: Digest> {
    /// The journal append for this batch.
    pub(crate) job: PersistJob<S, D>,
    /// Whether the batch is still open or already issued to the journal.
    phase: BatchPhase<S, D>,
    /// Ready local artifacts and proofs covered by this batch, in reporting order.
    reports: Vec<Activity<S, D>>,
}

/// Where a batch is in the journal pipeline.
#[derive(Clone, Debug)]
enum BatchPhase<S: Scheme, D: Digest> {
    /// Held by the core, with its encoded size and the forwards released once it is enqueued.
    Staged {
        bytes: usize,
        release_after_enqueue: Vec<DurableJob<S, D>>,
    },
    /// Handed to the journal, with the acknowledgement work frozen at issue.
    Issued(FrozenAcknowledgement<S, D>),
}

impl<S: Scheme, D: Digest> PendingPersistence<S, D> {
    pub(crate) const fn issued(&self) -> bool {
        matches!(self.phase, BatchPhase::Issued(_))
    }

    const fn forced(&self) -> bool {
        self.job.urgent()
            || matches!(&self.phase,
            BatchPhase::Staged { release_after_enqueue, .. } if !release_after_enqueue.is_empty())
    }

    pub(crate) fn starts_generation(&self) -> bool {
        self.job
            .events()
            .iter()
            .any(|event| matches!(event.change(), Change::GenerationAdvanced { .. }))
    }
}

/// The journal pipeline: staged batches, acknowledgement, and release ordering.
pub(crate) struct Pipeline<S: Scheme, D: Digest> {
    /// Group-commit batches of staged, already-applied events awaiting durability, in cursor
    /// order. The back batch stays open for absorption until it fills or the pipeline drains.
    pub(in crate::multimmit::machine) staged: VecDeque<PendingPersistence<S, D>>,
    /// Cursor of the last acknowledged (synced) journal event. The durable state's cursor leads
    /// it by the staged pipeline because application happens at staging.
    pub(in crate::multimmit::machine) acked: Cursor,
    /// Identity of the most recently applied persistence boundary.
    ///
    /// Only that boundary may be duplicated at the acknowledgement frontier. An older identifier is
    /// an out-of-order completion and is fatal, so one retained identity keeps this state bounded
    /// and still keeps a forged cursor from being classified as stale.
    pub(in crate::multimmit::machine) last_barrier: Option<BarrierAck>,
    /// Cursor of the latest event that records a fresh local signature.
    ///
    /// Capabilities that reference one of this node's signatures, directly or inside an aggregate,
    /// release only once `acked` reaches this floor, so no fresh signature leaves the process
    /// before its record is durable. Capabilities free of such references release at staging.
    pub(in crate::multimmit::machine) own_exposure: Cursor,
    /// Exposure floor for proof reports. It only rises, so a later proof never overtakes a
    /// withheld prefix of history records.
    proven_floor: Cursor,
    /// Publications awaiting their exposure floor, in cursor order.
    pub(in crate::multimmit::machine) deferred_releases: VecDeque<(Cursor, DeferredRelease<S, D>)>,
    /// The identifier of the next batch.
    pub(in crate::multimmit::machine) next_barrier: u64,
    /// Cursor of the newest staged data-availability vote reservation.
    ///
    /// The DA component keeps at most one unacknowledged reservation. Blocks that become eligible
    /// while that barrier is in flight join the next one, so they share one signing action, durable
    /// event, and barrier. A reservation therefore waits at most one barrier, and a cursor at or
    /// below `acked` never defers.
    pub(in crate::multimmit::machine) da_vote_reserved_through: Cursor,
}

impl<S: Scheme, D: Digest> Pipeline<S, D> {
    pub(super) fn defer(&mut self, release: DeferredRelease<S, D>) {
        self.defer_at(self.own_exposure, release);
    }

    fn defer_at(&mut self, floor: Cursor, release: DeferredRelease<S, D>) {
        // Floors can arrive out of order because a certificate can require its own later record
        // while the next aggregate depends only on a signature in an earlier batch. Insert by
        // floor to keep the queue in cursor order.
        let queue = &mut self.deferred_releases;
        if queue.back().is_some_and(|(last, _)| *last > floor) {
            let index = queue.partition_point(|(cursor, _)| *cursor <= floor);
            queue.insert(index, (floor, release));
        } else {
            queue.push_back((floor, release));
        }
    }

    /// Releases `receipt` once the staged advance it confirms is durable, or holds it in the
    /// covering batch.
    ///
    /// A receipt is itself a portable DA certificate. The recovery task may form it as soon as
    /// staging confirms the anchor, before that advance is durable.
    pub(in crate::multimmit::machine) fn receipt(
        &mut self,
        receipt: DaCertificate<S, D>,
    ) -> Option<Activity<S, D>> {
        let header = receipt.header();
        let advance = self
            .staged
            .iter()
            .flat_map(|batch| batch.job.events())
            .find(|event| {
                matches!(event.change(), Change::DaCertificateAdvanced { artifact, .. }
                if matches!(artifact.as_ref(), Artifact::DaCertificate(cert)
                    if cert.header().chain() == header.chain()
                        && cert.header().height() >= header.height()))
            });
        let floor = advance.map_or(self.own_exposure, |event| {
            event.cursor().max(self.own_exposure)
        });
        self.report(floor, Activity::Receipt { receipt })
    }

    /// Releases `report` once `floor` is durable, or holds it in the covering batch.
    ///
    /// A promotion may wait on a dependency long after its signing turn, so the covering batch is
    /// found by `floor` even if a later signature has since advanced the exposure floor.
    pub(in crate::multimmit::machine) fn report(
        &mut self,
        floor: Cursor,
        report: Activity<S, D>,
    ) -> Option<Activity<S, D>> {
        let floor = if matches!(report, Activity::Proven { .. }) {
            self.proven_floor = self.proven_floor.max(floor);
            self.proven_floor
        } else {
            floor
        };
        if floor <= self.acked {
            return Some(report);
        }
        let batch = self
            .staged
            .iter_mut()
            .find(|batch| batch.job.last_cursor() >= floor)
            .expect("a pending report must have a covering batch");
        batch.reports.push(report);
        None
    }

    pub(super) const fn new() -> Self {
        Self {
            staged: VecDeque::new(),
            acked: Cursor::zero(),
            last_barrier: None,
            own_exposure: Cursor::zero(),
            proven_floor: Cursor::zero(),
            deferred_releases: VecDeque::new(),
            next_barrier: 0,
            da_vote_reserved_through: Cursor::zero(),
        }
    }
}

/// Which staged batch one event joins.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BatchTarget {
    /// The open batch at the back. It is not yet emitted and still has room.
    Open,
    /// A new batch behind every staged one.
    New,
}

/// How the batch that stages one event releases its work.
enum StagedRelease<S: Scheme, D: Digest> {
    /// No work depends on this append. The batch can absorb more events.
    Coalesce,
    /// Force the covering sync, including every preceding batch.
    Urgent,
    /// The voter must enqueue the append before taking custody or transmitting.
    AfterEnqueue(DurableJob<S, D>),
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Stages one durable change by applying it immediately and queueing it for group commit.
    ///
    /// Staging is application. Every event mutates machine state through [`Self::apply_event`],
    /// the same transition function recovery replays, exactly once and in cursor order, so all
    /// later derivations see every staged event.
    ///
    /// External release splits by what durability protects. An effect referencing one of this
    /// node's signatures releases only once [`Pipeline::acked`] reaches its exposure floor. For the
    /// publication of a fresh signature that floor is this event, so the record is durable before
    /// the signature leaves. Forwarded certificates release after their own batch enters the
    /// journal, and other independently verifiable work can release in the returned step. A crash
    /// that forgets either publication is indistinguishable from network reordering.
    pub(super) fn reserve_change(
        &mut self,
        change: Change<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let cursor = self
            .durable
            .state
            .cursor
            .next()
            .ok_or(StepError::IdentifierExhausted)?;
        let previous = self.durable.state.cursor;
        let generation = self.durable.state.generation;
        let event = DomainEvent::new(self.profile.protocol().epoch(), cursor, change);
        let view_before = self.durable.state.view;
        let carry_was_full = self.durable.carry_full;
        let retired_before = self.durable.state.retired_view;
        let bytes = event.encode_size();

        // Join the open batch when it has room, or open a new one within the staging bound.
        let target = if self.pipeline.staged.back().is_some_and(|open| {
            matches!(open.phase, BatchPhase::Staged { bytes: held, .. }
                if open.job.events().len() < MAX_BATCH_EVENTS
                    && held.saturating_add(bytes) <= MAX_BATCH_BYTES)
        }) {
            BatchTarget::Open
        } else {
            BatchTarget::New
        };
        if target == BatchTarget::New && self.pipeline.staged.len() >= MAX_STAGED_BARRIERS {
            return Err(StepError::PersistenceCapacity);
        }
        if let Err(source) = self.apply_event(&event) {
            // A change the machine derived and its own validator rejects is internal corruption.
            return Err(StepError::DurableTransition {
                change: event.change().kind(),
                source,
            });
        }

        // Prune the resolver and wake the components the applied transition affects.
        let mut capabilities = Capabilities::new();
        if self.durable.state.retired_view > retired_before {
            capabilities.push(Capability::Resolver(ResolverCommand::Prune(
                self.durable.state.retired_view,
            )));
        }
        if !carry_was_full && self.durable.carry_full {
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::Finality));
        }
        if self.durable.state.view > view_before {
            // Only the View component acts in a view, and a finality floor enters one without it.
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::View));
        }
        if matches!(event.change(), Change::FinalityFloorAdvanced { .. }) {
            // Advancing the durable finality floor can trim the ordinary carry ledger and open
            // carry horizon room for queued DA votes and producer builds.
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::Da));
        }
        let release = self.release_policy(&event, &mut capabilities);
        self.rearm_view_timer(&event, view_before, &mut capabilities);
        self.stage_event(event, release, bytes, target, generation, previous)?;
        Ok(capabilities)
    }

    /// Chooses how the batch staging `event` releases its work, and releases or defers the outbox
    /// entries the change queues.
    ///
    /// A forward has two prerequisites: its own append must be enqueued and any local signature it
    /// exposes must be durable.
    fn release_policy(
        &mut self,
        event: &DomainEvent<S, H::Digest>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> StagedRelease<S, H::Digest> {
        match event.change() {
            // Only the generation acknowledgement can reissue the recovered outbox.
            Change::GenerationAdvanced { .. } => StagedRelease::Urgent,
            Change::SignedArtifacts { publication, .. } => {
                self.pipeline.own_exposure = event.cursor();
                self.pipeline.defer(DeferredRelease::Outbox(*publication));
                StagedRelease::Urgent
            }

            // Peers retire shares on receipt. The producer must be able to recover
            // its certificate without collecting those shares a second time.
            Change::DaCertificateAdvanced {
                publication: Some(id),
                ..
            } => {
                self.pipeline
                    .defer_at(event.cursor(), DeferredRelease::Outbox(*id));
                StagedRelease::Urgent
            }
            Change::ArtifactForwarded { publication, .. } => self
                .release_outbox_job(*publication)
                .map_or(StagedRelease::Coalesce, StagedRelease::AfterEnqueue),
            Change::OutboxQueued { id, effect } => {
                let me = match self.profile.role() {
                    Role::Validator(participant) => Some(participant),
                    Role::Observer => None,
                };
                if self.pipeline.own_exposure > self.pipeline.acked
                    && effect
                        .publication()
                        .is_some_and(|p| p.references_own_signature(me))
                {
                    self.pipeline.defer(DeferredRelease::Outbox(*id));
                } else {
                    self.release_outbox([*id], capabilities);
                }
                StagedRelease::Coalesce
            }
            Change::ViewCertificateCreated { artifact }
            | Change::FinalityFloorAdvanced {
                proof: artifact, ..
            } => {
                if self.pipeline.own_exposure > self.pipeline.acked {
                    self.pipeline
                        .defer(DeferredRelease::Retain(Arc::clone(artifact)));
                } else {
                    capabilities.push(Capability::Retain(Arc::clone(artifact)));
                }
                StagedRelease::Coalesce
            }
            Change::DaCertificateAdvanced {
                publication: None, ..
            }
            | Change::ViewAdvanced { .. }
            | Change::ViewSkipped { .. }
            | Change::RunExtended { .. } => StagedRelease::Coalesce,
        }
    }

    /// Arms the view timer for the view an applied event entered.
    fn rearm_view_timer(
        &self,
        event: &DomainEvent<S, H::Digest>,
        view_before: View,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) {
        // A late finality floor leaves the view where the ordinary exit put it. Re-arming the
        // timer for it would push out the deadline the running view already earned.
        let entered = matches!(
            event.change(),
            Change::ViewAdvanced { .. }
                | Change::ViewSkipped { .. }
                | Change::GenerationAdvanced { .. }
        ) || (matches!(event.change(), Change::FinalityFloorAdvanced { .. })
            && self.durable.state.view != view_before);
        if entered {
            let round = Round::new(self.profile.protocol().epoch(), self.durable.state.view);
            capabilities.push(Capability::Timer(TimerCommand::View(ViewTimer::new(
                self.durable.state.generation,
                round,
                self.profile.tuning().view_timeout,
            ))));
            if let Some(delay) = self.profile.tuning().min_view_duration
                && self.profile.role()
                    == Role::Validator(self.profile.protocol().leader(round.view()))
            {
                capabilities.push(Capability::Timer(TimerCommand::Pace(ViewTimer::new(
                    self.durable.state.generation,
                    round,
                    delay,
                ))));
            }
        }
    }

    /// Appends an applied event to the open batch, or opens a new batch for it.
    fn stage_event(
        &mut self,
        event: DomainEvent<S, H::Digest>,
        release: StagedRelease<S, H::Digest>,
        bytes: usize,
        target: BatchTarget,
        generation: Generation,
        previous: Cursor,
    ) -> Result<(), StepError> {
        let (urgent, release_after_enqueue) = match release {
            StagedRelease::Coalesce => (false, None),
            StagedRelease::Urgent => (true, None),
            StagedRelease::AfterEnqueue(job) => (false, Some(job)),
        };
        if target == BatchTarget::Open {
            let open = self
                .pipeline
                .staged
                .back_mut()
                .expect("the open batch must remain staged at the back");
            let BatchPhase::Staged {
                bytes: held,
                release_after_enqueue: jobs,
            } = &mut open.phase
            else {
                unreachable!("the open batch must not be issued yet");
            };
            open.job.push_event(event, urgent);
            if let Some(job) = release_after_enqueue {
                jobs.push(job);
            }
            *held += bytes;
            return Ok(());
        }
        let id = BatchId::new(self.pipeline.next_barrier);
        self.pipeline.next_barrier = self
            .pipeline
            .next_barrier
            .checked_add(1)
            .ok_or(StepError::IdentifierExhausted)?;
        let job = PersistJob::new(id, generation, previous, vec![event], urgent);
        self.pipeline.staged.push_back(PendingPersistence {
            job,
            phase: BatchPhase::Staged {
                release_after_enqueue: release_after_enqueue.into_iter().collect(),
                bytes,
            },
            reports: Vec::new(),
        });
        Ok(())
    }

    /// Returns the index of the next batch to hand to the journal, keeping the group-commit window
    /// open.
    ///
    /// Eligible batches emit in cursor order, one per poll, so the caller needs exactly one journal
    /// command slot before entering the reducer. The open batch at the back emits only when it is
    /// full or the sole staged batch. While any barrier is in flight it keeps absorbing background
    /// events, so batch sizes scale with storage latency and an idle machine still emits
    /// immediately.
    ///
    /// Urgent work and publications awaiting enqueue make every earlier batch eligible. Repeated
    /// polls hand that prefix to the journal without letting a later range overtake it.
    pub(super) fn next_staged_index(&self) -> Option<usize> {
        // Issuance and acknowledgement both consume a prefix. A forced tail must be
        // reachable even when ordinary work has filled every in-flight slot.
        let staged = &self.pipeline.staged;
        let index = staged.iter().position(|batch| !batch.issued())?;
        if staged.iter().skip(index).any(PendingPersistence::forced) {
            return Some(index);
        }
        let first = &staged[index];
        let full = first.job.events().len() >= MAX_BATCH_EVENTS
            || matches!(first.phase, BatchPhase::Staged { bytes, .. } if bytes >= MAX_BATCH_BYTES);
        let ready = index == 0 || index + 1 < staged.len() || full;
        (index < MAX_INFLIGHT_BARRIERS && ready).then_some(index)
    }

    /// Freezes the obligations the acknowledgement must still honor if later events retire the
    /// matching outbox entries before sync.
    fn freeze_persistence(job: &PersistJob<S, H::Digest>) -> FrozenAcknowledgement<S, H::Digest> {
        let mut retention = Vec::new();
        let mut retirements = Vec::new();
        let mut forwarded_nullifications = 0usize;
        let mut certified = Vec::new();

        for event in job.events() {
            match event.change() {
                // Signing produces blocks, votes and shares. The resolver serves
                // only view proofs and DA certificates.
                Change::SignedArtifacts { .. } => {}
                Change::OutboxQueued { effect, .. } => {
                    if let Some(publication) = effect.publication() {
                        retention.extend(
                            publication
                                .artifacts()
                                .filter(|artifact| {
                                    matches!(
                                        artifact.as_ref(),
                                        Artifact::Vqc(_)
                                            | Artifact::Lqc(_)
                                            | Artifact::Nullification(_)
                                            | Artifact::DaCertificate(_)
                                    )
                                })
                                .cloned(),
                        );
                    }
                }
                Change::DaCertificateAdvanced {
                    artifact,
                    retired_publications: retired,
                    ..
                } => {
                    if let Artifact::DaCertificate(certificate) = artifact.as_ref() {
                        certified.push(certificate.block_ref::<H>());
                    }
                    retention.push(Arc::clone(artifact));
                    retirements.extend(retired);
                }
                Change::GenerationAdvanced { .. }
                | Change::ViewCertificateCreated { .. }
                | Change::RunExtended { .. } => {}
                Change::ArtifactForwarded {
                    retired_publications: retired,
                    artifact,
                    ..
                } => {
                    retirements.extend(retired);
                    forwarded_nullifications +=
                        usize::from(matches!(artifact.as_ref(), Artifact::Nullification(_)));
                }
                Change::ViewAdvanced {
                    retired_publications,
                    ..
                }
                | Change::ViewSkipped {
                    retired_publications,
                    ..
                }
                | Change::FinalityFloorAdvanced {
                    retired_publications,
                    ..
                } => {
                    retirements.extend(retired_publications);
                }
            }
        }
        retirements.sort_unstable();
        retirements.dedup();
        FrozenAcknowledgement {
            retention,
            retirements,
            forwarded_nullifications,
            certified,
        }
    }

    /// Returns whether a forward releases with its append.
    ///
    /// An independent peer proof travels with its append. A local proof that still needs a sync
    /// transfers both custody and send to the covering acknowledgement.
    fn forward_on_enqueue(&mut self, release: &DurableJob<S, H::Digest>) -> bool {
        let id = release.issued().id();
        let Some(ids) = self.durable.effect_ids.get(&id) else {
            // A later staged transition already retired this forward.
            return false;
        };
        if self.pipeline.own_exposure <= self.pipeline.acked {
            return true;
        }
        let floor = self.exposure_floor(ids[0]);
        if floor <= self.pipeline.acked {
            return true;
        }
        for artifact in release.forwarded_proofs() {
            self.pipeline
                .defer_at(floor, DeferredRelease::Retain(Arc::clone(artifact)));
        }
        self.pipeline.defer_at(floor, DeferredRelease::Outbox(id));
        false
    }

    pub(crate) fn emit_staged(&mut self) -> Capabilities<S, H::Digest> {
        let Some(index) = self.next_staged_index() else {
            return Capabilities::new();
        };
        let batch = &mut self.pipeline.staged[index];
        let BatchPhase::Staged {
            release_after_enqueue,
            ..
        } = &mut batch.phase
        else {
            unreachable!("the selected batch must not be issued yet");
        };
        let mut release_after_enqueue = std::mem::take(release_after_enqueue);
        let job = batch.job.clone();
        release_after_enqueue.retain(|release| self.forward_on_enqueue(release));
        self.pipeline.staged[index].phase = BatchPhase::Issued(Self::freeze_persistence(&job));
        vec![Capability::Journal(PersistDirective {
            job,
            release_after_enqueue,
        })]
    }

    /// Acknowledges the oldest in-flight barrier and releases its external effects.
    ///
    /// The barrier's events were applied at staging. Durability only opens the gate for the
    /// actions they authorized to leave the process.
    pub(super) fn complete_persistence(
        &mut self,
        completion: BarrierAck,
    ) -> Result<Step<S, H::Digest>, StepError> {
        if self.pipeline.last_barrier == Some(completion) {
            return Ok(Step::stale());
        }
        let Some(pending) = self.pipeline.staged.front() else {
            if self
                .pipeline
                .last_barrier
                .is_some_and(|applied| completion.generation() < applied.generation())
            {
                return Ok(Step::stale());
            }
            return Err(StepError::CompletionMismatch);
        };
        if completion.generation() < pending.job.generation() {
            return Ok(Step::stale());
        }
        if !pending.issued()
            || completion.barrier() != pending.job.id()
            || completion.generation() != pending.job.generation()
            || completion.cursor() != pending.job.last_cursor()
        {
            return Err(StepError::CompletionMismatch);
        }

        let pending = self
            .pipeline
            .staged
            .pop_front()
            .expect("the matched batch must still be staged");
        let starts_generation = pending.starts_generation();
        let BatchPhase::Issued(acknowledgement) = pending.phase else {
            unreachable!("an acknowledged batch must have been issued");
        };
        self.pipeline.acked = completion.cursor();
        self.pipeline.last_barrier = Some(completion);
        let FrozenAcknowledgement {
            retention,
            retirements,
            forwarded_nullifications,
            certified,
        } = acknowledgement;
        let mut capabilities = Capabilities::new();
        if !retention.is_empty() || forwarded_nullifications != 0 {
            capabilities.push(Capability::Acknowledged {
                retention,
                forwarded_nullifications,
            });
        }
        if starts_generation {
            // A later staged signature may already be in the outbox. Only recovered
            // effects precede the generation event. Later ones keep their own gates.
            let recovered_through = EffectId::from_cursor(pending.job.previous());
            let mut released = self
                .durable
                .state
                .signing_reservations
                .keys()
                .copied()
                .chain(self.durable.state.outbox.keys().copied())
                .filter(|id| *id <= recovered_through)
                .collect::<Vec<_>>();
            released.sort_unstable();
            self.release_outbox(released, &mut capabilities);
        }
        while let Some((floor, _)) = self.pipeline.deferred_releases.front() {
            if *floor > self.pipeline.acked {
                break;
            }
            let (_, release) = self
                .pipeline
                .deferred_releases
                .pop_front()
                .expect("the inspected deferred release must still be queued");
            match release {
                DeferredRelease::Forward(requests) => {
                    capabilities.push(Capability::Forward(requests))
                }
                DeferredRelease::Outbox(id) => self.release_outbox([id], &mut capabilities),
                DeferredRelease::Retain(artifact) => {
                    capabilities.push(Capability::Retain(artifact))
                }
            }
        }
        self.wake_pending_crypto();
        self.wake_components();

        // Acknowledgement may unblock the next batch in the pipeline.
        capabilities.extend(self.emit_staged());
        if !retirements.is_empty() {
            capabilities.push(Capability::Retire(retirements));
        }
        let mut step = Step::new(StepStatus::Accepted, capabilities);
        step.activities = pending.reports;
        step.activities.extend(
            certified
                .into_iter()
                .map(|block| self.certificate_recorded(block)),
        );
        Ok(step)
    }

    /// Reports that the DA certificate of `certified` is durably recorded, and which heights of
    /// its chain the engine therefore never verifies again.
    pub(super) fn certificate_recorded(
        &self,
        certified: BlockRef<H::Digest>,
    ) -> Activity<S, H::Digest> {
        Activity::CertificateRecorded {
            certified,
            released: released(
                certified.height(),
                self.chain.pipeline_window(certified.chain()),
            ),
        }
    }

    pub(super) fn restore_ready_artifacts(
        &mut self,
    ) -> Result<Vec<Activity<S, H::Digest>>, StepError> {
        let mut ready = self
            .store
            .artifacts
            .iter()
            .filter_map(|(id, entry)| {
                matches!(entry.state, ArtifactState::Ready).then_some((
                    entry.observation,
                    *id,
                    Arc::clone(&entry.artifact),
                ))
            })
            .collect::<Vec<_>>();
        ready.sort_unstable_by_key(|(observation, id, _)| (*observation, *id));
        for (observation, id, artifact) in &ready {
            self.claim_finality(*id, *observation, Arc::clone(artifact))?;
            self.validate_finality(*id, *observation, artifact, None)?;
            self.chain.observe::<H>(*id, *observation, artifact)?;
            self.views.observe::<H>(*id, *observation, artifact, None)?;

            // Certificates installed from leader blocks are volatile until a durable advance, so a
            // restart installs them again. A leader block's anchors were verified with the block,
            // and the certificates a V-QC or L-QC carries are admitted like any observed
            // certificate.
            match artifact.as_ref() {
                Artifact::LeaderBlock(block) => self.chain.install_anchors::<H>(block.block())?,
                Artifact::Vqc(certificate) => self.carry_certificates(certificate.leader()),
                Artifact::Lqc(certificate) => self.carry_certificates(certificate.leader()),
                _ => {}
            }
            let provisions = Arc::clone(&self.store.artifacts[id].provisions);
            self.report_leader_history(artifact, &provisions);
        }
        let mut activities = Vec::with_capacity(ready.len());
        for (_, artifact_id, artifact) in ready {
            // Recovered artifacts all belong to the durable prefix.
            activities.push(Activity::ProtocolAccepted {
                artifact_id,
                artifact,
            });
        }

        // Recovery never reports, so a restarted engine reports once more the history of the
        // leaders its retained state still proves, and the L-QCs it retains. A producer's next
        // payment names the signing-floor L-QC, and the first report of it may have reached no
        // Marshal.
        self.report_finality_histories();
        let histories = self.views.take_histories();
        let mut certified = self.finality.drain_updates();
        let mut seen = BTreeSet::new();
        certified.retain(|update| {
            matches!(update, FinalityUpdate::Certified(_, proof) if seen.insert(proof.id()))
        });
        let placed = self.place_facts(&histories, &certified);
        activities.extend(histories.into_iter().map(history_accepted));
        activities.extend(placed);
        activities.extend(certified.into_iter().filter_map(|update| match update {
            FinalityUpdate::Certified(fact, proof) => Some(Activity::Proven { proof, fact }),
            _ => None,
        }));
        let _ = self.placement.take_halts();
        Ok(activities)
    }

    pub(crate) fn retain_durable_artifact(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Result<(), ReplayError> {
        let references = self.durable.artifact_references.entry(id).or_default();
        *references = references
            .checked_add(1)
            .ok_or(ReplayError::Transition(TransitionReason::References))?;
        Ok(())
    }

    pub(crate) fn release_durable_artifact(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Result<(), ReplayError> {
        let Some(references) = self.durable.artifact_references.get_mut(&id) else {
            return Err(ReplayError::Transition(TransitionReason::References));
        };
        *references = references
            .checked_sub(1)
            .ok_or(ReplayError::Transition(TransitionReason::References))?;
        if *references == 0 {
            self.durable.artifact_references.remove(&id);
            self.note_retirement_candidate(id);
        }
        Ok(())
    }

    /// Returns the artifact identifiers an effect carries, hashing each artifact once.
    pub(crate) fn effect_artifact_ids(
        effect: &DurableEffect<S, H::Digest>,
    ) -> Vec<ArtifactId<H::Digest>> {
        let mut ids = Vec::new();
        effect.visit_references::<H>(|id| ids.push(id));
        ids
    }

    /// Retains an effect's artifacts and signing reservations and caches its identifiers for
    /// later release.
    ///
    /// `ids` must be the effect's own visited identifiers. Taking them as an argument lets a
    /// caller that already computed them for validation hash each artifact exactly once.
    pub(crate) fn admit_durable_effect(
        &mut self,
        id: EffectId,
        reservations: usize,
        ids: Vec<ArtifactId<H::Digest>>,
    ) -> Result<(), ReplayError> {
        for artifact in ids.iter().copied() {
            self.retain_durable_artifact(artifact)?;
        }
        self.durable.signing_reservations = self
            .durable
            .signing_reservations
            .checked_add(reservations)
            .ok_or(ReplayError::Transition(TransitionReason::References))?;
        self.durable.effect_ids.insert(id, ids);
        Ok(())
    }

    /// Releases an effect's artifacts using its cached identifiers.
    pub(crate) fn release_durable_effect(
        &mut self,
        id: EffectId,
        effect: &DurableEffect<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        // Every retained effect's identifiers are cached at admission and on restore, so a
        // missing entry is a ledger inconsistency.
        let ids = self
            .durable
            .effect_ids
            .remove(&id)
            .ok_or(ReplayError::Transition(TransitionReason::References))?;
        for artifact in ids {
            self.release_durable_artifact(artifact)?;
        }
        self.durable.signing_reservations = self
            .durable
            .signing_reservations
            .checked_sub(effect.reservations())
            .ok_or(ReplayError::Transition(TransitionReason::References))?;
        Ok(())
    }

    fn release_outbox(
        &mut self,
        ids: impl IntoIterator<Item = EffectId>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) {
        for id in ids {
            if let Some(job) = self.release_outbox_job(id) {
                capabilities.push(Capability::Released(job));
            }
        }
    }

    fn release_outbox_job(&mut self, id: EffectId) -> Option<DurableJob<S, H::Digest>> {
        let effect = self.durable_effect(id)?;
        if !effect.authorized::<H>(&self.profile) {
            return None;
        }
        if let DurableEffect::Sign(sign) = &effect {
            self.chain
                .issue_signing(Issued::new(id, self.durable.state.generation), sign)
                .expect("a released signing effect must match its durable reservation exactly");
        }
        Some(DurableJob::new(
            Issued::new(id, self.durable.state.generation),
            effect,
        ))
    }

    pub(crate) fn reserve_effect(
        &mut self,
        effect: DurableEffect<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        self.check_effect_capacity(&effect, 0, &[])?;
        self.reserve_effect_prechecked(effect)
    }

    /// Stages one capacity-checked effect.
    ///
    /// Callers that consume a volatile reservation (build or vote slots) check capacity while the
    /// reservation is still outstanding, consume it, and only then stage, because application runs
    /// at staging and expects the consumed slot to exist.
    pub(super) fn reserve_effect_prechecked(
        &mut self,
        effect: DurableEffect<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let id = self.next_effect_id()?;
        self.reserve_change(Change::OutboxQueued {
            id,
            effect: Box::new(effect),
        })
    }

    /// Returns the effect identifier the next staged event will mint.
    ///
    /// An effect is identified by the cursor of the event that queues it.
    pub(super) fn next_effect_id(&self) -> Result<EffectId, StepError> {
        self.durable
            .state
            .cursor
            .next()
            .map(EffectId::from_cursor)
            .ok_or(StepError::IdentifierExhausted)
    }

    /// Returns whether the durable set already holds this locally created artifact.
    ///
    /// Artifact creation is unique by identifier, and staging applies the same transition replay
    /// does, so creating a held artifact again would journal an event no restart could re-derive.
    /// A completion that rediscovers a held artifact is redundant and is ignored.
    pub(super) fn already_held(&self, id: ArtifactId<H::Digest>) -> bool {
        self.durable.state.local.contains_key(&id)
    }
}
