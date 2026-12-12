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
                EffectId, PersistDirective, PersistJob, Publication, ReplayError, SendRequest,
                TransitionReason,
            },
            input::{Step, StepError, StepStatus},
            job::{Generation, Issued},
            view::ViewTimer,
        },
        scheme::Scheme,
        types::{Activity, Anchor, Artifact, ArtifactId, BlockRef, DaCertificate},
    },
    types::{Round, View},
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Digest, Hasher};
use std::{collections::VecDeque, sync::Arc};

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
    pub(crate) retention: Vec<Arc<Artifact<S, D>>>,
    pub(crate) retirements: Vec<EffectId>,
    pub(crate) forwarded_nullifications: usize,
    /// Blocks whose DA certificates the batch records, reported once they are durable.
    pub(crate) certified: Vec<BlockRef<D>>,
}

/// One group-commit batch of staged events awaiting durability.
///
/// Staged events are already applied to machine state; the batch exists only to make them
/// durable and to release their external effects once the journal sync acknowledges. While a
/// barrier is in flight, new events absorb into the open batch at the back of the staging
/// queue, so batch sizes scale with storage latency instead of forcing one sync per event.
#[derive(Clone, Debug)]
pub(crate) struct PendingPersistence<S: Scheme, D: Digest> {
    pub(crate) job: PersistJob<S, D>,
    phase: BatchPhase<S, D>,
    /// Ready local artifacts and proofs covered by this batch, in reporting order.
    reports: Vec<Activity<S, D>>,
}

#[derive(Clone, Debug)]
enum BatchPhase<S: Scheme, D: Digest> {
    Staged {
        bytes: usize,
        release_after_enqueue: Vec<DurableJob<S, D>>,
    },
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
            .any(|event| matches!(event.change(), Change::GenerationAdvanced(_)))
    }
}

/// The journal pipeline: staged batches, acknowledgement, and release ordering.
pub(crate) struct Pipeline<S: Scheme, D: Digest> {
    /// Group-commit batches of staged, already-applied events awaiting durability, in cursor
    /// order. The back batch stays open for absorption until it fills or the pipeline drains.
    pub(in crate::multimmit::machine) staged: VecDeque<PendingPersistence<S, D>>,
    /// Cursor of the last acknowledged (synced) journal event; the durable state's cursor leads
    /// it by the staged pipeline, since application happens at staging.
    pub(in crate::multimmit::machine) acked: Cursor,
    /// Identity of the most recently applied persistence boundary.
    ///
    /// Only that boundary may be duplicated at the acknowledgement frontier. An older id is an
    /// out-of-order completion and remains fatal, so one retained identity keeps this state
    /// bounded while preventing a forged cursor from being classified as stale.
    pub(in crate::multimmit::machine) last_barrier: Option<BarrierAck>,
    /// Cursor of the latest event that records a fresh local signature.
    ///
    /// Capabilities that reference one of our signatures (directly or inside an aggregate) release
    /// only once `acked` reaches this floor, so no fresh signature leaves the process before
    /// its record is durable. Capabilities free of such references release at staging.
    pub(in crate::multimmit::machine) own_exposure: Cursor,
    /// Later proofs must not overtake a withheld prefix of history records.
    proven_floor: Cursor,
    /// Publications awaiting their exposure floor, in cursor order.
    pub(in crate::multimmit::machine) deferred_releases: VecDeque<(Cursor, DeferredRelease<S, D>)>,
    /// The identifier of the next batch.
    pub(in crate::multimmit::machine) next_barrier: u64,
    /// Cursor of the newest staged data-availability vote reservation.
    ///
    /// The DA component keeps at most one unacknowledged reservation, so blocks that become
    /// eligible while that barrier is in flight join the next one instead of each reserving
    /// its own signing action, durable event, and barrier. A reservation therefore waits at
    /// most one barrier, and a cursor at or below `acked` never defers.
    pub(in crate::multimmit::machine) da_vote_reserved_through: Cursor,
}

impl<S: Scheme, D: Digest> Pipeline<S, D> {
    pub(super) fn defer(&mut self, release: DeferredRelease<S, D>) {
        self.defer_at(self.own_exposure, release);
    }

    fn defer_at(&mut self, floor: Cursor, release: DeferredRelease<S, D>) {
        // A certificate can require its own later record, while the next
        // aggregate may only depend on a signature in an earlier batch.
        let queue = &mut self.deferred_releases;
        if queue.back().is_some_and(|(last, _)| *last > floor) {
            let index = queue.partition_point(|(cursor, _)| *cursor <= floor);
            queue.insert(index, (floor, release));
        } else {
            queue.push_back((floor, release));
        }
    }

    /// A receipt is itself a portable DA certificate. The recovery task may form
    /// it as soon as staging confirms the anchor, before that advance is durable.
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

    /// A promotion may wait on a dependency long after its signing turn. Find the
    /// covering batch even if a later signature has since advanced the exposure floor.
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
            .expect("a pending report has a covering batch");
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
    /// The open batch at the back, which is not yet emitted and still has room.
    Open,
    /// A new batch behind every staged one.
    New,
}

/// How the batch that stages one event releases its work.
struct StagedRelease<S: Scheme, D: Digest> {
    /// Whether the batch must reach the journal without waiting for more events.
    urgent: bool,
    /// A publication released once the batch enters the journal.
    release_after_enqueue: Option<DurableJob<S, D>>,
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Stages one durable change: applies it immediately and queues it for group commit.
    ///
    /// Staging is application. Every event mutates machine state through [`Self::apply_event`],
    /// the same transition function recovery replays, exactly once and in cursor order, so all
    /// later derivations see every staged event.
    ///
    /// External release splits by what durability protects. An effect referencing one of our
    /// signatures releases only once [`Pipeline::acked`] reaches its exposure floor: for the
    /// publication of a fresh signature that floor is this very event, so the record is always
    /// durable before the signature leaves. Forwarded certificates release after their own batch
    /// enters the journal; other independently verifiable work can release in the returned step.
    /// A crash that forgets either publication is indistinguishable from network reordering.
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
        let retired_before = self.durable.state.retired_view;
        let bytes = event.encode_size();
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
            // The machine derived a change its own validator rejects: internal corruption.
            return Err(StepError::DurableTransition {
                change: event.change().kind(),
                source,
            });
        }

        let mut capabilities = Capabilities::new();
        if self.durable.state.retired_view > retired_before {
            capabilities.push(Capability::Resolver(ResolverCommand::Prune(
                self.durable.state.retired_view,
            )));
        }
        let release = self.release_policy(&event, cursor, &mut capabilities);
        self.rearm_view_timer(&event, view_before, &mut capabilities);
        self.stage_event(event, release, bytes, target, generation, previous)?;
        Ok(capabilities)
    }

    /// Decides when the outbox action an applied event queues may leave the process.
    ///
    /// Returns whether the event's batch is urgent and the publication to release only once the
    /// batch enters the journal; every other released action is pushed to `capabilities` or
    /// deferred until a barrier acknowledges its event or the own-signature exposure floor.
    fn release_policy(
        &mut self,
        event: &DomainEvent<S, H::Digest>,
        cursor: Cursor,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> StagedRelease<S, H::Digest> {
        // The recovered outbox re-releases at the generation barrier's acknowledgement, when
        // every recovered record is durable again under the new generation.
        let urgent = matches!(event.change(), Change::GenerationAdvanced(_));
        let release = |release_after_enqueue| StagedRelease {
            urgent,
            release_after_enqueue,
        };
        self.retain_or_defer_aggregate(event, capabilities);
        let Some(id) = event.change().queued_effect() else {
            return release(None);
        };
        if event.change().records_local_signature() {
            self.pipeline.own_exposure = cursor;
            self.pipeline.defer(DeferredRelease::Outbox(id));
            return StagedRelease {
                urgent: true,
                release_after_enqueue: None,
            };
        }
        if matches!(event.change(), Change::DaCertificateAdvanced { .. }) {
            // Peers retire their DA-vote publications once they hold the certificate, and only the
            // producer can rebuild it from those votes. Releasing it before its record is durable
            // could leave the network certified above a producer that crashed without the record.
            self.pipeline.defer_at(cursor, DeferredRelease::Outbox(id));
            return StagedRelease {
                urgent: true,
                release_after_enqueue: None,
            };
        }
        if matches!(event.change(), Change::ArtifactForwarded { .. }) {
            // Enqueue is mandatory even when an older signature has not synced.
            // Check the second condition when issuing this batch.
            return release(self.release_outbox_job(id));
        }
        let me = match self.profile.role() {
            Role::Validator(participant) => Some(participant),
            Role::Observer => None,
        };
        let referenced = self
            .durable
            .state
            .outbox
            .get(&id)
            .is_some_and(|entry| entry.publication().references_own_signature(me));
        if referenced && self.pipeline.own_exposure > self.pipeline.acked {
            self.pipeline.defer(DeferredRelease::Outbox(id));
            release(None)
        } else {
            self.release_outbox([id], capabilities);
            release(None)
        }
    }

    /// Retains a created aggregate or new finality proof for the resolver, or defers it behind the
    /// own-signature exposure floor.
    fn retain_or_defer_aggregate(
        &mut self,
        event: &DomainEvent<S, H::Digest>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) {
        let (Change::ViewCertificateCreated { artifact }
        | Change::FinalityFloorAdvanced {
            proof: artifact, ..
        }) = event.change()
        else {
            return;
        };
        // Aggregates may contain our shares. Their metadata is reconstructible, but exposing the
        // proof still requires durability of every fresh local signature it could carry.
        if self.pipeline.own_exposure > self.pipeline.acked {
            self.pipeline
                .defer(DeferredRelease::Retain(Arc::clone(artifact)));
        } else {
            capabilities.push(Capability::Retain(Arc::clone(artifact)));
        }
    }

    /// Arms the view timer for the view an applied event entered.
    fn rearm_view_timer(
        &self,
        event: &DomainEvent<S, H::Digest>,
        view_before: View,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) {
        // A late finality floor leaves the view where the ordinary exit put it; re-arming the
        // timer for it would push out the deadline the running view already earned.
        let entered = matches!(
            event.change(),
            Change::ViewAdvanced { .. } | Change::GenerationAdvanced(_)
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
        let StagedRelease {
            urgent,
            release_after_enqueue,
        } = release;
        if target == BatchTarget::Open {
            let open = self
                .pipeline
                .staged
                .back_mut()
                .expect("an appendable persistence batch remains staged");
            let BatchPhase::Staged {
                bytes: held,
                release_after_enqueue: jobs,
            } = &mut open.phase
            else {
                unreachable!("only a staged tail admits events");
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

    /// Hands one cut batch to the driver while keeping the group-commit window open.
    ///
    /// Eligible batches emit in cursor order, one per poll, so the caller needs exactly one journal
    /// command slot before entering the reducer. The open batch at the back emits only when it is
    /// the sole staged batch: while any barrier is in flight it keeps absorbing background events,
    /// so batch sizes scale with storage latency and an idle machine still emits immediately.
    /// Urgent work and publications awaiting enqueue make every earlier batch eligible; repeated
    /// polls hand that prefix to the journal without allowing a later range to overtake it.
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

    fn freeze_persistence(
        &self,
        job: PersistJob<S, H::Digest>,
        release_after_enqueue: Vec<DurableJob<S, H::Digest>>,
    ) -> (
        PersistDirective<S, H::Digest>,
        FrozenAcknowledgement<S, H::Digest>,
    ) {
        let mut staged_retention = Vec::new();
        for release in &release_after_enqueue {
            if let DurableEffect::Publish(publication) = release.request() {
                Self::extend_publication(publication, &mut staged_retention);
            }
        }
        let mut retention = Vec::new();
        let mut retirements = Vec::new();
        let mut forwarded_nullifications = 0usize;
        let mut certified = Vec::new();

        for event in job.events() {
            match event.change() {
                Change::SignedArtifacts { publication, .. } => {
                    if let Some(publication) = self.durable.state.publication(publication) {
                        Self::extend_publication(publication, &mut retention);
                    }
                }
                Change::OutboxQueued { effect, .. } => {
                    if let Some(publication) = effect.publication() {
                        Self::extend_publication(publication, &mut retention);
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
                Change::ViewCertificateCreated { .. } => {}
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
                    retired_publications: retired,
                    ..
                } => retirements.extend(retired),
                Change::FinalityFloorAdvanced {
                    retired_publications,
                    ..
                } => {
                    retirements.extend(retired_publications);
                }
                Change::GenerationAdvanced(_) => {}
            }
        }
        retirements.sort_unstable();
        retirements.dedup();
        (
            PersistDirective {
                job,
                staged_retention,
                release_after_enqueue,
            },
            FrozenAcknowledgement {
                retention,
                retirements,
                forwarded_nullifications,
                certified,
            },
        )
    }

    /// Stages a publication's artifacts for resolver custody.
    ///
    /// A proposal's block and parent are not staged.
    fn extend_publication(
        publication: &Publication<S, H::Digest>,
        retention: &mut Vec<Arc<Artifact<S, H::Digest>>>,
    ) {
        retention.extend(publication.artifacts().cloned());
    }

    /// An independent peer proof travels with its append. A local proof that
    /// still needs a sync transfers both custody and send to the covering ack.
    fn forward_on_enqueue(&mut self, release: &DurableJob<S, H::Digest>) -> bool {
        let id = release.issued().id();
        let Some(ids) = self.durable.effect_ids.get(&id) else {
            // A later staged transition already retired this forward.
            return false;
        };
        let floor = self.exposure_floor(ids[0]);
        if floor <= self.pipeline.acked {
            return true;
        }
        let DurableEffect::Publish(publication) = release.request() else {
            unreachable!("only forwards travel with an append")
        };
        for artifact in publication.artifacts() {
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
            unreachable!("the selected batch is staged");
        };
        let mut releases = std::mem::take(release_after_enqueue);
        let job = batch.job.clone();
        if self.pipeline.own_exposure > self.pipeline.acked {
            releases.retain(|release| self.forward_on_enqueue(release));
        }
        let (persist, acknowledgement) = self.freeze_persistence(job, releases);
        self.pipeline.staged[index].phase = BatchPhase::Issued(acknowledgement);
        vec![Capability::Journal(persist)]
    }

    /// Acknowledges the oldest in-flight barrier and releases its external effects.
    ///
    /// The barrier's events were applied at staging; durability only opens the gate for the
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
            .expect("persistence job was just matched");
        let starts_generation = pending.starts_generation();
        let BatchPhase::Issued(acknowledgement) = pending.phase else {
            unreachable!("only issued batches are acknowledged");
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
                .expect("the deferred front was just inspected");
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
            // Certificates installed from leader blocks are volatile until a durable advance, so
            // a restart installs them again: a leader block's, which were verified with it, and
            // a V-QC's or L-QC's, which are admitted like any observed certificate.
            match artifact.as_ref() {
                Artifact::LeaderBlock(block) => {
                    let anchors = block.block().proposals().iter().filter_map(|proposal| {
                        match proposal.anchor() {
                            Anchor::Certificate(certificate) => Some(certificate.clone()),
                            Anchor::Tip(_) => None,
                        }
                    });
                    self.chain.da.install_anchors::<H>(anchors)?;
                }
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
        // Recovery never reports, so a restarted engine reports the history of the leaders its
        // retained state still proves once more.
        self.report_finality_histories();
        let histories = self.views.take_histories();
        let placed = self.place_facts(&histories, &[]);
        activities.extend(histories.into_iter().map(history_accepted));
        activities.extend(placed);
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
    /// `ids` must be the effect's own visited identifiers; callers that already computed them
    /// for validation pass them through so each artifact is hashed exactly once.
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
        // Every retained effect's identifiers are cached when it is retained (and on restore), so
        // a missing entry is a ledger inconsistency, not something to recompute around.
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
                .expect("a released DA signing effect has an exact durable reservation");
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
    /// Callers that consume a volatile reservation (build or vote slots) check capacity while
    /// the reservation is still outstanding, consume it, and only then stage: application runs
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
    /// A completion that rediscovers a held artifact is redundant, not a fault.
    pub(super) fn already_held(&self, id: ArtifactId<H::Digest>) -> bool {
        self.durable.state.local.contains_key(&id)
    }
}
