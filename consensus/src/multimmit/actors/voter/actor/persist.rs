//! The voter's side of its persistence actor: appends, results, and the checkpoint cadence.

use super::{
    AtRoot as _, DigestOf, Failure, Fatal, Hooks as _, RetentionBoundary, VoterTypes, live::Live,
};
use crate::multimmit::{
    actors::voter::persistence::{
        self, CheckpointOrigin, Durable, Mailbox, Output, checkpoint_span,
    },
    machine::{BarrierAck, CoreError, Input, Lane, PersistDirective, PersistJob, Snapshot},
    scheme::Scheme,
};
use commonware_actor::mailbox;
use commonware_cryptography::Hasher;
use commonware_p2p::Sender;
use commonware_runtime::telemetry::traces::TracedExt as _;
use std::num::NonZeroU64;
use tracing::{Span, info_span};

/// Where the voter's current checkpoint stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckpointPhase {
    /// No checkpoint is in progress.
    Idle,
    /// The journal rolled and the snapshot is being written.
    Writing,
    /// The snapshot is durable. Authority-producing input waits until no append is outstanding.
    Stored,
    /// The journal prunes behind the snapshot.
    Pruning,
}

/// The voter's count of outstanding appends and acknowledged events, and its checkpoint phase.
#[derive(Debug)]
pub(crate) struct Ledger {
    /// Admitted appends whose durability has not been received.
    outstanding: usize,
    /// Progress of the current checkpoint.
    checkpoint: CheckpointPhase,
    /// Acknowledged journal events since the last checkpoint cut.
    events: u64,
    /// Acknowledged events that make a checkpoint due.
    interval: NonZeroU64,
}

impl Ledger {
    /// Starts with `events` acknowledged since the newest checkpoint and a checkpoint every
    /// `interval` events.
    pub(crate) const fn new(events: u64, interval: NonZeroU64) -> Self {
        Self {
            outstanding: 0,
            checkpoint: CheckpointPhase::Idle,
            events,
            interval,
        }
    }

    /// Returns the admitted appends whose durability has not been received.
    pub(crate) const fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// Returns the acknowledged journal events since the last checkpoint cut.
    pub(crate) const fn events(&self) -> u64 {
        self.events
    }

    /// Returns whether the persistence actor owes the voter a result.
    pub(crate) fn expects_output(&self) -> bool {
        self.outstanding > 0 || self.checkpoint != CheckpointPhase::Idle
    }

    /// Returns whether authority-producing input waits for the checkpoint.
    pub(crate) const fn fenced(&self) -> bool {
        self.events >= self.interval.get() || matches!(self.checkpoint, CheckpointPhase::Stored)
    }

    /// Returns whether a checkpoint is due and the pipeline is quiescent enough to cut it.
    pub(crate) fn due(&self) -> bool {
        self.events >= self.interval.get()
            && self.outstanding == 0
            && self.checkpoint == CheckpointPhase::Idle
    }

    /// Records one admitted append.
    const fn admitted(&mut self) {
        self.outstanding += 1;
    }

    /// Records one admitted checkpoint and restarts the event count.
    const fn cut(&mut self) {
        self.events = 0;
        self.checkpoint = CheckpointPhase::Writing;
    }

    /// Records one durable append of `events` journal events.
    fn acknowledged(&mut self, events: usize) -> Result<(), CoreError> {
        self.outstanding = self
            .outstanding
            .checked_sub(1)
            .ok_or(CoreError::SchedulerInvariant)?;
        self.events += events as u64;
        self.settle();
        Ok(())
    }

    /// Records a durable snapshot.
    fn stored(&mut self) -> Result<(), CoreError> {
        if self.checkpoint != CheckpointPhase::Writing {
            return Err(CoreError::SchedulerInvariant);
        }
        self.checkpoint = CheckpointPhase::Stored;
        self.settle();
        Ok(())
    }

    /// Records the prune behind a stored snapshot.
    const fn pruned(&mut self) -> Result<(), CoreError> {
        if !matches!(
            self.checkpoint,
            CheckpointPhase::Stored | CheckpointPhase::Pruning
        ) {
            return Err(CoreError::SchedulerInvariant);
        }
        self.checkpoint = CheckpointPhase::Idle;
        Ok(())
    }

    /// Lifts the checkpoint fence once no append is outstanding, so the actor can prune.
    fn settle(&mut self) {
        if self.checkpoint == CheckpointPhase::Stored && self.outstanding == 0 {
            self.checkpoint = CheckpointPhase::Pruning;
        }
    }
}

/// The persistence actor as the voter tracks it.
pub(crate) struct Persistence<H: Hasher, S: Scheme> {
    mailbox: Mailbox<H, S>,
    output: mailbox::Receiver<Output<S, H::Digest>>,
    ledger: Ledger,
}

impl<H: Hasher, S: Scheme> Persistence<H, S> {
    /// Tracks the actor behind `mailbox`. Its results arrive on `output`.
    pub(crate) const fn new(
        mailbox: Mailbox<H, S>,
        output: mailbox::Receiver<Output<S, H::Digest>>,
        ledger: Ledger,
    ) -> Self {
        Self {
            mailbox,
            output,
            ledger,
        }
    }

    /// Returns the actor's command mailbox.
    pub(crate) const fn mailbox(&self) -> &Mailbox<H, S> {
        &self.mailbox
    }

    /// Returns the receiver of the actor's results.
    pub(crate) const fn output(&mut self) -> &mut mailbox::Receiver<Output<S, H::Digest>> {
        &mut self.output
    }

    /// Returns the voter's accounting of appends and checkpoint progress.
    pub(crate) const fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Returns whether a command can be admitted without waiting.
    pub(crate) fn has_capacity(&self) -> bool {
        self.mailbox.has_capacity()
    }

    /// Admits one append.
    pub(crate) fn append(
        &mut self,
        root: Span,
        span: Span,
        job: PersistJob<S, H::Digest>,
    ) -> Result<(), Fatal> {
        self.mailbox.append(root, span, job)?;
        self.ledger.admitted();
        Ok(())
    }

    /// Requests durability for every admitted append.
    pub(crate) fn flush(&self) -> Result<(), persistence::Error> {
        self.mailbox.flush()
    }

    /// Admits one checkpoint of `cut`.
    fn checkpoint(
        &mut self,
        cut: Snapshot<S, H::Digest>,
        origin: CheckpointOrigin,
        span: Span,
    ) -> Result<(), Fatal> {
        self.mailbox.checkpoint(cut, origin, span)?;
        self.ledger.cut();
        Ok(())
    }
}

impl<T, Sn> Live<T, Sn>
where
    T: VoterTypes,
    Sn: Sender<Name = T::Name>,
{
    /// Appends one barrier and releases the work it authorizes on admission.
    ///
    /// Barriers are pipelined. The journal appends behind in-flight syncs, and their
    /// acknowledgements arrive strictly in cursor order.
    pub(crate) fn persist(
        &mut self,
        directive: PersistDirective<T::Scheme, DigestOf<T>>,
        root: &Span,
    ) -> Result<(), Fatal> {
        let PersistDirective {
            job,
            release_after_enqueue,
            ..
        } = directive;

        // A dedicated span makes each barrier's wall time visible per round, from append through
        // sync to acknowledgement. Staging stalls behind exactly this interval.
        let span = info_span!(
            "multimmit.voter.persist",
            epoch = self.epoch.get().traced(),
            view = self.telemetry.round_view().get().traced(),
            barrier = job.id().get().traced(),
            events = job.events().len().traced()
        );
        let barrier = job.id();
        self.persistence.append(root.clone(), span, job)?;
        for job in &release_after_enqueue {
            for proof in job.forwarded_proofs() {
                self.retain_served(proof, RetentionBoundary::Staged(barrier))?;
            }
        }
        for job in release_after_enqueue {
            self.execute_released(job, root)?;
        }
        Ok(())
    }

    /// Admits one result of the persistence actor.
    pub(crate) fn persisted(
        &mut self,
        output: Output<T::Scheme, DigestOf<T>>,
    ) -> Result<(), Failure> {
        match output {
            Output::Durable(Durable {
                root,
                span,
                job,
                ack,
            }) => self
                .admit_durable(span, job.events().len(), ack, &root)
                .at(&root),
            Output::Stored => self
                .persistence
                .ledger
                .stored()
                .at(self.telemetry.round_span()),
            Output::Pruned => self
                .persistence
                .ledger
                .pruned()
                .at(self.telemetry.round_span()),
            Output::Failed { root, error } => Err((root, error.into())),
        }
    }

    /// Returns the failure a closed output stands for. The actor stopped without reporting why.
    pub(crate) fn persistence_closed(&self) -> Output<T::Scheme, DigestOf<T>> {
        Output::Failed {
            root: self.round_span(),
            error: persistence::Error::Closed,
        }
    }

    /// Returns whether the persistence output can be received now.
    ///
    /// A durability acknowledgement takes a persistence-completion slot in the core. Checkpoint
    /// progress and failures take none, so they are received even while that lane is full.
    pub(crate) fn persistence_receivable(&self) -> bool {
        let ledger = self.persistence.ledger();
        ledger.expects_output()
            && (ledger.outstanding() == 0 || self.machine.can_admit(Lane::PersistenceCompletion))
    }

    /// Admits the acknowledgement of one durable barrier of `events` journal events.
    fn admit_durable(
        &mut self,
        span: Span,
        events: usize,
        ack: BarrierAck,
        root: &Span,
    ) -> Result<(), Fatal> {
        self.persistence.ledger.acknowledged(events)?;
        let ticket = self.track_transition(|core| core.enqueue(Input::Persisted(ack)), root)?;
        self.hooks.acknowledged(ticket, ack);
        self.correlation.respan(ticket, span)?;
        Ok(())
    }

    /// Cuts a checkpoint once it is due and every staged barrier is acknowledged.
    pub(crate) fn maybe_checkpoint(&mut self) -> Result<(), Fatal> {
        // A snapshot is only valid while the staging pipeline is quiescent. Every staged batch
        // must be acknowledged, and nothing emitted may wait unappended. Reaching the checkpoint
        // cadence closes authority-producing ingress until that finite prefix drains and the cut
        // is made.
        if !self.persistence.ledger.due() {
            return Ok(());
        }
        let Some(cut) = self.machine.machine().checkpoint_cut() else {
            return Ok(());
        };
        let origin = CheckpointOrigin {
            epoch: self.epoch,
            view: self.telemetry.round_view(),
            cursor: cut.cursor(),
            retired_views: cut.retired_view(),
        };
        let checkpoint = checkpoint_span!(
            self.telemetry.round_span(),
            "multimmit.voter.checkpoint",
            origin
        );

        // Roll the journal to a fresh section. Once the snapshot is durable, every prior section
        // is covered and can be pruned as a whole.
        let roll = checkpoint_span!(None, "multimmit.voter.checkpoint.roll", origin);
        roll.follows_from(checkpoint.id());
        self.persistence.checkpoint(cut, origin, roll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZU64;

    /// Acknowledged events between checkpoint attempts.
    const INTERVAL: NonZeroU64 = NZU64!(4);

    #[test]
    fn checkpoint_fence_holds_until_outstanding_appends_drain() {
        // Reaching the cadence fences authority until the cut.
        let mut ledger = Ledger::new(INTERVAL.get(), INTERVAL);
        assert!(ledger.fenced(), "reaching the cadence must fence authority");
        assert!(ledger.due());
        ledger.cut();
        assert_eq!(ledger.checkpoint, CheckpointPhase::Writing);
        assert!(
            !ledger.fenced(),
            "the cut must reopen authority while the snapshot is written"
        );
        assert!(ledger.expects_output());

        // A stored snapshot fences authority until the outstanding appends drain.
        ledger.admitted();
        ledger.admitted();
        ledger.stored().unwrap();
        assert_eq!(ledger.checkpoint, CheckpointPhase::Stored);
        assert!(
            ledger.fenced(),
            "a stored snapshot must fence authority while appends are outstanding"
        );
        assert!(!ledger.due());

        ledger.acknowledged(1).unwrap();
        assert!(ledger.fenced());
        ledger.acknowledged(1).unwrap();
        assert_eq!(ledger.checkpoint, CheckpointPhase::Pruning);
        assert!(
            !ledger.fenced(),
            "a drained journal must let the actor prune"
        );

        // Appends admitted while the prune runs do not re-arm the fence.
        ledger.admitted();
        assert!(!ledger.fenced());
        assert!(
            !ledger.due(),
            "a second checkpoint must not be due while one runs"
        );
        ledger.pruned().unwrap();
        assert_eq!(ledger.checkpoint, CheckpointPhase::Idle);
        assert!(ledger.expects_output());
        ledger.acknowledged(1).unwrap();
        assert!(!ledger.expects_output());
        assert_eq!(ledger.events, 3);
    }

    #[test]
    fn snapshot_stored_without_outstanding_appends_goes_straight_to_pruning() {
        let mut ledger = Ledger::new(INTERVAL.get(), INTERVAL);
        ledger.cut();
        ledger.stored().unwrap();
        assert_eq!(ledger.checkpoint, CheckpointPhase::Pruning);
        assert!(!ledger.fenced());
        ledger.pruned().unwrap();
        assert!(!ledger.expects_output());
    }

    #[test]
    fn unexpected_results_are_scheduler_invariants() {
        let mut ledger = Ledger::new(0, INTERVAL);
        assert!(matches!(
            ledger.acknowledged(1),
            Err(CoreError::SchedulerInvariant)
        ));
        assert!(matches!(
            ledger.stored(),
            Err(CoreError::SchedulerInvariant)
        ));
        assert!(matches!(
            ledger.pruned(),
            Err(CoreError::SchedulerInvariant)
        ));
        ledger.cut();
        assert!(matches!(
            ledger.pruned(),
            Err(CoreError::SchedulerInvariant)
        ));
    }
}
