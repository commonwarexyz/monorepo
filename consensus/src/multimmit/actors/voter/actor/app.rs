//! Local block builds and custody checks run by the application.

use super::{DigestOf, Finished, VoterTypes};
use crate::{
    Automaton as _, Epochable as _,
    multimmit::{
        actors::{
            util::Tether,
            voter::{
                tasks::{TaskError, TaskPermit},
                telemetry::TraceContext,
            },
        },
        machine::{
            BuildId, BuildJob, CustodyCancellation, CustodyJob, Generation, InputTicket, Issued,
        },
        types::{BlockRef, Context, LqcProof, Request, TransactionBlockHeader},
    },
    types::Epoch,
};
use commonware_cryptography::Digest;
use commonware_macros::select;
use commonware_runtime::{
    Clock as _, Error as RuntimeError, Spawner as _, Supervisor as _,
    telemetry::traces::TracedExt as _,
};
use commonware_utils::{channel::oneshot, futures::Pool};
use futures::FutureExt as _;
use std::{
    collections::BTreeMap,
    future::Future,
    mem,
    task::{self, Poll},
    time::SystemTime,
};
use tracing::{Instrument as _, Span, info_span};

/// One completed application job.
pub(crate) enum AppOutcome<D: Digest> {
    Built {
        started_at: SystemTime,
        id: BuildId,
        generation: Generation,
        parent: BlockRef<D>,
        result: Option<D>,
    },
    Custodied {
        id: BuildId,
        generation: Generation,
        header: TransactionBlockHeader<D>,
        verdict: Option<bool>,
    },
    CustodyCancelled {
        cancellation: CustodyCancellation,
    },
}

/// An application job as it returns from its task: its outcome, or a task failure.
pub(crate) type AppResult<D> = Result<AppOutcome<D>, RuntimeError>;

/// The cancellation state of one custody check known to the machine.
pub(crate) enum Custody {
    /// The check is running. Sending on the channel cancels it.
    Running(oneshot::Sender<()>),
    /// The machine cancelled the check and awaits its cancellation completion.
    CancelRequested,
    /// The check finished and its `BlockCustodied` input is queued in the core under this ticket.
    Queued(InputTicket),
}

/// Runs local application jobs and collects their outcomes.
pub(crate) struct AppExecutor<T: VoterTypes> {
    automaton: T::Automaton,
    epoch: Epoch,
    tether: Tether,
    jobs: Pool<'static, Finished<AppResult<DigestOf<T>>>>,
    /// State of each in-flight or queued custody check, keyed by the machine's build identity.
    custody: BTreeMap<BuildId, Custody>,
    /// Core input tickets carrying queued `BlockCustodied` completions back to their build IDs.
    queued_custody: BTreeMap<InputTicket, BuildId>,
}

impl<T: VoterTypes> AppExecutor<T> {
    pub(crate) fn new(automaton: T::Automaton, epoch: Epoch, tether: Tether) -> Self {
        Self {
            automaton,
            epoch,
            tether,
            jobs: Pool::default(),
            custody: BTreeMap::new(),
            queued_custody: BTreeMap::new(),
        }
    }

    /// Asks the application to build the block for one machine-issued production job.
    pub(crate) fn build(
        &mut self,
        runtime: &T::Context,
        permit: TaskPermit,
        job: &BuildJob<DigestOf<T>>,
        reference: Option<LqcProof<T::Scheme, DigestOf<T>>>,
        root: &Span,
    ) {
        let parent = job.parent();
        let request = Request::build(job.context(self.epoch), reference);
        let (id, generation) = (job.issued().id(), job.issued().generation());
        let span = info_span!(
            "multimmit.voter.produce",
            epoch = self.epoch.get().traced(),
            chain = parent.chain().get().traced(),
            height = parent.height().next().get().traced()
        );
        let started_at = runtime.current();
        let mut automaton = self.automaton.clone();
        self.spawn(runtime, permit, "build", span, root, async move {
            let receiver = automaton.propose(request).await;
            let result = receiver.await.ok();
            AppOutcome::Built {
                started_at,
                id,
                generation,
                parent,
                result,
            }
        });
    }

    /// Validates and durably retains one locally prepared body before its header may be signed.
    pub(crate) fn custody(
        &mut self,
        runtime: &T::Context,
        permit: TaskPermit,
        job: &CustodyJob<DigestOf<T>>,
        root: &Span,
    ) {
        let (id, generation) = (job.issued().id(), job.issued().generation());
        let cancellation = CustodyCancellation::new(Issued::new(id, generation));
        let header = job.header().clone();
        let context = Context::from(&header);
        let commitment = header.body_digest();
        let (cancel, cancelled) = oneshot::channel();
        let previous = self.custody.insert(id, Custody::Running(cancel));
        assert!(previous.is_none(), "local custody identity must be unique");
        let span = info_span!(
            "multimmit.voter.custody",
            epoch = header.epoch().get().traced(),
            chain = header.chain().get().traced(),
            height = header.height().get().traced(),
        );
        let mut automaton = self.automaton.clone();
        self.spawn(runtime, permit, "custody", span, root, async move {
            let custody = async {
                let receiver = automaton.verify(context.into(), commitment).await;
                receiver.await.ok()
            };
            select! {
                verdict = custody => AppOutcome::Custodied {
                    id,
                    generation,
                    header,
                    verdict,
                },
                _ = cancelled => AppOutcome::CustodyCancelled { cancellation },
            }
        });
    }

    /// Spawns `job` under `span` while `permit` holds its capacity.
    fn spawn(
        &mut self,
        runtime: &T::Context,
        permit: TaskPermit,
        label: &'static str,
        span: Span,
        root: &Span,
        job: impl Future<Output = AppOutcome<DigestOf<T>>> + Send + 'static,
    ) {
        let trace = TraceContext::new(span.clone(), root.clone());
        let tether = self.tether.clone();
        let handle = runtime
            .child(label)
            .spawn(move |_| tether.hold(job.instrument(span)))
            .abort_on_drop();
        self.jobs.push(async move {
            Finished {
                permit,
                trace,
                outcome: handle.join().await,
            }
        });
    }

    /// Cancels a running or queued custody check.
    pub(crate) fn cancel(&mut self, id: BuildId) -> Result<(), TaskError> {
        let custody = self.custody.get_mut(&id).ok_or(TaskError::Accounting)?;
        match mem::replace(custody, Custody::CancelRequested) {
            Custody::Running(cancel) => {
                let _ = cancel.send(());
            }
            Custody::CancelRequested => {}
            // The task already finished and enqueued BlockCustodied; the machine settles the
            // cancellation when that queued input runs.
            Custody::Queued(ticket) => {
                self.custody.remove(&id);
                self.queued_custody.remove(&ticket);
            }
        }
        Ok(())
    }

    /// Returns whether the machine cancelled the custody check for `id`.
    pub(crate) fn cancel_requested(&self, id: BuildId) -> bool {
        matches!(self.custody.get(&id), Some(Custody::CancelRequested))
    }

    /// Marks a finished custody check as queued in the core until `ticket` finishes servicing.
    pub(crate) fn mark_custody_queued(
        &mut self,
        id: BuildId,
        ticket: InputTicket,
    ) -> Result<(), TaskError> {
        let custody = self.custody.get_mut(&id).ok_or(TaskError::Accounting)?;
        if !matches!(custody, Custody::Running(_)) {
            return Err(TaskError::Accounting);
        }
        *custody = Custody::Queued(ticket);
        if self.queued_custody.insert(ticket, id).is_some() {
            return Err(TaskError::Accounting);
        }
        Ok(())
    }

    /// Releases queued custody accounting once the core finishes servicing `ticket`.
    pub(crate) fn consume_custody(&mut self, ticket: InputTicket) {
        if let Some(id) = self.queued_custody.remove(&ticket) {
            self.custody.remove(&id);
        }
    }

    /// Forgets a finished custody check and returns its cancellation state.
    pub(crate) fn finish_custody(&mut self, id: BuildId) -> Result<Custody, TaskError> {
        self.custody.remove(&id).ok_or(TaskError::Accounting)
    }

    /// Polls for the next finished job.
    pub(crate) fn poll_completed(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Finished<AppResult<DigestOf<T>>>> {
        self.jobs.next_completed().poll_unpin(cx)
    }

    /// Cancels every running job and forgets their custody state.
    pub(crate) fn cancel_all(&mut self) {
        self.jobs.cancel_all();
        self.custody.clear();
        self.queued_custody.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::{
        actors::voter::actor::TestHooks,
        mocks::{FnDsa, MockApplication, NoopReporter},
    };
    use commonware_cryptography::{Sha256, ed25519::PublicKey};
    use commonware_p2p::utils::mocks::NoopBlocker;
    use commonware_parallel::Sequential;
    use commonware_runtime::deterministic::Context as DeterministicContext;

    type TestTypes = (
        DeterministicContext,
        Sha256,
        PublicKey,
        FnDsa,
        MockApplication<FnDsa>,
        MockApplication<FnDsa>,
        NoopReporter<FnDsa, commonware_cryptography::sha256::Digest>,
        Sequential,
        Sequential,
        NoopBlocker<PublicKey>,
        TestHooks<FnDsa, commonware_cryptography::sha256::Digest>,
    );

    #[test]
    fn queued_custody_accepts_one_cancel_and_preserves_accounting() {
        let (tether, _tethers) = Tether::new();
        let mut app = AppExecutor::<TestTypes>::new(MockApplication::new(), Epoch::new(1), tether);
        let id1 = BuildId::for_test(1);
        let ticket1 = InputTicket::for_test(10);
        let (tx1, _rx1) = oneshot::channel();
        app.custody.insert(id1, Custody::Running(tx1));
        app.mark_custody_queued(id1, ticket1).unwrap();

        // Cancelling a custody check whose BlockCustodied is already queued succeeds once.
        app.cancel(id1).unwrap();
        assert!(matches!(app.cancel(id1), Err(TaskError::Accounting)));
        // Draining the core ticket afterward is a clean no-op.
        app.consume_custody(ticket1);

        // Consuming an uncancelled queued custody releases its accounting so a later cancel fails.
        let id2 = BuildId::for_test(2);
        let ticket2 = InputTicket::for_test(11);
        let (tx2, _rx2) = oneshot::channel();
        app.custody.insert(id2, Custody::Running(tx2));
        app.mark_custody_queued(id2, ticket2).unwrap();
        app.consume_custody(ticket2);
        assert!(matches!(app.cancel(id2), Err(TaskError::Accounting)));

        // cancel_all clears queued custody state too.
        let id3 = BuildId::for_test(3);
        let ticket3 = InputTicket::for_test(12);
        let (tx3, _rx3) = oneshot::channel();
        app.custody.insert(id3, Custody::Running(tx3));
        app.mark_custody_queued(id3, ticket3).unwrap();
        app.cancel_all();
        assert!(app.custody.is_empty());
        assert!(app.queued_custody.is_empty());
    }
}
