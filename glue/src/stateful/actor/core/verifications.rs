//! The actor polls acquisition and speculative execution alongside its other work.
//!
//! A request acquires the missing path to known state, then processes one block at a time.
//! It uses the path it already holds if finalization overtakes the walk. A proved
//! conflict ends the request, even if another holder completed the same step
//! before finalization.

use super::{
    mailbox::{AncestrySlot, ProposalRequest, Verification},
    processing::Action,
};
use crate::stateful::{
    Application,
    actor::processor::{Next, PrepareBatchesError, Prepared, Verifier},
};
use commonware_consensus::simplex::marshal::{
    ancestry::{BlockProvider, BoxedAncestry},
    core::{Mailbox as MarshalMailbox, Variant},
};
use commonware_macros::select;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::{Array, futures::Pool};
use futures::FutureExt as _;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    sync::Weak,
    task::{Context, Poll},
};
use tracing::{Instrument as _, Span, info_span};

/// A queued verification holds a weak reference to its caller's cursor.
pub(super) struct VerificationRequest<E, A>
where
    A: Application<E>,
{
    pub(super) ancestry: Weak<AncestrySlot<A::Block>>,
    pub(super) verification: Verification,
}

/// A verification or a proposal recovering its parent before it builds.
pub(super) enum Request<E, A>
where
    A: Application<E>,
{
    Verify(Verification),
    Recover(ProposalRequest<E, A>),
}

impl<E, A> Request<E, A>
where
    A: Application<E>,
{
    /// Returns whether the caller has dropped its response channel.
    fn is_cancelled(&self) -> bool {
        match self {
            Self::Verify(request) => request.is_cancelled(),
            Self::Recover(request) => request.proposal.is_cancelled(),
        }
    }

    /// Resolves once the caller drops its response channel.
    fn poll_cancelled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self {
            Self::Verify(request) => request.poll_cancelled(cx),
            Self::Recover(request) => request.proposal.poll_cancelled(cx),
        }
    }

    /// Opens the span under which the request's blocks are processed.
    fn process_span(&self) -> Span {
        match self {
            Self::Verify(request) => info_span!(parent: &request.span, "stateful.actor.verify"),
            Self::Recover(request) => info_span!(parent: &request.span, "stateful.actor.recover"),
        }
    }

    /// Reject a verification or decline a proposal.
    fn reject(self) {
        match self {
            Self::Verify(request) => request.respond(false),
            Self::Recover(request) => request.proposal.decline(),
        }
    }
}

/// A completed step returns the request and the work remaining on its acquired path.
/// A cancelled request leaves no further work.
type Completion<E, A> = Option<(
    Request<E, A>,
    Result<Prepared<<A as Application<E>>::Block>, PrepareBatchesError>,
)>;

/// Runs speculative requests concurrently. Finished recoveries queue their builds for the actor.
pub(super) struct Handler<E, A, V, N>
where
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Source of blocks for acquisition and for ancestry reads during execution.
    marshal: MarshalMailbox<A::Verifier, V, N>,
    /// Template for the application instance each execution step runs on.
    verifier: Verifier<E, A>,
    /// Runtime context for acquisition and shared processing. Shared processing may outlive
    /// any individual request, so it uses the actor's context.
    context: E,
    /// Every live request, in any phase.
    jobs: Pool<'static, Completion<E, A>>,
}

impl<E, A, V, N> Handler<E, A, V, N>
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
    MarshalMailbox<A::Verifier, V, N>: BlockProvider<Block = A::Block>,
{
    pub(super) fn new(
        marshal: MarshalMailbox<A::Verifier, V, N>,
        verifier: Verifier<E, A>,
        context: E,
    ) -> Self {
        Self {
            marshal,
            verifier,
            context,
            jobs: Pool::default(),
        }
    }

    /// A queued verification owns no blocks until it gets a cursor from its caller.
    pub(super) fn verify(&mut self, request: VerificationRequest<E, A>) {
        if let Some(owner) = request.ancestry.upgrade() {
            let ancestry = owner.lock().take().expect("verification admitted twice");
            self.acquire(Request::Verify(request.verification), ancestry);
        }
    }

    /// Move the cursor into acquisition. A new subscription may never yield the same block.
    pub(super) fn acquire(&mut self, request: Request<E, A>, ancestry: BoxedAncestry<A::Block>) {
        if request.is_cancelled() {
            return;
        }
        let phase = self.verifier.prepare(
            self.context.child("acquire"),
            self.marshal.clone(),
            ancestry,
            matches!(request, Request::Verify(_)),
        );
        self.push(request, phase);
    }

    /// Each holder cancels only its own wait for shared processing.
    fn push(
        &mut self,
        mut request: Request<E, A>,
        phase: impl Future<Output = Result<Prepared<A::Block>, PrepareBatchesError>> + Send + 'static,
    ) {
        let span = request.process_span();
        self.jobs.push(
            async move {
                let result = select! {
                    _ = poll_fn(|cx| request.poll_cancelled(cx)) => return None,
                    result = phase => result,
                };
                Some((request, result))
            }
            .instrument(span),
        );
    }

    /// Handle every step that can finish without waiting.
    pub(super) fn complete_ready(&mut self, actions: &mut VecDeque<Action<E, A>>) {
        while let Some(completion) = self.jobs.next_completed().now_or_never() {
            self.complete(completion, actions);
        }
    }

    /// Wait for one step, staying pending while there are no requests.
    pub(super) async fn complete_next(&mut self, actions: &mut VecDeque<Action<E, A>>) {
        let completion = self.jobs.next_completed().await;
        self.complete(completion, actions);
    }

    /// Awaits `operation` while continuing to handle requests.
    pub(super) async fn drive<T>(
        &mut self,
        operation: impl Future<Output = T>,
        actions: &mut VecDeque<Action<E, A>>,
    ) -> T {
        futures::pin_mut!(operation);
        loop {
            select! {
                output = &mut operation => break output,
                _ = self.complete_next(actions) => {},
            }
        }
    }

    /// Advance a live request or report why it cannot proceed.
    fn complete(&mut self, completion: Completion<E, A>, actions: &mut VecDeque<Action<E, A>>) {
        let Some((request, result)) = completion else {
            return;
        };
        match result {
            Ok(prepared) => self.advance(request, prepared, actions),
            Err(
                PrepareBatchesError::Invalid
                | PrepareBatchesError::Incomplete
                | PrepareBatchesError::Stale,
            ) => request.reject(),
            Err(PrepareBatchesError::Closed) => {}
        }
    }

    /// Starts the request's next execution step, or answers the request once no step remains.
    fn advance(
        &mut self,
        request: Request<E, A>,
        mut prepared: Prepared<A::Block>,
        actions: &mut VecDeque<Action<E, A>>,
    ) {
        if request.is_cancelled() {
            return;
        }

        // Each processing call owns an application clone, so it can outlive the
        // request that started it. Join before the actor yields to keep the shared
        // work alive even if all other holders leave before this step's first poll.
        match self
            .verifier
            .next(&self.context, &self.marshal, &mut prepared)
        {
            Next::Process(ancestry) => {
                let processing = self
                    .verifier
                    .process(self.context.child("process"), ancestry);
                self.push(request, async move { processing.await.map(|()| prepared) });
                return;
            }
            Next::CheckHistory(ancestry) => return self.acquire(request, ancestry),
            Next::Complete => {}
        }

        // A verification accepts, and a recovered proposal queues its build with the ancestry it
        // acquired.
        let ancestry = prepared.finish(&self.context);
        match request {
            Request::Verify(request) => request.respond(true),
            Request::Recover(request) => actions.push_back(Action::Build(request, ancestry)),
        }
    }
}
