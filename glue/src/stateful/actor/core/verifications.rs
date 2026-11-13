//! The actor polls acquisition and speculative execution alongside its other work.
//!
//! Each request follows the selected branch as finalization advances. It processes one block at a
//! time and checks for conflicts before using a shared result.
//!
//! A proposal builds in a supervised child task once its parent is ready. Finalization can proceed
//! alongside independent requests. It waits for its own block's processing and any storage calls
//! that hold a read guard.

use super::mailbox::{AncestrySlot, Proposal, ProposalRequest, Verification};
use crate::stateful::{
    Application, Input,
    actor::processor::{Next, PrepareBatchesError, Prepared, Verifier},
};
use commonware_consensus::simplex::marshal::{
    blocks::Ancestry,
    core::{Mailbox as MarshalMailbox, Variant},
};
use commonware_cryptography::Digested;
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::{Array, futures::Pool};
use futures::FutureExt as _;
use std::{
    future::{Future, poll_fn},
    sync::Weak,
    task::{Context, Poll},
};
use tracing::{Instrument as _, Span, info_span};

/// A queued verification holds a weak reference to its caller's inputs.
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
/// Cancellation and terminal builds leave no further work.
type Completion<E, A> = Option<(
    Request<E, A>,
    Result<Prepared<<A as Application<E>>::Block>, PrepareBatchesError>,
)>;

/// Runs speculative requests concurrently, each through its phases.
pub(super) struct Handler<E, A, V, T, N>
where
    A: Application<E>,
    V: Variant,
    N: Array,
{
    /// Source of blocks for acquisition and for ancestry reads during execution.
    marshal: MarshalMailbox<A::Verifier, V, N>,
    /// Template for the application instance each execution step and each build runs on.
    verifier: Verifier<E, A>,
    /// Provider cloned into each build.
    provider: A::Provider,
    /// Computes the digest of each built block.
    strategy: T,
    /// Runtime context for acquisition, shared processing, and application tasks. Shared
    /// processing may outlive any individual request, so it uses the actor's context.
    context: E,
    /// Every live request, in any phase.
    jobs: Pool<'static, Completion<E, A>>,
}

impl<E, A, V, T, N> Handler<E, A, V, T, N>
where
    E: Spawner + Clock,
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
    T: Strategy,
{
    pub(super) fn new(
        marshal: MarshalMailbox<A::Verifier, V, N>,
        verifier: Verifier<E, A>,
        provider: A::Provider,
        strategy: T,
        context: E,
    ) -> Self {
        Self {
            marshal,
            verifier,
            provider,
            strategy,
            context,
            jobs: Pool::default(),
        }
    }

    /// A queued verification owns no blocks until it gets the inputs from its caller.
    pub(super) fn verify(&mut self, request: VerificationRequest<E, A>) {
        if let Some(owner) = request.ancestry.upgrade() {
            let (block, ancestry) = owner
                .lock()
                .take()
                .expect("a verification must be admitted only once");
            self.acquire(Request::Verify(request.verification), Some(block), ancestry);
        }
    }

    /// Start recovery with the parent and any candidate already held by the caller.
    pub(super) fn acquire(
        &mut self,
        request: Request<E, A>,
        block: Option<Digested<A::Block>>,
        ancestry: Ancestry<A::Block>,
    ) {
        if request.is_cancelled() {
            return;
        }
        let prepared = self.verifier.prepare(&self.context, block, ancestry);
        self.fetch(request, prepared);
    }

    fn fetch(&mut self, request: Request<E, A>, prepared: Prepared<A::Block>) {
        let phase = self.verifier.acquire(
            self.context.child("acquire"),
            self.marshal.clone(),
            prepared,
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
    pub(super) fn complete_ready(&mut self) {
        while let Some(completion) = self.jobs.next_completed().now_or_never() {
            self.complete(completion);
        }
    }

    /// Wait for one step, staying pending while there are no requests.
    #[cfg(test)]
    pub(super) async fn complete_next(&mut self) {
        let completion = self.jobs.next_completed().await;
        self.complete(completion);
    }

    /// Surface the first failure without waiting on unfinished calls or cleanup.
    pub(super) fn check_builds(&self) {
        self.verifier.build_failure.check();
    }

    /// Awaits `operation` while continuing to handle requests.
    pub(super) async fn drive<O>(&mut self, operation: impl Future<Output = O>) -> O {
        futures::pin_mut!(operation);
        loop {
            select! {
                _ = self.verifier.build_failure.ready.notified() => self.check_builds(),
                output = &mut operation => break output,
                completion = self.jobs.next_completed() => self.complete(completion),
            }
        }
    }

    /// Advance a live request or report why it cannot proceed.
    fn complete(&mut self, completion: Completion<E, A>) {
        let Some((request, result)) = completion else {
            return;
        };
        match result {
            Ok(prepared) => self.advance(request, prepared),
            Err(
                PrepareBatchesError::Invalid
                | PrepareBatchesError::Incomplete
                | PrepareBatchesError::Stale,
            ) => request.reject(),
            Err(PrepareBatchesError::Closed) => {}
        }
    }

    /// Starts the request's next execution step. Once no step remains, answers a verification
    /// and starts a proposal's build.
    fn advance(&mut self, request: Request<E, A>, mut prepared: Prepared<A::Block>) {
        if request.is_cancelled() {
            return;
        }

        // Join shared processing before yielding. Otherwise the last other holder could cancel it
        // before this request's first poll.
        match self.verifier.next(&self.context, &mut prepared) {
            Ok(Next::Process(block, blocks)) => {
                let processing =
                    self.verifier
                        .process(self.context.child("process"), block, blocks);
                self.push(request, async move { processing.await.map(|()| prepared) });
                return;
            }
            Ok(Next::Acquire) => return self.fetch(request, prepared),
            Ok(Next::Complete) => {}
            Err(_) => return request.reject(),
        }

        // A verification accepts, and a recovered proposal builds on the ancestry it acquired.
        let ancestry = prepared.finish(&self.context);
        match request {
            Request::Verify(request) => request.respond(true),
            Request::Recover(request) => self.build(request, ancestry),
        }
    }

    /// A build consumes its inputs and answers directly. It cannot restart.
    fn build(&mut self, request: ProposalRequest<E, A>, ancestry: Ancestry<A::Block>) {
        let ProposalRequest {
            span,
            context,
            upstream,
            mut proposal,
        } = request;
        let span = match &proposal {
            Proposal::Prepare(_) => info_span!(parent: &span, "stateful.actor.prepare"),
            Proposal::Propose(_) => info_span!(parent: &span, "stateful.actor.propose"),
        };
        let input = Input {
            upstream,
            provider: self.provider.clone(),
        };
        let verifier = self.verifier.clone();
        let actor = self.context.child("build");
        let strategy = self.strategy.clone();
        self.jobs.push(
            async move {
                match verifier
                    .build(actor, strategy, context, ancestry, input, &mut proposal)
                    .await
                {
                    Ok(built) => proposal.respond(built),
                    Err(PrepareBatchesError::Closed) => {}
                    Err(_) => proposal.decline(),
                }
                None
            }
            .instrument(span),
        );
    }
}
