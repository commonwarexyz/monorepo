//! Acquisition, execution, and build steps for speculative requests.
//!
//! The actor can interleave maintenance with each step of a request.
//!
//! ```text
//! prepare --> next --> process one block --> next --> ... --> verify or build
//!                      shared by digest
//! ```

use super::{
    Application, BuildFailure, CacheWait, Execution, PrepareBatchesError, ReplayPath, ReplayWatch,
};
use crate::stateful::{ExecutionError, Input, actor::core::Proposal};
use commonware_consensus::{
    Block, CertifiableBlock, Handoff, Heightable, Roundable,
    simplex::marshal::{
        Identifier,
        blocks::{Ancestry, Blocks},
        core::{Mailbox as MarshalMailbox, Variant as MarshalVariant},
    },
};
use commonware_cryptography::{Digested, Digestible, certificate::Verifier as CertificateVerifier};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Error, Spawner,
    telemetry::{metrics::histogram::Timer, traces::TracedExt as _},
};
use commonware_utils::Array;
use futures::FutureExt as _;
use std::{
    future::{Future, poll_fn},
    panic::{AssertUnwindSafe, resume_unwind},
    pin::pin,
    sync::Arc,
    task::Poll,
};
use tracing::{Instrument as _, debug, info_span, warn};

/// Work left after acquiring ancestry or processing a block.
pub(in crate::stateful::actor) enum Next<B: Block> {
    /// Join processing of the next ancestor or the requested block.
    Process(Digested<B>, Blocks<B>),
    /// Acquire the next missing block or recheck a request overtaken by finalization.
    Acquire,
    /// Accept the verification or hand the recovered parent to the builder.
    Complete,
}

/// A verification keeps the candidate's seal evidence until processing starts.
type Candidate<A, E> = (Digested<<A as Application<E>>::Block>, CacheWait<A, E>);

/// A request's acquired ancestry and the execution steps that remain before it completes.
///
/// Each step checks its parent's state again when it forks batches.
pub(in crate::stateful::actor) struct Prepared<E, A: Application<E>> {
    /// The parent held by the request and the selected branch through it.
    ancestry: Ancestry<A::Block>,
    /// The held parent and the predecessor it names stay selected across every retry.
    held: [CacheWait<A, E>; 2],
    /// Selected positions and the current range dependency survive between reads.
    watched: ReplayWatch<A, E>,
    block: Option<Candidate<A, E>>,
    /// Missing blocks up to and including the parent.
    replay: Option<ReplayPath<A::Block>>,
    /// Verification timer, observed only when the verification accepts its block.
    timer: Option<Timer>,
}

impl<E, A: Application<E>> Prepared<E, A> {
    /// Records the verification latency, if timed, and returns the ancestry a proposal builds on.
    pub(in crate::stateful::actor) fn finish(self, context: &impl Clock) -> Ancestry<A::Block> {
        if let Some(timer) = self.timer {
            timer.observe(context);
        }
        self.ancestry
    }
}

/// Processes candidates for verification and parent recovery, and builds proposals, against
/// shared speculative state.
pub(in crate::stateful::actor) struct Verifier<E, A>
where
    A: Application<E>,
{
    /// Template for the application clone each processing call and each build runs on.
    pub(super) app: A,
    pub(super) execution: Execution<E, A>,
    pub(in crate::stateful::actor) build_failure: Arc<BuildFailure>,
}

impl<E, A: Application<E>> Clone for Verifier<E, A> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            execution: self.execution.clone(),
            build_failure: self.build_failure.clone(),
        }
    }
}

impl<E, A> Verifier<E, A>
where
    E: Spawner + Clock,
    A: Application<E>,
{
    /// Starts a verification or proposal recovery without borrowing the application.
    pub(in crate::stateful::actor) fn prepare(
        &self,
        context: &E,
        block: Option<Digested<A::Block>>,
        ancestry: Ancestry<A::Block>,
    ) -> Prepared<E, A> {
        let timer = block
            .as_ref()
            .map(|_| self.execution.metrics.verify_duration.timer(context));
        Prepared {
            held: self.execution.watch_block(&ancestry.parent),
            watched: ReplayWatch::new(self.execution.state.clone()),
            ancestry,
            block: block.map(|block| {
                let watch = self
                    .execution
                    .watch_cache(block.digest(), Some(block.height()));
                (block, watch)
            }),
            replay: None,
            timer,
        }
    }

    /// Finds a starting state or acquires one more block. A finalization can make a
    /// pending read unnecessary, invalidate the branch or turn the request into a
    /// comparison with canonical history.
    pub(in crate::stateful::actor) fn acquire<S, V, N>(
        &self,
        context: E,
        marshal: MarshalMailbox<S, V, N>,
        mut prepared: Prepared<E, A>,
    ) -> impl Future<Output = Result<Prepared<E, A>, PrepareBatchesError>> + Send + use<E, A, S, V, N>
    where
        S: CertificateVerifier,
        V: MarshalVariant<ApplicationBlock = A::Block>,
        N: Array,
    {
        let execution = self.execution.clone();

        // A seal can evict the last processed step before the next read starts.
        let mut previous = prepared.replay.as_ref().and_then(|path| {
            let state = execution.state.lock();
            let entry = state.pending.get(&path.previous.1)?;
            Some((entry.height, entry.discarded.clone()))
        });
        let invalid = prepared.watched.invalid.clone();
        let acquire = async move {
            loop {
                // Check decisions made between range reads or during a restart.
                prepared.watched.check_seals()?;

                // Cached state or canonical history can settle the candidate directly.
                let target = &prepared.ancestry.parent;
                let mut earliest = target.context().round();
                if let Some((block, _)) = &prepared.block {
                    // An overtaken request can have proof of a losing prefix
                    // even when the canonical block is no longer available.
                    let round = block.context().round();
                    match execution.needs_acquisition(block, round, previous.as_ref()) {
                        Ok(true) => earliest = earliest.min(round),
                        Ok(false) => {
                            prepared.block = None;
                            prepared.replay = None;
                            return Ok(prepared);
                        }
                        Err(PrepareBatchesError::Stale) => {
                            // The predecessor's position can disprove this branch before,
                            // during or after a lookup for the historical candidate.
                            let predecessor = &prepared.held[1];
                            let digest = block.digest();
                            let height = block.height();
                            let mut lookup = pin!(async {
                                let advanced =
                                    execution.state.lock().advanced.clone().notified_owned();
                                let canonical = marshal
                                    .get_block(Identifier::Height(height))
                                    .instrument(info_span!(
                                        "stateful.processor.is_already_processed",
                                        height = height.traced(),
                                        digest = %digest,
                                    ))
                                    .await;
                                if canonical.is_none() {
                                    advanced.await;
                                }
                                canonical
                            });
                            let result = select! {
                                _ = predecessor.cached.notified() => continue,
                                result = poll_fn(|cx| {
                                    if predecessor.lost() {
                                        return Poll::Ready(Err(PrepareBatchesError::Invalid));
                                    }
                                    lookup.as_mut().poll(cx).map(Ok)
                                }) => result?,
                            };
                            let Some(canonical) = result else {
                                continue;
                            };
                            if canonical.digest() != digest {
                                return Err(PrepareBatchesError::Invalid);
                            }
                            prepared.block = None;
                            prepared.replay = None;
                            return Ok(prepared);
                        }
                        Err(error) => return Err(error),
                    }
                }

                // A proposal declines unavailable history. Verification waits for
                // cached or applied state that lets it resume.
                let verify = prepared.block.is_some();
                let fetch = async {
                    // A seal can overtake a queued read before its first poll.
                    // Check the branch before starting or resuming a range.
                    let anchor = execution.branch_anchor();
                    if prepared
                        .ancestry
                        .blocks
                        .digest(anchor.height)
                        .is_some_and(|digest| digest != anchor.digest)
                    {
                        return Err(PrepareBatchesError::Invalid);
                    }

                    // A processed prefix carries its own discard flag across a seal.
                    if let Some(mut path) = prepared.replay.take()
                        && path.previous.0 >= anchor.height
                    {
                        execution
                            .read_before_cache(
                                &prepared.ancestry.blocks,
                                path.previous.0.next(),
                                target,
                                verify,
                                &mut prepared.watched,
                                path.acquire::<V>(),
                            )
                            .await?;
                        Ok(path)
                    } else {
                        execution
                            .prepare_replay::<V>(
                                &context,
                                &prepared.ancestry.blocks,
                                target.clone(),
                                verify,
                                &mut prepared.watched,
                            )
                            .await
                    }
                };
                let result = execution
                    .acquire_watched(target, &prepared.held, earliest, previous.as_ref(), fetch)
                    .await;

                // A seal can end the read before it sees a cache eviction. Check
                // the selected link while its evidence is still registered.
                if prepared
                    .watched
                    .current
                    .as_ref()
                    .is_some_and(CacheWait::lost)
                {
                    return Err(PrepareBatchesError::Invalid);
                }
                match result {
                    Ok(replay) => {
                        prepared.replay = replay;
                        return Ok(prepared);
                    }
                    Err(PrepareBatchesError::Stale) => {
                        if prepared.block.is_none()
                            && target.height() < execution.branch_anchor().height
                        {
                            return Err(PrepareBatchesError::Stale);
                        }
                        prepared.replay = None;
                        previous = None;
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        // An independent execution can disprove a position sampled above this read.
        async move {
            select! {
                _ = invalid.notified() => Err(PrepareBatchesError::Invalid),
                result = acquire => result,
            }
        }
    }

    /// Processes ancestors in increasing height order before the candidate.
    pub(in crate::stateful::actor) fn next(
        &self,
        context: &E,
        prepared: &mut Prepared<E, A>,
    ) -> Result<Next<A::Block>, PrepareBatchesError> {
        let blocks = &prepared.ancestry.blocks;
        if let Some(path) = &mut prepared.replay {
            if let Some((block, selected)) = path.take(blocks)? {
                // A preceding shared call can finish after the actor has
                // already applied the held parent and its descendants.
                if block.height() < self.execution.branch_anchor().height {
                    prepared.replay = None;
                    return Ok(Next::Acquire);
                }
                return Ok(Next::Process(block, selected));
            }
            if !path.exhausted() {
                return Ok(Next::Acquire);
            }
            let path = prepared.replay.take().expect("replay path must be present");
            self.execution.finish_replay(context, path);
        }

        // A finalization may have overtaken the request while it processed the parent.
        let Some((block, _)) = &prepared.block else {
            return Ok(Next::Complete);
        };
        if block.height() < self.execution.branch_anchor().height {
            return Ok(Next::Acquire);
        }
        Ok(Next::Process(
            prepared.block.take().unwrap().0,
            blocks.clone(),
        ))
    }

    /// Processes one step from [`Self::next`] as a candidate, sharing the call with concurrent
    /// requests for the same block, and caches a valid result.
    ///
    /// The returned future holds the shared call even before its first poll. The last holder to
    /// leave cancels the call. Use the actor's `context` so processing can outlive any one request.
    pub(in crate::stateful::actor) fn process(
        &self,
        context: E,
        block: Digested<A::Block>,
        blocks: Blocks<A::Block>,
    ) -> impl Future<Output = Result<(), PrepareBatchesError>> + Send + use<E, A> {
        let digest = block.digest();
        let flight = self
            .execution
            .join_flight(&self.app, context, block, blocks);
        async move {
            // The actor can finalize another branch after the shared flight completes
            // but before this holder polls. Only a competing finalization marks the entry.
            let discarded = flight.await.inspect_err(|error| {
                if !matches!(error, PrepareBatchesError::Closed) {
                    warn!(?digest, ?error, "candidate processing failed");
                }
            })?;
            if discarded.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(PrepareBatchesError::Invalid);
            }
            Ok(())
        }
    }

    /// Build on `ancestry.parent`. An ordinary proposal yields [`Handoff::Vote`]
    /// or [`Handoff::Wait`]. A prepare request keeps the application's handoff decision.
    ///
    /// The caller must first recover the parent state. A built
    /// block's state is cached before the future resolves.
    ///
    /// ```text
    /// actor                              supervised child
    /// fork from the parent
    /// spawn with batches and ancestry -> prepare or propose on a clone
    /// check parent, round, commitments <- proposal
    /// hash the block
    /// check the branch and cache the result in one poll
    /// ```
    ///
    /// Caller cancellation aborts the child and checks its result. At mailbox closure or an
    /// interrupted flush, the actor checks recorded failures without waiting for unfinished builds.
    ///
    /// - [`PrepareBatchesError::Stale`] indicates that finalization invalidated the fork.
    /// - [`PrepareBatchesError::Invalid`] reports an invalid execution.
    /// - [`PrepareBatchesError::Closed`] ends the request if a database closes or the child is
    ///   interrupted.
    ///
    /// # Panics
    ///
    /// Panics if the application panics, returns a fatal error, or builds a block with
    /// the wrong parent, round or state commitments.
    pub(in crate::stateful::actor) async fn build<T: Strategy>(
        self,
        context: E,
        strategy: T,
        consensus_context: A::Context,
        ancestry: Ancestry<A::Block>,
        input: Input<A::Input, A::Provider>,
        proposal: &mut Proposal<Digested<A::Block>>,
    ) -> Result<Handoff<Digested<A::Block>>, PrepareBatchesError> {
        let Self {
            app,
            execution,
            build_failure,
        } = self;
        let handoff = matches!(proposal, Proposal::Prepare(_));
        let mut cancelled = pin!(poll_fn(|cx| proposal.poll_cancelled(cx)));
        let timer = execution.metrics.propose_duration.timer(&context);

        let parent = ancestry.parent.digest();
        let round = consensus_context.round();
        let batches = select! {
            _ = &mut cancelled => return Ok(Handoff::Wait),
            result = execution.fork_batches(&parent) => result?,
        };

        // The task handle delivers its result only after cleanup. Record fatal errors
        // before dropping the call and keep the clone outside the panic boundary.
        const PANIC: &str = "application panicked while building a proposal";
        let mut call = context.child("application").spawn(move |task| {
            let mut app = app;
            let context = (task.with_attribute("round", round), consensus_context);
            async move {
                let record = |result| {
                    if let Err(err @ ExecutionError::Fatal(_)) = &result {
                        build_failure.record(format!("build failed: {err}"));
                    }
                    result
                };
                let invoke = async {
                    if handoff {
                        let call = pin!(app.prepare(context, ancestry, batches, input));
                        record(call.await)
                    } else {
                        let call = pin!(app.propose(context, ancestry, batches, input));
                        record(
                            call.await
                                .map(|proposed| proposed.map_or(Handoff::Wait, Handoff::Vote)),
                        )
                    }
                };

                // Preserve the runtime's panic policy as well as the actor's exit check.
                match AssertUnwindSafe(invoke).catch_unwind().await {
                    Ok(result) => result,
                    Err(panic) => {
                        build_failure.record(PANIC.into());
                        resume_unwind(panic)
                    }
                }
            }
            .in_current_span()
        });

        // A failure can settle between the two branch polls. Aborting a spawned
        // task preserves its completed result. Only this job waits for the join.
        let joined = select! {
            joined = &mut call => joined,
            _ = &mut cancelled => {
                call.abort();
                call.await
            },
        };
        let built = match joined {
            Ok(built) => built,
            Err(Error::Exited) => panic!("{PANIC}"),
            // Cancellation or runtime shutdown can interrupt the call.
            Err(error) => {
                debug!(
                    ?parent,
                    ?error,
                    "proposal abandoned: application task ended"
                );
                return Err(PrepareBatchesError::Closed);
            }
        };
        let built = match built {
            Ok(built) => built,
            Err(ExecutionError::Stale) => {
                debug!(?parent, "proposal declined: stale execution");
                return Err(PrepareBatchesError::Stale);
            }
            Err(ExecutionError::Invalid(reason)) => {
                debug!(?parent, reason, "proposal declined: invalid execution");
                return Err(PrepareBatchesError::Invalid);
            }
            Err(ExecutionError::Closed) => {
                debug!(?parent, "storage interrupted the proposal");
                return Err(PrepareBatchesError::Closed);
            }
            Err(err @ ExecutionError::Fatal(_)) => panic!("build failed: {err}"),
        };

        // Cache only a live build whose parent still belongs to the selected branch.
        let decision = execution
            .cache_built(&strategy, round, parent, built, proposal)
            .await?;
        if !decision.is_wait() {
            timer.observe(&context);
        }
        Ok(decision)
    }
}
