//! Acquisition, execution, and build steps for speculative requests.
//!
//! The actor can interleave maintenance with each step of a request.
//!
//! ```text
//! prepare --> next --> process one block --> next --> ... --> verify or build
//!                      shared by digest
//! ```

use super::{Application, Execution, PrepareBatchesError, ReplayPath, fail_unless_stopped};
use crate::stateful::{ExecutionError, Input, actor::core::Proposal};
use commonware_consensus::{
    Block, CertifiableBlock, Handoff, Heightable, Roundable,
    simplex::marshal::{
        Identifier,
        ancestry::{self as marshal_ancestry, Ancestry, BlockProvider, BoxedAncestry},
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
use futures::{FutureExt as _, StreamExt};
use std::{
    future::{Future, pending, poll_fn},
    panic::{AssertUnwindSafe, resume_unwind},
    pin::pin,
    sync::{Arc, OnceLock},
};
use tracing::{Instrument as _, debug, info_span, warn};

/// Work left after acquiring ancestry or processing a block.
pub(in crate::stateful::actor) enum Next<B: Block> {
    /// Join processing of the next ancestor or the requested block.
    Process(BoxedAncestry<B>),
    /// The anchor passed the target. Compare the held block with canonical history.
    CheckHistory(BoxedAncestry<B>),
    /// Accept the verification or hand the recovered parent to the builder.
    Complete,
}

/// A request's acquired ancestry and the execution steps that remain before it completes.
///
/// Each step checks its parent's state again when it forks batches.
pub(in crate::stateful::actor) struct Prepared<B: Block> {
    /// The path for a remaining verification step or proposal. A verification
    /// answered from stored state has no more use for its ancestry.
    ancestry: BoxedAncestry<B>,
    /// Missing blocks still to process before the request's own block, if any.
    replay: Option<ReplayPath<B>>,
    /// Whether the request's own block still needs processing once the path is done.
    verify: bool,
    /// Verification timer, observed only when the verification accepts its block.
    timer: Option<Timer>,
}

impl<B: Block> Prepared<B> {
    /// Records the verification latency, if timed, and returns the ancestry a proposal builds on.
    pub(in crate::stateful::actor) fn finish(self, context: &impl Clock) -> BoxedAncestry<B> {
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
}

impl<E, A: Application<E>> Clone for Verifier<E, A> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            execution: self.execution.clone(),
        }
    }
}

impl<E, A> Verifier<E, A>
where
    E: Spawner + Clock,
    A: Application<E>,
{
    /// Acquires a request's block, its parent when `verify` is set, and the missing path to
    /// cached or applied state, without borrowing the application or forking database batches.
    ///
    /// The cache or canonical history can settle a verification without execution. If a verdict
    /// still depends on missing ancestry, a verification waits and a proposal declines. Both keep
    /// the path they acquired as the anchor advances.
    pub(in crate::stateful::actor) fn prepare<S, V, N>(
        &self,
        context: E,
        marshal: MarshalMailbox<S, V, N>,
        mut ancestry: BoxedAncestry<A::Block>,
        verify: bool,
    ) -> impl Future<Output = Result<Prepared<A::Block>, PrepareBatchesError>> + Send + use<E, A, S, V, N>
    where
        S: CertificateVerifier,
        V: MarshalVariant<ApplicationBlock = A::Block>,
        N: Array,
        MarshalMailbox<S, V, N>: BlockProvider<Block = A::Block>,
    {
        let execution = self.execution.clone();
        async move {
            let timer = verify.then(|| execution.metrics.verify_duration.timer(&context));

            // Each request waits on its own ancestry, even though execution is shared by digest.
            let Some(block) = ancestry.next().await else {
                if verify {
                    debug!("verification waiting on incomplete block ancestry");
                    return pending().await;
                }
                return Err(PrepareBatchesError::Incomplete);
            };
            let digest = block.digest();

            // Below the anchor, compare with the historical canonical block.
            // At or above it, a live acquisition checks the anchor and cache.
            let verification_round = verify.then(|| block.context().round());
            let (parent, ancestry) = if let Some(round) = verification_round {
                let parent = match execution
                    .acquire_parent(&block, round, ancestry.next(), true)
                    .await
                {
                    Ok(parent) => parent,
                    Err(PrepareBatchesError::Stale) => {
                        // The anchor may already have passed this height when we wake.
                        // Compare the block we hold before asking for any more ancestry.
                        let Some(canonical) = marshal
                            .get_block(Identifier::Height(block.height()))
                            .instrument(info_span!(
                                "stateful.processor.is_already_processed",
                                height = block.height().traced(),
                                digest = %digest,
                            ))
                            .await
                        else {
                            warn!(
                                target_height = block.height().get(),
                                anchor_height = execution.branch_anchor().height.get(),
                                "verification waiting on missing canonical block"
                            );
                            return pending().await;
                        };
                        if canonical.digest() != digest {
                            return Err(PrepareBatchesError::Invalid);
                        }
                        None
                    }
                    Err(error) => return Err(error),
                };

                // A known verdict needs no further ancestry or execution.
                let Some(parent) = parent else {
                    return Ok(Prepared {
                        ancestry,
                        replay: None,
                        verify: false,
                        timer,
                    });
                };
                (
                    parent.clone(),
                    BoxedAncestry::new(marshal_ancestry::with_prefix([block, parent], ancestry)),
                )
            } else {
                (
                    block.clone(),
                    BoxedAncestry::new(marshal_ancestry::with_prefix([block], ancestry)),
                )
            };

            // Replay only the missing path back to known state.
            let replay = if execution.holds_state(&parent.digest()) {
                None
            } else {
                Some(
                    execution
                        .prepare_replay(&context, &marshal, parent, verification_round)
                        .await?,
                )
            };

            Ok(Prepared {
                ancestry,
                replay,
                verify,
                timer,
            })
        }
    }

    /// Walks the replay path in height order, then verifies the requested block.
    pub(in crate::stateful::actor) fn next<P>(
        &self,
        context: &E,
        provider: &P,
        prepared: &mut Prepared<A::Block>,
    ) -> Next<A::Block>
    where
        P: BlockProvider<Block = A::Block> + Clone,
    {
        // Finalization can advance several heights during a fetch or between steps.
        // Retain the anchor step itself so admission compares its digest.
        //
        //     replay  1 -> 2 -> 3 -> 4     requested 5
        //                       ^
        //     skip 1 and 2    anchor
        let mut historical = false;
        if let Some(path) = &mut prepared.replay {
            let height = self.execution.branch_anchor().height;
            while let Some(skipped) = path.blocks.pop_if(|block| block.height() < height) {
                path.parent = skipped;
            }
            if let Some(ancestry) = self.execution.next_replay(context, provider, path) {
                return Next::Process(ancestry);
            }

            // A proposal must fork from its parent. Only a verification can finish
            // from the historical block once the anchor has passed that height.
            historical = prepared.verify
                && prepared
                    .ancestry
                    .peek()
                    .expect("verification must hold its block")
                    .height()
                    < height;
            prepared.replay = None;
        }

        // Move the caller's block into its last step. A fresh cursor can be missing
        // that block or subscribe to the same parent a second time.
        if !std::mem::take(&mut prepared.verify) {
            return Next::Complete;
        }
        let ancestry = std::mem::replace(
            &mut prepared.ancestry,
            BoxedAncestry::new(marshal_ancestry::from_iter::<A::Block>([])),
        );
        if historical {
            Next::CheckHistory(ancestry)
        } else {
            Next::Process(ancestry)
        }
    }

    /// Processes one step from [`Self::next`] as a candidate, sharing the call with concurrent
    /// requests for the same block, and caches a valid result.
    ///
    /// The returned future holds the shared call even before its first poll. The last holder to
    /// leave cancels the call. Use the actor's `context` so processing can outlive any one request.
    pub(in crate::stateful::actor) fn process(
        &self,
        context: E,
        ancestry: BoxedAncestry<A::Block>,
    ) -> impl Future<Output = Result<(), PrepareBatchesError>> + Send + use<E, A> {
        let digest = ancestry
            .peek()
            .expect("prepared execution must have its block")
            .digest();
        let flight = self.execution.join_flight(&self.app, context, ancestry);
        async move {
            // The actor can finalize another branch after the shared flight completes
            // but before this holder polls. Only a competing finalization marks the entry.
            let discarded = flight.await.inspect_err(|error| {
                warn!(?digest, ?error, "candidate processing failed");
            })?;
            if discarded.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(PrepareBatchesError::Invalid);
            }
            Ok(())
        }
    }

    /// Build on the first block of `ancestry`. An ordinary proposal yields [`Handoff::Vote`]
    /// or [`Handoff::Wait`]. A prepare request keeps the application's handoff decision.
    ///
    /// The caller must recover the parent and place it at the front of `ancestry`. A built
    /// block's state is cached before the future resolves.
    ///
    /// ```text
    ///   this future (the actor's task)             application task (child of `context`)
    ///   ------------------------------             ---------------------------------------
    ///   fork batches from the parent
    ///   spawn ---------------------------------->  prepare or propose on its own clone,
    ///   await the task                             with the batches, ancestry and input
    ///   assert commitments, parent and round  <--  Proposed, or an error
    ///   compute the block digest
    ///   check and insert in the cache (no await in between)
    /// ```
    ///
    /// Caller cancellation aborts the child and checks its result. At mailbox closure
    /// or an interrupted flush, the actor checks completed results and leaves unfinished
    /// calls to the supervisor.
    ///
    /// Returns [`PrepareBatchesError::Stale`] if a finalization invalidated the parent,
    /// the application's batches, or the built state. Returns [`PrepareBatchesError::Invalid`] if the
    /// application reports an invalid execution, and [`PrepareBatchesError::Closed`] if the
    /// databases close or the application task is interrupted. `context` supervises the
    /// task and reports runtime shutdown.
    ///
    /// Panics if the application panics, if it proposes a block that does not build on the
    /// parent, does not carry the requested round, or whose state does not match its commitments,
    /// or if it fails fatally while the runtime is still running.
    pub(in crate::stateful::actor) async fn build<T: Strategy>(
        self,
        (context, failure): (E, Arc<OnceLock<String>>),
        strategy: T,
        consensus_context: A::Context,
        ancestry: BoxedAncestry<A::Block>,
        input: Input<A::Input, A::Provider>,
        proposal: &mut Proposal<Digested<A::Block>>,
    ) -> Result<Handoff<Digested<A::Block>>, PrepareBatchesError> {
        let Self { app, execution } = self;
        let handoff = matches!(proposal, Proposal::Prepare(_));
        let mut cancelled = pin!(poll_fn(|cx| proposal.poll_cancelled(cx)));
        let timer = execution.metrics.propose_duration.timer(&context);

        let parent = ancestry
            .peek()
            .expect("recovered ancestry must begin with the proposal's parent")
            .digest();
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
                        let _ = failure.set(format!("build failed: {err}"));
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
                        let _ = failure.set(PANIC.into());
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
                debug!(?parent, "proposal abandoned: databases are closed");
                return Err(PrepareBatchesError::Closed);
            }
            Err(err @ ExecutionError::Fatal(_)) => {
                fail_unless_stopped(context.stopped(), format!("build failed: {err}")).await
            }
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
