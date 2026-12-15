//! Acquisition and execution steps for speculative requests.
//!
//! A [`Verifier`] turns a verification or a proposal's parent recovery into work the actor can
//! interleave with maintenance: [`Verifier::prepare`] acquires the blocks a request needs without
//! touching the application, [`Verifier::next`] selects one block to process at a time, and
//! [`Verifier::process`] processes that block once for all concurrent requests that need it.

use super::{Application, Execution, PrepareBatchesError, ReplayPath};
use commonware_consensus::{
    Block, CertifiableBlock, Heightable, Roundable,
    simplex::marshal::{
        Identifier,
        ancestry::{self as marshal_ancestry, Ancestry, BlockProvider, BoxedAncestry},
        core::{Mailbox as MarshalMailbox, Variant as MarshalVariant},
    },
};
use commonware_cryptography::{Digestible, certificate::Verifier as CertificateVerifier};
use commonware_runtime::{
    Clock, Spawner,
    telemetry::{metrics::histogram::Timer, traces::TracedExt as _},
};
use commonware_utils::Array;
use futures::StreamExt;
use std::future::{Future, pending};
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

/// Processes candidates for verification and parent recovery against shared speculative state.
pub(in crate::stateful::actor) struct Verifier<E, A>
where
    A: Application<E>,
{
    pub(super) app: A,
    pub(super) execution: Execution<E, A>,
}

impl<E, A> Verifier<E, A>
where
    E: Spawner + Clock,
    A: Application<E>,
{
    /// Acquires a request's block, its parent when `verify` is set, and the missing path to
    /// cached or applied state, without borrowing the application or forking database batches.
    ///
    /// A verification of a cached block, or of a block at or below the branch anchor's height,
    /// needs no execution and is answered from the cache or the canonical block at that height.
    /// A known conflict rules the block out. Without a verdict, missing ancestry leaves
    /// a verification pending and a proposal incomplete. Both keep the path
    /// they already acquired when the anchor advances.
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
        //     replay  1 -- 2 -- 3 -- 4     requested 5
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
                    .expect("verification has a held block")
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
    /// The request joins the processing when this is called, so the returned future holds it
    /// before its first poll. Dropping that future leaves the processing running for any other
    /// request or finalization holding it. The last holder cancels it. `context` must outlive every
    /// request that may join the processing, so it is the actor's.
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
}
