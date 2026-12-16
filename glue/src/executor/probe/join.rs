//! Joining a network by state-syncing from a sampled checkpoint.

use super::Mailbox;
use crate::executor::{self, mailbox::JoinProgress};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Block, Roundable as _,
    aggregation::scheme::Scheme,
    marshal::Floors,
    types::{OutputIndex, Round},
};
use commonware_cryptography::Digested;
use commonware_macros::select;
use commonware_runtime::Clock;
use commonware_utils::{NonZeroDuration, channel::oneshot};
use std::{future::Future, pin::pin, time::Duration};
use tracing::{debug, warn};

/// Saves a certified checkpoint and brings marshal and the application up to it.
///
/// A peer can supply a valid floor that skips inputs above the checkpoint. Marshal
/// checks the resume index against the saved checkpoint before committing a floor.
/// The joiner can cancel a stalled fetch until marshal starts its local commit.
///
/// Before installing a floor, the joiner saves the checkpoint as a sync target.
/// It can skip inputs only through the height the application is certain to reach.
/// Once the chain has a base, the joiner repairs delivery through that fixed height.
///
/// Floor repair also needs verified checkpoint replies from `f + 1` validators.
/// An ordinary sample can return a cached checkpoint of unbounded age. Once sync
/// installs a base, peers must retain a compatible floor and the inputs after it
/// until marshal catches up. A checkpoint at the floor needs no later input.
/// Run one joiner per chain and let it own floor installation.
///
/// Each sample asks every validator for a full checkpoint. Sample often enough that
/// peers still serve the state of a sampled checkpoint when the chain starts syncing.
pub async fn join<E, S, B, M>(
    context: E,
    probe: Mailbox<S, B, M::Floor>,
    marshal: M,
    chain: executor::Mailbox<B>,
    resample: NonZeroDuration,
) where
    E: Clock,
    S: Scheme<B::Digest>,
    B: Block,
    M: Floors,
{
    drive(context, probe, marshal, chain, resample).await;
}

/// The executed chain a joining node state-syncs.
pub(super) trait Chain<B: Block>: Send + Sync {
    /// Returns the safe resume bound, or None if the executor stopped.
    fn join_progress(&self) -> impl Future<Output = Option<JoinProgress>> + Send;

    /// Offers a verified checkpoint and waits for the executor to handle it.
    fn sync_to(&self, block: Digested<B>, proof: Bytes) -> impl Future<Output = ()> + Send;
}

impl<B: Block> Chain<B> for executor::Mailbox<B> {
    fn join_progress(&self) -> impl Future<Output = Option<JoinProgress>> + Send {
        Self::join_progress(self)
    }

    async fn sync_to(&self, block: Digested<B>, proof: Bytes) {
        self.sync_to_with_proof(block, proof).await;
    }
}

/// Runs [`join`] over any [`Chain`].
pub(super) async fn drive<E, S, B, M, C>(
    context: E,
    probe: Mailbox<S, B, M::Floor>,
    marshal: M,
    chain: C,
    resample: NonZeroDuration,
) where
    E: Clock,
    S: Scheme<B::Digest>,
    B: Block,
    M: Floors,
    C: Chain<B>,
{
    let mut base = None;
    let mut round = None;
    let mut wait = resample.get();
    loop {
        let at_most = match chain.join_progress().await {
            Some(JoinProgress::Waiting) => None,
            Some(JoinProgress::Syncing(recorded)) => Some(recorded),
            Some(JoinProgress::Based(applied)) => {
                // Freeze the first applied height. A busy consumer can stay ahead of marshal.
                let through = *base.get_or_insert(applied);
                if covered(&marshal, through).await {
                    return;
                }
                Some(through)
            }
            None => return,
        };
        // Acknowledgements can close the last gap without another peer replying.
        let mut sample = pin!(probe.sample_at(at_most));
        let sampled = loop {
            select! {
                result = &mut sample => break result,
                _ = context.sleep(resample.get()) => {
                    let Some(progress) = chain.join_progress().await else {
                        return;
                    };
                    if let JoinProgress::Based(applied) = progress
                        && covered(&marshal, *base.get_or_insert(applied)).await
                    {
                        return;
                    }
                },
            }
        };
        let Some(sampled) = sampled else {
            warn!("probe stopped before marshal caught up");
            return;
        };

        if base.is_none() {
            // Persist even a privately assembled proof before marshal can skip any inputs.
            // The application may finish at an earlier offer while we send this one.
            chain
                .sync_to(sampled.block, sampled.certificate.encode())
                .await;
        }
        let bound = match chain.join_progress().await {
            Some(JoinProgress::Syncing(recorded)) => Some(recorded),
            Some(JoinProgress::Based(applied)) => Some(*base.get_or_insert(applied)),
            Some(JoinProgress::Waiting) => None,
            None => return,
        };
        if let Some(bound) = bound
            && !covered(&marshal, bound).await
        {
            let mut timed_out = false;
            if let Some(new_round) = install(
                &context,
                &marshal,
                sampled.floors,
                round,
                bound,
                wait,
                &mut timed_out,
            )
            .await
            {
                round = Some(new_round);
                wait = resample.get();
            } else if timed_out {
                // Allow a slow honest anchor to finish on a later attempt.
                wait = wait.saturating_add(resample.get());
            }
        }
        context.sleep(resample.get()).await;
    }
}

/// The executed genesis consumes no ordered input.
async fn covered(marshal: &impl Floors, through: OutputIndex) -> bool {
    through == OutputIndex::zero()
        || matches!(marshal.resume_index().await, Ok(Some(index)) if index >= through)
}

/// Try the newest eligible floor first. A peer may pair a genuine checkpoint with a
/// genuine floor above it. Marshal checks the index before committing the floor.
async fn install<M: Floors>(
    context: &impl Clock,
    marshal: &M,
    floors: Vec<M::Floor>,
    above: Option<Round>,
    at_most: OutputIndex,
    wait: Duration,
    timed_out: &mut bool,
) -> Option<Round> {
    for floor in floors {
        let round = floor.round();
        if above.is_some_and(|above| round <= above) {
            break;
        }
        let (commit, mut started) = oneshot::channel();
        let mut attempt = pin!(marshal.install(floor, at_most, commit));
        let result = select! {
            result = &mut attempt => result,
            _ = context.sleep(wait) => {
                // Closing and draining distinguishes a cancelled fetch from a commit
                // that already started. Only the latter can still advance the floor.
                started.close();
                if started.try_recv().is_err() {
                    *timed_out = true;
                    continue;
                }
                attempt.await
            },
        };
        match result {
            Ok(Some(index)) => {
                debug!(?round, %index, "installed marshal's floor");
                return Some(round);
            }
            Ok(None) => debug!(?round, "marshal rejected a floor"),
            Err(error) => {
                warn!(%error, "marshal could not install a floor");
                return None;
            }
        }
    }
    None
}
