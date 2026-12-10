//! Propose and verify blocks, and follow the finalized chain.

use crate::types::{Block, Digest, PublicKey, Scheme};
use commonware_actor::Feedback;
use commonware_consensus::{
    Application as ConsensusApplication, Heightable as _, Reporter,
    marshal::{Update, ancestry::Ancestry},
    simplex::types::Context,
    types::Height,
};
use commonware_cryptography::{Digested, Digestible as _};
use commonware_parallel::Sequential;
use commonware_runtime::Clock;
use commonware_utils::{Acknowledgement as _, SystemTimeExt as _, sync::Mutex};
use futures::StreamExt as _;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::info;

/// Minimum gap between the timestamp of a proposed block and that of its parent, in
/// milliseconds.
const BLOCK_INTERVAL: u64 = 250;

/// Fixed consensus cutoff for block timestamps: 2200-01-01T00:00:00Z.
///
/// Different platforms have different `SystemTime` limits, so a fixed cap keeps
/// block validity deterministic and prevents `SystemTime` overflow.
const MAX_BLOCK_TIMESTAMP_MS: u64 = 7_258_118_400_000;

/// Farthest the timestamp of a block may be ahead of the verifier's clock without waiting, in
/// milliseconds. Blocks farther ahead sleep until the local clock enters this window.
const MAX_LEAD: u64 = 5_000;

/// Application of the example. Its blocks carry no transactions.
///
/// Wrapped by marshal's [Inline](commonware_consensus::marshal::standard::Inline), it proposes
/// and verifies blocks for the consensus engine of each epoch. As marshal's reporter, it
/// receives every finalized block in order. Clones share what it was delivered.
#[derive(Clone, Default)]
pub struct Application {
    delivered: Arc<Mutex<Option<Delivered>>>,
}

/// The finalized blocks marshal delivered since the node started.
#[derive(Clone, Copy)]
struct Delivered {
    /// Height of the first block.
    first: Height,

    /// Height and digest of the latest block.
    tip: (Height, Digest),
}

impl Application {
    /// Returns an application that has seen no finalized block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the height of the first finalized block marshal delivered since the node
    /// started, if any. Every height from it through [Application::tip] was delivered in order.
    pub fn first(&self) -> Option<Height> {
        self.delivered.lock().map(|delivered| delivered.first)
    }

    /// Returns the height and digest of the latest finalized block marshal delivered since
    /// the node started, if any.
    pub fn tip(&self) -> Option<(Height, Digest)> {
        self.delivered.lock().map(|delivered| delivered.tip)
    }
}

impl<E: Clock> ConsensusApplication<E> for Application {
    type SigningScheme = Scheme;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (context, _): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Option<Digested<Self::Block>> {
        // The stream starts with the block to extend.
        let parent = ancestry.next().await?;

        // Wait until the block interval has passed since the parent.
        let now = context.current().epoch_millis();
        let earliest = parent.inner().timestamp.checked_add(BLOCK_INTERVAL)?;
        if earliest > MAX_BLOCK_TIMESTAMP_MS {
            return None;
        }
        if now < earliest {
            context.sleep(Duration::from_millis(earliest - now)).await;
        }

        // A timestamp after the parent's keeps the block valid when the local clock is behind.
        let timestamp = context.current().epoch_millis().max(earliest);
        if timestamp > MAX_BLOCK_TIMESTAMP_MS {
            return None;
        }
        let block = Block::new(parent.digest(), parent.height().next(), timestamp);
        Some(Digested::compute(block, &Sequential).await)
    }

    async fn verify(
        &mut self,
        (context, _): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        // The stream starts with the block to verify, then its parent. Marshal has already
        // checked that the block names the parent and sits one height above it.
        let (Some(block), Some(parent)) = (ancestry.next().await, ancestry.next().await) else {
            return false;
        };

        // Reject only on deterministic protocol rules. Never reject on the local clock: verify
        // gates certification, which Simplex requires to be deterministic across validators.
        let timestamp = block.inner().timestamp;
        if timestamp <= parent.inner().timestamp || timestamp > MAX_BLOCK_TIMESTAMP_MS {
            return false;
        }

        // Wait until the local clock enters the lead window. If the block is dated too far
        // ahead, consensus cancels this future when the view times out or finalization retires
        // the round. The cap above keeps this SystemTime addition in range on every platform.
        let deadline =
            SystemTime::UNIX_EPOCH + Duration::from_millis(timestamp.saturating_sub(MAX_LEAD));
        context.sleep_until(deadline).await;
        true
    }
}

impl Reporter for Application {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        // A tip update names a finalized block that marshal may not hold yet.
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };

        // Marshal delivers blocks in order and may deliver one again after a restart.
        let height = block.height();
        let tip = (height, block.digest());
        info!(%height, digest = %tip.1, "finalized block");
        let mut delivered = self.delivered.lock();
        match delivered.as_mut() {
            None => *delivered = Some(Delivered { first: height, tip }),
            Some(delivered) => {
                assert_eq!(
                    height,
                    delivered.tip.0.next(),
                    "marshal must deliver each block one height above the last"
                );
                delivered.tip = tip;
            }
        }
        drop(delivered);
        acknowledgement.acknowledge();
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        marshal::ancestry,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use rstest::rstest;

    /// Checks that verification succeeds immediately within [MAX_LEAD] and sleeps until the
    /// local clock enters the lead window when the block is farther ahead.
    #[rstest]
    #[case::at_the_bound(MAX_LEAD, 0)]
    #[case::past_the_bound(MAX_LEAD + 500, 500)]
    fn verify_waits_for_lead_window(#[case] lead: u64, #[case] expected_wait: u64) {
        deterministic::Runner::default().start(|context| async move {
            // Build a parent at the local time and a child `lead` ahead of the local clock.
            context.sleep(Duration::from_secs(1)).await;
            let now = context.current().epoch_millis();
            let genesis = Block::genesis().digest();
            let parent =
                Digested::compute(Block::new(genesis, Height::new(1), now), &Sequential).await;
            let block = Block::new(parent.digest(), Height::new(2), now + lead);
            let block = Digested::compute(block, &Sequential).await;

            // Verify the child in the view after its parent.
            let consensus = Context {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::new(1), parent.digest()),
            };
            let mut application = Application::new();
            let verified = application
                .verify(
                    (context.child("verify"), consensus),
                    ancestry::from_iter([block, parent]),
                )
                .await;
            assert!(verified);
            assert_eq!(context.current().epoch_millis(), now + expected_wait);
        });
    }

    /// Checks that verification rejects timestamps not strictly after the parent or past
    /// [MAX_BLOCK_TIMESTAMP_MS] without sleeping.
    #[rstest]
    #[case::equal_to_parent(1_000)]
    #[case::past_max_timestamp(MAX_BLOCK_TIMESTAMP_MS + 1)]
    fn verify_rejects_out_of_range_timestamps(#[case] timestamp: u64) {
        deterministic::Runner::default().start(|context| async move {
            context.sleep(Duration::from_secs(1)).await;
            let now = context.current().epoch_millis();
            let genesis = Block::genesis().digest();
            let parent =
                Digested::compute(Block::new(genesis, Height::new(1), now), &Sequential).await;
            let block = Block::new(parent.digest(), Height::new(2), timestamp);
            let block = Digested::compute(block, &Sequential).await;

            let consensus = Context {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::new(1), parent.digest()),
            };
            let mut application = Application::new();
            let verified = application
                .verify(
                    (context.child("verify"), consensus),
                    ancestry::from_iter([block, parent]),
                )
                .await;
            assert!(!verified);
            assert_eq!(context.current().epoch_millis(), now);
        });
    }
}
