//! Propose and verify blocks, and follow the finalized chain.

use crate::types::{Block, Digest, PublicKey, Scheme};
use commonware_actor::Feedback;
use commonware_consensus::{
    Heightable as _, Reporter,
    marshal::{Update, ancestry::Ancestry},
    simplex::types::Context,
    types::Height,
};
use commonware_cryptography::{Digested, Digestible as _};
use commonware_parallel::Sequential;
use commonware_runtime::Clock;
use commonware_utils::{Acknowledgement as _, SystemTimeExt as _, sync::Mutex};
use futures::StreamExt as _;
use std::{sync::Arc, time::Duration};
use tracing::info;

/// Minimum gap between the timestamp of a proposed block and that of its parent, in
/// milliseconds.
const BLOCK_INTERVAL: u64 = 250;

/// Farthest the timestamp of a block may be ahead of the verifier's clock for the block to
/// verify, in milliseconds. The bound tolerates clock drift between honest nodes and keeps a
/// proposer from dating its block far into the future.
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

impl<E: Clock> commonware_consensus::Application<E> for Application {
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
        if now < earliest {
            context.sleep(Duration::from_millis(earliest - now)).await;
        }

        // A timestamp after the parent's keeps the block valid when the local clock is behind.
        let timestamp = context.current().epoch_millis().max(earliest);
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
        let timestamp = block.inner().timestamp;
        let latest = context.current().epoch_millis().saturating_add(MAX_LEAD);
        parent.inner().timestamp < timestamp && timestamp <= latest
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
        Application as _,
        marshal::ancestry,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Runner as _, deterministic};
    use rstest::rstest;

    /// Checks that, with the parent at the local time, a block [MAX_LEAD] ahead of the local
    /// clock verifies and a block one millisecond farther ahead does not.
    #[rstest]
    #[case::at_the_bound(MAX_LEAD, true)]
    #[case::past_the_bound(MAX_LEAD + 1, false)]
    fn verify_bounds_the_lead_of_a_block(#[case] lead: u64, #[case] verifies: bool) {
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
                .verify((context, consensus), ancestry::from_iter([block, parent]))
                .await;
            assert_eq!(
                verified, verifies,
                "a block must verify only if its lead of {lead} ms is at most MAX_LEAD"
            );
        });
    }
}
