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

/// Application of the example. Its blocks carry no transactions.
///
/// Wrapped by marshal's [Inline](commonware_consensus::marshal::standard::Inline), it proposes
/// and verifies blocks for the consensus engine of each epoch. As marshal's reporter, it
/// receives every finalized block in order. Clones share the finalized tip.
#[derive(Clone, Default)]
pub struct Application {
    tip: Arc<Mutex<Option<(Height, Digest)>>>,
}

impl Application {
    /// Returns an application that has seen no finalized block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the height and digest of the latest finalized block marshal delivered since
    /// the node started, if any.
    pub fn tip(&self) -> Option<(Height, Digest)> {
        *self.tip.lock()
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
        let earliest = parent.inner().timestamp.saturating_add(BLOCK_INTERVAL);
        let now = context.current().epoch_millis();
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
        _: (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        // The stream starts with the block to verify, then its parent. Marshal has already
        // checked that the block names the parent and sits one height above it.
        let (Some(block), Some(parent)) = (ancestry.next().await, ancestry.next().await) else {
            return false;
        };
        block.inner().timestamp > parent.inner().timestamp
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
        info!(%height, digest = %block.digest(), "finalized block");
        *self.tip.lock() = Some((height, block.digest()));
        acknowledgement.acknowledge();
        Feedback::Ok
    }
}
