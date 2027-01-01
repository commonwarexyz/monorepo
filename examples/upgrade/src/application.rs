//! Propose and verify blocks, and follow the finalized chain across standard and coding
//! epochs.

use crate::types::{Block, CodingBlock, CodingContext, Digest, PublicKey, Verifier};
use commonware_actor::Feedback;
use commonware_consensus::{
    Application as ConsensusApplication, Heightable as _, Reporter,
    simplex::{
        marshal::{Update, blocks::Ancestry},
        types::Context,
    },
    types::Height,
};
use commonware_cryptography::{Digested, Digestible as _};
use commonware_parallel::Sequential;
use commonware_runtime::Clock;
use commonware_utils::{Acknowledgement as _, SystemTimeExt as _, sync::Mutex};
use std::{
    fmt::Display,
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

/// Waits until [BLOCK_INTERVAL] has passed since `parent_timestamp` and returns a valid proposal
/// timestamp.
async fn next_timestamp<E: Clock>(context: &E, parent_timestamp: u64) -> Option<u64> {
    let now = context.current().epoch_millis();
    let earliest = parent_timestamp.checked_add(BLOCK_INTERVAL)?;
    if earliest > MAX_BLOCK_TIMESTAMP_MS {
        return None;
    }
    if now < earliest {
        context.sleep(Duration::from_millis(earliest - now)).await;
    }
    let timestamp = context.current().epoch_millis().max(earliest);
    (timestamp <= MAX_BLOCK_TIMESTAMP_MS).then_some(timestamp)
}

/// Checks deterministic timestamp bounds and waits until the local clock enters [MAX_LEAD].
async fn verify_timestamp<E: Clock>(context: &E, parent_timestamp: u64, timestamp: u64) -> bool {
    // Reject only on deterministic protocol rules. Never reject on the local clock: verify
    // gates certification, which Simplex requires to be deterministic across validators.
    if timestamp <= parent_timestamp || timestamp > MAX_BLOCK_TIMESTAMP_MS {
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

/// Application of the example. Its blocks carry no transactions.
///
/// Wrapped by `marshal::standard::Inline` for standard epochs and via [CodingApplication] by
/// `marshal::coding::Marshaled` for coding epochs, it proposes and verifies blocks for each
/// epoch's engine. As the reporter of both marshals, it receives every finalized block in
/// contiguous height order. Clones share what it was delivered.
#[derive(Clone, Default)]
pub struct Application {
    delivered: Arc<Mutex<Option<Delivered>>>,
}

/// The finalized blocks marshal delivered since the node started.
#[derive(Clone, Copy)]
struct Delivered {
    /// Height of the first block.
    first: Height,

    /// Height of the latest block.
    tip: Height,
}

impl Application {
    /// Returns an application that has seen no finalized block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a handle that shares this application's delivered state for `marshal::coding`.
    pub fn coding(&self) -> CodingApplication {
        CodingApplication(self.clone())
    }

    /// Returns the height of the first finalized block marshal delivered since the node
    /// started, if any. Every height from it through [Application::tip] was delivered in order.
    pub fn first(&self) -> Option<Height> {
        self.delivered.lock().map(|delivered| delivered.first)
    }

    /// Returns the height of the latest finalized block marshal delivered since the node
    /// started, if any.
    pub fn tip(&self) -> Option<Height> {
        self.delivered.lock().map(|delivered| delivered.tip)
    }

    /// Records a finalized block delivered by either marshal, asserting contiguous height order.
    /// `digest` is SHA-256 from the standard marshal and BLAKE3 from the coding marshal.
    fn record_delivery(&self, height: Height, digest: impl Display) {
        info!(%height, %digest, "finalized block");
        let mut delivered = self.delivered.lock();
        match delivered.as_mut() {
            None => {
                *delivered = Some(Delivered {
                    first: height,
                    tip: height,
                })
            }
            Some(delivered) => {
                assert_eq!(
                    height,
                    delivered.tip.next(),
                    "marshal must deliver each block one height above the last"
                );
                delivered.tip = height;
            }
        }
    }
}

impl<E: Clock> ConsensusApplication<E> for Application {
    type Verifier = Verifier;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (context, _): (E, Self::Context),
        Ancestry { parent, .. }: Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let timestamp = next_timestamp(&context, parent.inner().timestamp).await?;
        let block = Block::new(parent.digest(), parent.height().next(), timestamp);
        Some(Digested::compute(block, &Sequential).await)
    }

    async fn verify(
        &mut self,
        (context, _): (E, Self::Context),
        block: Digested<Self::Block>,
        Ancestry { parent, .. }: Ancestry<Self::Block>,
    ) -> bool {
        // Marshal checks that the block extends its parent, by digest and by height, before it
        // calls verify. Only the timestamp is left to check.
        verify_timestamp(&context, parent.inner().timestamp, block.inner().timestamp).await
    }
}

impl Reporter for Application {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.record_delivery(block.height(), block.digest());
        acknowledgement.acknowledge();
        Feedback::Ok
    }
}

/// Adapter of [Application] for `marshal::coding` epochs.
#[derive(Clone)]
pub struct CodingApplication(Application);

impl<E: Clock> ConsensusApplication<E> for CodingApplication {
    type Verifier = Verifier;
    type Context = CodingContext;
    type Block = CodingBlock;
    type Input = ();

    async fn propose(
        &mut self,
        (context, consensus_context): (E, Self::Context),
        Ancestry { parent, .. }: Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let timestamp = next_timestamp(&context, parent.inner().timestamp).await?;
        let block = CodingBlock::new(
            consensus_context,
            parent.digest(),
            parent.height().next(),
            timestamp,
        );
        Some(Digested::compute(block, &Sequential).await)
    }

    async fn verify(
        &mut self,
        (context, _): (E, Self::Context),
        block: Digested<Self::Block>,
        Ancestry { parent, .. }: Ancestry<Self::Block>,
    ) -> bool {
        // Marshal checks that the block extends its parent, by digest and by height, before it
        // calls verify. Only the timestamp is left to check.
        verify_timestamp(&context, parent.inner().timestamp, block.inner().timestamp).await
    }
}

impl Reporter for CodingApplication {
    type Activity = Update<CodingBlock>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.0.record_delivery(block.height(), block.digest());
        acknowledgement.acknowledge();
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::marshal::blocks::Blocks,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use rstest::rstest;

    fn ancestry(parent: Digested<Block>) -> Ancestry<Block> {
        let blocks = Blocks::new(
            parent.height(),
            commonware_utils::NZUsize!(1),
            |_| None,
            |_| async { panic!("timestamp validation needs only the parent") },
        );
        Ancestry { parent, blocks }
    }

    /// Checks that verification succeeds immediately within [MAX_LEAD] and sleeps until the
    /// local clock enters the lead window when the block is farther ahead.
    #[rstest]
    #[case::at_the_bound(MAX_LEAD, 0)]
    #[case::past_the_bound(MAX_LEAD + 500, 500)]
    fn verify_waits_for_lead_window(#[case] lead: u64, #[case] expected_wait: u64) {
        deterministic::Runner::default().start(|context| async move {
            context.sleep(Duration::from_secs(1)).await;
            let now = context.current().epoch_millis();
            let genesis = Block::genesis().digest();
            let parent =
                Digested::compute(Block::new(genesis, Height::new(1), now), &Sequential).await;
            let block = Block::new(parent.digest(), Height::new(2), now + lead);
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
                    block,
                    ancestry(parent),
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
                    block,
                    ancestry(parent),
                )
                .await;
            assert!(!verified);
            assert_eq!(context.current().epoch_millis(), now);
        });
    }
}
