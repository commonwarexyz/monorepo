//! Engine-neutral views of a marshal's finalized stream.
//!
//! Every consensus engine's marshal delivers finalized blocks to its application in order, each at
//! the next [`OutputIndex`]. The traits here let code downstream of consensus consume that stream
//! without naming the engine:
//!
//! - [`Delivery`]: an item a marshal reports to its application, which may carry a [`Finalized`]
//!   block.
//! - [`Ledger`]: the finalized stream's retention and acknowledgement window.
//! - [`Linear`]: a stream that is one chain, whose blocks' heights are their indices.

use super::{
    Update,
    core::{Mailbox, Variant},
};
use crate::{
    Block, Heightable as _,
    simplex::scheme::Scheme,
    types::{Height, OutputIndex},
};
use commonware_cryptography::Digested;
use commonware_utils::{Acknowledgement, acknowledgement::Exact};
use std::{convert::Infallible, future::Future, num::NonZeroUsize};

/// A finalized block at its index in a marshal's stream.
#[derive(Clone, Debug)]
pub struct Finalized<B: Block, A = Exact> {
    /// The block's index in the stream.
    pub index: OutputIndex,
    /// The finalized block.
    pub block: Digested<B>,
    /// Acknowledged once the consumer has durably processed the block.
    ///
    /// The marshal keeps redelivering the block after a restart until it is acknowledged.
    pub acknowledgement: A,
}

/// An item a marshal reports to its application.
pub trait Delivery: Send + 'static {
    /// The block type of the stream.
    type Block: Block;

    /// The acknowledgement a finalized block carries.
    type Acknowledgement: Acknowledgement;

    /// Returns the finalized block this item carries, or `None` for an advisory item.
    fn finalized(self) -> Option<Finalized<Self::Block, Self::Acknowledgement>>;
}

impl<B: Block, A: Acknowledgement> Delivery for Finalized<B, A> {
    type Block = B;
    type Acknowledgement = A;

    fn finalized(self) -> Option<Self> {
        Some(self)
    }
}

/// A marshal's finalized stream, as its consumer bounds what the marshal retains.
pub trait Ledger: Clone + Send + Sync + 'static {
    /// The block type of the stream.
    type Block: Block;

    /// Why the marshal could not serve a request, such as a full queue or a stopped marshal.
    ///
    /// The same request may succeed if retried.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Allows the marshal to drop finalized data below `below`.
    ///
    /// Blocks at and above `below` stay retained, and so does everything the marshal still needs
    /// to deliver unacknowledged blocks. A marshal may keep more.
    fn prune(&self, below: OutputIndex) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Returns how many delivered blocks may await acknowledgement at once.
    fn ack_window(&self) -> NonZeroUsize;
}

/// A [`Ledger`] whose stream is one chain: the block at index `i` has height `i`, and its parent is
/// the block at index `i - 1`.
pub trait Linear: Ledger {}

impl<B: crate::Block, A: Acknowledgement> Delivery for Update<B, A> {
    type Block = B;
    type Acknowledgement = A;

    fn finalized(self) -> Option<Finalized<B, A>> {
        match self {
            Self::Tip(..) => None,
            Self::Block(block, acknowledgement) => Some(Finalized {
                index: OutputIndex::new(block.height().get()),
                block,
                acknowledgement,
            }),
        }
    }
}

impl<S, V> Ledger for Mailbox<S, V>
where
    S: Scheme<V::Commitment>,
    V: Variant,
{
    type Block = V::ApplicationBlock;

    /// Marshal serves every request, and answers none once it stops.
    type Error = Infallible;

    async fn prune(&self, below: OutputIndex) -> Result<(), Infallible> {
        Self::prune(self, Height::new(below.get()));
        Ok(())
    }

    fn ack_window(&self) -> NonZeroUsize {
        self.max_pending_acks
    }
}

impl<S, V> Linear for Mailbox<S, V>
where
    S: Scheme<V::Commitment>,
    V: Variant,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        marshal::{
            core::Processed,
            mocks::harness::{
                B as Block, BLOCKS_PER_EPOCH, LINK, NAMESPACE, NUM_VALIDATORS, PAGE_CACHE_SIZE,
                PAGE_SIZE, QUORUM, StandardHarness, TestHarness as _, V, ValidatorHandle,
                make_raw_block, setup_network_with_participants,
            },
        },
        simplex::{scheme::bls12381_threshold::vrf as bls12381_threshold_vrf, types::Proposal},
        types::{Epoch, Epocher as _, FixedEpocher, Round, View},
    };
    use commonware_cryptography::{
        Digested, Digestible as _, Hasher as _, Sha256, certificate::mocks::Fixture,
    };
    use commonware_runtime::{
        Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZUsize, acknowledgement::Exact};
    use std::{sync::Arc, time::Duration};

    #[test]
    fn blocks_are_finalized_at_their_height_and_tips_are_advisory() {
        let block: Arc<Block> = Arc::new(make_raw_block(
            Sha256::hash(&[b"parent"]),
            Height::new(7),
            0,
        ));
        let round = Round::new(Epoch::zero(), View::new(9));
        let tip = Update::<Block, Exact>::Tip(round, Height::new(7), block.digest());
        assert!(tip.finalized().is_none());

        let (acknowledgement, _waiter) = Exact::handle();
        let finalized = Update::Block(
            Digested::precomputed(Arc::clone(&block), block.digest()),
            acknowledgement,
        )
        .finalized()
        .unwrap();
        assert_eq!(finalized.index, OutputIndex::new(7));
        assert!(Arc::ptr_eq(&finalized.block.inner_shared(), &block));
        assert_eq!(finalized.block.digest(), block.digest());
    }

    #[test]
    fn mailbox_ledger_prune_and_ack_window() {
        let runner = deterministic::Runner::new(
            deterministic::Config::new().with_timeout(Some(Duration::from_secs(60))),
        );
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            // Prunable validator: finalize and acknowledge 20 blocks, then prune below 15.
            let validator = participants[0].clone();
            let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
            let (mut mailbox, extra, application) = StandardHarness::setup_prunable_validator(
                context.child("prunable"),
                &oracle,
                validator.clone(),
                &schemes,
                "ledger-prune-test",
                page_cache,
            )
            .await;
            assert_eq!(Ledger::ack_window(&mailbox), NZUsize!(1));

            let mut parent = Sha256::hash(&[b""]);
            let mut parent_commitment =
                StandardHarness::genesis_parent_commitment(NUM_VALIDATORS as u16);
            let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
            for i in 1..=20u64 {
                let block = StandardHarness::make_test_block(
                    parent,
                    parent_commitment,
                    Height::new(i),
                    i,
                    NUM_VALIDATORS as u16,
                );
                let commitment = StandardHarness::commitment(&block);
                parent = StandardHarness::digest(&block);
                parent_commitment = commitment;
                let bounds = epocher.containing(Height::new(i)).unwrap();
                let round = Round::new(bounds.epoch(), View::new(i));

                let mut handle = ValidatorHandle::<StandardHarness> {
                    mailbox: mailbox.clone(),
                    extra: extra.clone(),
                };
                StandardHarness::verify_for_prune(&mut handle, round, &block).await;
                context.sleep(LINK.latency).await;

                let proposal = Proposal {
                    round,
                    parent: View::new(i - 1),
                    payload: commitment,
                };
                let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
                StandardHarness::report_finalization(&mut mailbox, finalization).await;
            }

            while application.tip().map(|(height, _)| height) != Some(Height::new(20)) {
                context.sleep(Duration::from_millis(10)).await;
            }
            while mailbox.get_processed().await.map(Processed::height) != Some(Height::new(20)) {
                context.sleep(Duration::from_millis(10)).await;
            }

            Ledger::prune(&mailbox, OutputIndex::new(15)).await.unwrap();
            // Wait until section 0 (heights 1..=9) is pruned, then confirm 15..=20 stay readable.
            while mailbox.get_block(Height::new(1)).await.is_some() {
                context.sleep(Duration::from_millis(10)).await;
            }
            for i in 15..=20u64 {
                assert!(
                    mailbox.get_block(Height::new(i)).await.is_some(),
                    "block {i} must remain readable after pruning below 15"
                );
            }
        });
    }
}
