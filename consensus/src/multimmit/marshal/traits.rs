//! Multimmit's marshal as an engine-neutral [`Ledger`] of its finalized stream.
//!
//! The stream interleaves many producer chains, so it is not [`Linear`](crate::marshal::Linear):
//! a block's height is its height in its own chain, not its index.

use super::{Error, Floor, Mailbox, Update};
use crate::{
    marshal::{Boundary, Delivery, Finalized, Floors, Ledger, Reported},
    multimmit::{
        scheme::Scheme,
        types::{Body, TransactionBlock},
    },
    types::OutputIndex,
};
use commonware_cryptography::Hasher;
use commonware_utils::{acknowledgement::Exact, channel::oneshot};
use std::num::NonZeroUsize;
use tracing::debug;

impl<B: crate::Block> Delivery for Update<B> {
    type Block = B;
    type Acknowledgement = Exact;

    fn reported(self) -> Reported<B> {
        match self {
            Self::Block {
                index,
                block,
                acknowledgement,
            } => Reported::Finalized(Finalized {
                index,
                block,
                acknowledgement,
            }),
            Self::Final(block) => Reported::Final(block),
            Self::Boundary {
                through,
                record,
                acknowledgement,
            } => Reported::Boundary(Boundary {
                through,
                id: record,
                acknowledgement,
            }),
        }
    }
}

impl<H, S, B> Ledger for Mailbox<H, S, B>
where
    H: Hasher,
    S: Scheme,
    B: Body<H>,
{
    type Block = TransactionBlock<H, B>;
    type Error = Error;

    async fn prune(&self, below: OutputIndex) -> Result<(), Error> {
        Self::prune(self, below).await
    }

    fn ack_window(&self) -> NonZeroUsize {
        self.max_pending_acks()
    }
}

impl<H, S, B> Floors for Mailbox<H, S, B>
where
    H: Hasher,
    S: Scheme,
    B: Body<H>,
{
    type Floor = Floor<S, H::Digest>;

    async fn floor_at(&self, at: OutputIndex) -> Result<Option<(OutputIndex, Self::Floor)>, Error> {
        Self::floor_at(self, at).await
    }

    /// Delivery resumes after the durably acknowledged output, which an installed floor or an
    /// acknowledgement advances. A marshal with no floor that acknowledged nothing has no
    /// resume point. A floor at index zero is one: it is durable and excludes older floors.
    async fn resume_index(&self) -> Result<Option<OutputIndex>, Error> {
        let progress = self.progress().await?;
        let resumes = progress.floor.is_some() || progress.acknowledged.get() > 0;
        Ok(resumes.then_some(progress.acknowledged))
    }

    /// The floor's index is the sum of its emitted frontier's heights (decoding bounds the sum),
    /// which installing the floor authenticates. Only a floor marshal refuses is rejected: a
    /// busy, closed or failed marshal is an error.
    async fn install(
        &self,
        floor: Self::Floor,
        at_most: OutputIndex,
        commit: oneshot::Sender<()>,
    ) -> Result<Option<OutputIndex>, Error> {
        let Some(index) = floor
            .emitted()
            .iter()
            .try_fold(0u64, |sum, block| sum.checked_add(block.height().get()))
        else {
            return Ok(None);
        };
        if index > at_most.get() {
            return Ok(None);
        }
        match self.install_floor_within(floor, at_most, commit).await {
            Ok(()) => Ok(Some(OutputIndex::new(index))),
            Err(Error::Rejected(reason)) => {
                debug!(reason, "marshal rejected the floor");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::{testing::TestBody, types::TransactionBlock};
    use commonware_cryptography::Sha256;
    use commonware_utils::Acknowledgement as _;
    use futures::FutureExt as _;

    #[test]
    fn a_boundary_reports_as_one_with_its_acknowledgement() {
        let (acknowledgement, waiter) = Exact::handle();
        let record = Sha256::hash(&[b"record".as_slice()]);
        let update = Update::<TransactionBlock<Sha256, TestBody>>::Boundary {
            through: OutputIndex::new(7),
            record,
            acknowledgement,
        };
        let Reported::Boundary(boundary) = update.reported() else {
            panic!("a boundary reports as a boundary");
        };
        assert_eq!(boundary.through, OutputIndex::new(7));
        assert_eq!(boundary.id, record);
        boundary.acknowledgement.acknowledge();
        assert!(matches!(waiter.now_or_never(), Some(Ok(()))));
    }
}
