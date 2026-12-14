//! Durable boundary between two native Marshal segments.
//!
//! Persist the decision before offering any part of its payment tail. Keep the
//! original signatures in an immutable record and update only a compact cursor
//! per acknowledgement. An empty tail still has one application boundary.

use super::{OutputIndex, store::record::DurableRecord};
use crate::{
    multimmit::{
        config::Protocol,
        epoch::{Error, Selected},
        types::{BlockRef, CertificateId},
    },
    types::Epoch,
};
use bytes::Bytes;
use commonware_codec::RangeCfg;
use commonware_cryptography::Digest;
use commonware_storage::Context;

/// The next obligation across a change of committee. Acknowledge after
/// durably applying the block or recording the boundary in application state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery<D: Digest> {
    /// Fetch this exact block from the transferred boundary data. The old
    /// Marshal can also serve it if it acquired this unplaced block.
    Payment {
        /// Next global block position.
        index: OutputIndex,
        /// Old chain, height and digest.
        block: BlockRef<D>,
    },
    /// Marks completion of the old stream, including an empty payment suffix.
    End {
        /// Epoch whose input ended.
        epoch: Epoch,
        /// Last global block position.
        through: OutputIndex,
        /// Selected closing proof.
        proof: CertificateId<D>,
    },
}

/// Delivery state for one verified transition. Only one owner may open a
/// deployment's boundary partition at once, like the underlying Marshal stores.
pub struct Handoff<E: Context, D: Digest> {
    selected: Selected<D>,
    cursor: DurableRecord<E, (D, u64)>,
    acknowledged: usize,
}

/// The application attempted to cross an inconsistent boundary or storage failed.
#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    /// The last delivered prefix or the selected proof disagrees.
    #[error(transparent)]
    Transition(#[from] Error),
    /// Boundary storage failed.
    #[error("handoff storage failed")]
    Storage(#[source] super::types::Failure),
}

impl From<super::store::Error> for HandoffError {
    fn from(error: super::store::Error) -> Self {
        Self::Storage(super::types::Failure::from(super::types::Cause::Storage(
            error,
        )))
    }
}

impl<E: Context, D: Digest> Handoff<E, D> {
    /// Commit a verified decision after the old Marshal has durably delivered
    /// the complete frozen prefix. Use one stable prefix for all epochs.
    /// Restart with the same verified candidate and the old segment's cursor.
    pub async fn open(
        context: E,
        prefix: &str,
        selected: Selected<D>,
        frozen_through: OutputIndex,
    ) -> Result<Self, HandoffError> {
        let candidate = selected.candidate();
        if frozen_through
            .get()
            .checked_add(candidate.tail().len() as u64)
            != Some(candidate.through())
        {
            return Err(Error::Missing.into());
        }
        let epoch = candidate.epoch().get();
        let mut link = DurableRecord::<_, (Bytes, Bytes)>::init(
            context.child("decision"),
            format!("{prefix}_link_{epoch}"),
            (
                RangeCfg::from(1..=candidate.proof_limit),
                RangeCfg::from(1..=selected.witness_limit),
            ),
            None,
        )
        .await?;
        match link.get()? {
            Some((old, _)) if old != candidate.proof() => return Err(Error::Conflict.into()),
            Some(_) => {}
            None => {
                link.put_sync((candidate.proof().clone(), selected.witness().clone()))
                    .await?
            }
        }
        let cursor = DurableRecord::<_, (D, u64)>::init(
            context.child("progress"),
            format!("{prefix}_progress_{epoch}"),
            ((), ()),
            None,
        )
        .await?;
        let acknowledged = match cursor.get()? {
            Some((id, count))
                if id == &candidate.id().get() && *count <= candidate.tail().len() as u64 + 1 =>
            {
                *count as usize
            }
            Some(_) => return Err(Error::Conflict.into()),
            None => 0,
        };
        Ok(Self {
            selected,
            cursor,
            acknowledged,
        })
    }

    /// Read both original native proofs after restart. Authenticate the first
    /// with [super::epochs::Epochs::close] and the second with
    /// [super::epochs::Epochs::select] before opening the boundary.
    pub async fn proofs(
        context: E,
        prefix: &str,
        old: Epoch,
        max_bytes: usize,
    ) -> Result<Option<(Bytes, Bytes)>, HandoffError> {
        if max_bytes == 0 {
            return Err(Error::Configuration.into());
        }
        let bound = RangeCfg::from(1..=max_bytes);
        let link = DurableRecord::<_, (Bytes, Bytes)>::init(
            context,
            format!("{prefix}_link_{}", old.get()),
            (bound, bound),
            None,
        )
        .await?;
        Ok(link.get()?.cloned())
    }

    /// Return the first unacknowledged item, including after a crash.
    pub fn pending(&self) -> Option<Delivery<D>> {
        let c = self.selected.candidate();
        if let Some(&block) = c.tail().get(self.acknowledged) {
            let remaining = c.tail().len() - self.acknowledged;
            return Some(Delivery::Payment {
                index: OutputIndex::new(c.through() - remaining as u64 + 1),
                block,
            });
        }
        (self.acknowledged == c.tail().len()).then_some(Delivery::End {
            epoch: c.epoch(),
            through: OutputIndex::new(c.through()),
            proof: c.id(),
        })
    }

    /// Record the exact application acknowledgement before advancing.
    pub async fn acknowledge(mut self, item: Delivery<D>) -> Result<Self, HandoffError> {
        if self.pending() != Some(item) {
            return Err(Error::Conflict.into());
        }
        self.acknowledged += 1;
        self.cursor
            .put_sync((
                self.selected.candidate().id().get(),
                self.acknowledged as u64,
            ))
            .await?;
        Ok(self)
    }

    /// Construct the active protocol only after all boundary acknowledgements.
    pub fn activate(&self, opening: Protocol<D>) -> Result<Protocol<D>, Error> {
        if self.pending().is_some() {
            return Err(Error::Missing);
        }
        opening.adopt(&self.selected)
    }
}
