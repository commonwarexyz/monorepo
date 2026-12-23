//! Retain executed checkpoints across Multimmit committee changes.
//!
//! Open one [Pin] partition per chain, schedule and closing epoch. Acquire a
//! recovery path for each candidate before voting for it, including a switch
//! away from the preferred candidate. A checkpoint from an earlier committee
//! can cover the same prefix through several empty epochs.
//!
//! Pass [Pin::holds] to Multimmit's `open_successor` and `acquire`. The application
//! owns the state and replay data. Limit pruning to the pinned base and retain
//! the floor and replay inputs until the promise ends. Multimmit can reuse a
//! prepared candidate without checking custody again.
//!
//! Before the first scheduled proof, use [Pin::genesis] with the chain's
//! trusted genesis and retain all replay data. Continue the same schedule
//! across epochs. Limit backlog or offload replay data and epoch proofs if
//! certification stalls, including across empty epochs.
//! Marshal's [Handoff](commonware_consensus::multimmit::marshal::handoff::Handoff)
//! persists the selection witness before delivering the winning tail.
//!
//! Keep serving the old partition until enough successor replicas can serve the
//! whole recovery path, including that witness, despite faults and outages.
//! A local checkpoint alone cannot establish remote availability.

use bytes::Bytes;
use commonware_codec::{Codec, Decode, RangeCfg};
use commonware_consensus::{
    Block,
    aggregation::types::{Certificate, Item},
    multimmit::{epoch::Candidate, marshal::OutputIndex},
    types::{Epoch, Height},
};
use commonware_cryptography::certificate::Verifier;
use commonware_parallel::Strategy;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::U64;
use rand_core::CryptoRng;
use std::{num::NonZeroU64, ops::RangeInclusive};

#[cfg(test)]
pub(crate) mod tests;

/// Returns the height of the block checkpoint `checkpoint` certifies when checkpoints are taken
/// every `interval` blocks, or `None` if it exceeds the height space.
pub(crate) fn block_height(checkpoint: Height, interval: NonZeroU64) -> Option<Height> {
    checkpoint
        .get()
        .checked_add(1)?
        .checked_mul(interval.get())
        .map(|end| Height::new(end - 1))
}

/// Trusted signing parameters from the selected epoch history.
///
/// Use the chain's signing namespace and global checkpoint interval. The range
/// restricts the executed block heights this committee may certify.
pub struct Authority<V> {
    /// Committee that signed the checkpoint.
    pub epoch: Epoch,
    /// Eligible executed block heights.
    pub heights: RangeInclusive<Height>,
    /// Number of blocks per checkpoint. Checkpoint index `i` certifies block
    /// height `(i + 1) * interval - 1`.
    pub interval: NonZeroU64,
    /// Historical committee verifier or threshold group key.
    pub verifier: V,
}

/// One durable base for the frozen prefix shared by the opening's candidates.
///
/// The frozen prefix ends at the last ordered output before a candidate's
/// payment tail. The base height counts ordered outputs and cannot exceed it.
/// Candidate-specific suffixes and payment data stay in the application's
/// custody. Check each one separately with [Self::holds].
///
/// A rejected offer leaves the pin unchanged. Call [Self::get] to check
/// whether a base is pinned and [Self::holds] to check custody.
pub struct Pin<E: Context, B: Block + Codec> {
    epoch: Epoch,
    entries: Metadata<E, U64, (B, Option<Bytes>)>,
    block_config: B::Cfg,
    max_proof_bytes: usize,
}

impl<E: Context, B: Block + Codec> Pin<E, B> {
    /// Reopens the same local partition after a crash. Keep the epoch, codec limits
    /// and chain configuration stable for the lifetime of the partition.
    pub async fn open(
        context: E,
        partition: String,
        epoch: Epoch,
        block_config: B::Cfg,
        max_proof_bytes: usize,
    ) -> Result<Self, metadata::Error> {
        let entries = Metadata::init(
            context,
            metadata::Config {
                partition,
                codec_config: (block_config.clone(), RangeCfg::from(..=max_proof_bytes)),
            },
        )
        .await?;
        Ok(Self {
            epoch,
            entries,
            block_config,
            max_proof_bytes,
        })
    }

    /// Pins the locally configured genesis when the full replay path is durable.
    /// A peer cannot supply the trust anchor. A missing proof never selects this path.
    pub async fn genesis(
        self,
        candidate: &Candidate<B::Digest>,
        genesis: B,
        retained: impl FnOnce(&B, &Candidate<B::Digest>) -> Option<OutputIndex>,
    ) -> Result<Self, metadata::Error> {
        if genesis.height().get() != 0 {
            return Ok(self);
        }
        self.store(candidate, genesis, None, retained).await
    }

    /// Verifies and syncs a base in the candidate's frozen prefix. The caller
    /// must check ancestry against the selected history before promising custody.
    ///
    /// Invalid offers leave the partition intact. A retry preserves the first
    /// pin. Supply the same custody check as [Self::holds]. The application
    /// must sync those holds before the check succeeds.
    pub async fn certified<V>(
        self,
        candidate: &Candidate<B::Digest>,
        (block, proof): (B, Bytes),
        retained: impl FnOnce(&B, &Candidate<B::Digest>) -> Option<OutputIndex>,
        authority: &Authority<V>,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<Self, metadata::Error>
    where
        V: for<'a> Verifier<Subject<'a, B::Digest> = &'a Item<B::Digest>>,
    {
        let height = block.height();
        if candidate.epoch() != self.epoch
            || authority.epoch > self.epoch
            || self.get().is_some()
            || proof.len() > self.max_proof_bytes
            || !authority.heights.contains(&height)
            || height.get() > candidate.through() - candidate.tail_len()
        {
            return Ok(self);
        }
        let verifier = &authority.verifier;
        let Ok(certificate) = Certificate::<V, B::Digest>::decode_cfg(
            proof.clone(),
            &verifier.certificate_codec_config(),
        ) else {
            return Ok(self);
        };
        let item = &certificate.item;
        if item.epoch != authority.epoch
            || block_height(item.height, authority.interval) != Some(height)
            || item.digest != block.digest()
            || !certificate.verify(rng, verifier, strategy)
        {
            return Ok(self);
        }
        self.store(candidate, block, Some(proof), retained).await
    }

    async fn store(
        mut self,
        candidate: &Candidate<B::Digest>,
        block: B,
        proof: Option<Bytes>,
        retained: impl FnOnce(&B, &Candidate<B::Digest>) -> Option<OutputIndex>,
    ) -> Result<Self, metadata::Error> {
        if candidate.epoch() != self.epoch
            || self.get().is_some()
            || B::decode_cfg(block.encode(), &self.block_config).is_err()
            || retained(&block, candidate).is_none_or(|floor| floor.get() > block.height().get())
        {
            return Ok(self);
        }
        self.entries = self
            .entries
            .put_sync(U64::new(self.epoch.get()), (block, proof))
            .await?;
        Ok(self)
    }

    /// Returns the pinned block and original certificate. Only trusted genesis
    /// can have no certificate.
    pub fn get(&self) -> Option<&(B, Option<Bytes>)> {
        self.entries.get(&U64::new(self.epoch.get()))
    }

    /// Deletes this partition after the caller confirms replacement custody
    /// and all outstanding joins can recover without it.
    pub async fn destroy(self) -> Result<(), metadata::Error> {
        self.entries.destroy().await
    }

    /// Checks custody before a vote. Return a durable resume index only if
    /// the selected lineage, state, floor, ordered suffix and payment data
    /// for this exact candidate are pinned and available to other replicas.
    /// Recheck those holds on restart, even when the block is still present.
    ///
    /// Returns false without calling `retained` when the candidate closes
    /// another epoch or its frozen prefix ends below the pinned base.
    pub fn holds(
        &self,
        candidate: &Candidate<B::Digest>,
        retained: impl FnOnce(&B, &Candidate<B::Digest>) -> Option<OutputIndex>,
    ) -> bool {
        let Some((block, _)) = self.get() else {
            return false;
        };
        candidate.epoch() == self.epoch
            && block.height().get() <= candidate.through() - candidate.tail_len()
            && retained(block, candidate).is_some_and(|floor| floor.get() <= block.height().get())
    }
}
