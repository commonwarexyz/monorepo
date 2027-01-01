//! A queued credential change is usable only on a prefix rooted at the
//! selected parent and still present when the pool reserves the next bid.

use super::{Branch, Mempool, MempoolError, Position, Queue, QueueKey, Queued, ShardState};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_primitives::{Address, B256, U256};
use commonware_evm_rules::CwTxEnvelope;
use std::{
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

impl Branch {
    // A pending rotation can still disappear. No retained snapshot can
    // establish that a credential is retired on the current applied branch.
    fn confirmed(&self, address: Address, slot: U256) -> bool {
        match self {
            Self::Applied => true,
            Self::Retained => false,
            Self::Pending { path, .. } => path
                .iter()
                .all(|block| block.upgrade().is_some_and(|b| !b.wrote(address, slot))),
        }
    }
}

impl Position {
    pub(super) fn check_queue(
        &self,
        queue: Option<&Queue>,
        nonce: u64,
    ) -> Result<(), MempoolError> {
        let Some(queue) = queue else {
            return if nonce == self.floor {
                Ok(())
            } else {
                Err(MempoolError::InvalidNonce)
            };
        };
        // Validation ran without the shard lock. An eviction or replacement
        // must not substitute another prefix for the one the handler saw.
        let prefix = queue.entries.range(self.floor..nonce);
        let current = prefix.map(|(_, entry)| Arc::as_ptr(entry));
        if !current.eq(self.prefix.iter().map(Arc::as_ptr)) {
            return Err(MempoolError::InvalidNonce);
        }

        // Replacing a bid or filling a hole must preserve the signing key
        // that the next queued use already authenticated.
        for key in self.keys.iter().filter(|key| key.before != key.after) {
            let next = queue
                .entries
                .range((Excluded(nonce), Unbounded))
                .find_map(|(_, entry)| entry.signing_key(key));
            if next.is_some_and(|next| next.before != key.after) {
                return Err(MempoolError::InvalidNonce);
            }
        }
        Ok(())
    }
}

impl Mempool {
    /// A confirmed rotation can release a queued bid even when its separate
    /// nonce did not advance. Discard everything that depended on that bid.
    pub(super) fn retire_keys(
        &self,
        shard: &mut ShardState,
        key: QueueKey,
        position: &Position,
        branch: &Branch,
    ) {
        // A standalone host can supply the next applied view before notifying
        // the pool of finalization. Its balance already reflects earlier nonces.
        match branch {
            Branch::Applied => self.prune_before(shard, key, position.floor),
            Branch::Retained => return,
            Branch::Pending { covered, .. } if covered.contains_key(&key) => return,
            Branch::Pending { .. } => {}
        }
        let Some(old) = shard
            .by_sender
            .get(&key)
            .and_then(|q| q.entries.get(&position.floor))
        else {
            return;
        };
        if position.keys.iter().any(|new| {
            old.signing_key(new)
                .is_some_and(|prior| prior.before != new.before)
                && branch.confirmed(new.address, new.slot)
        }) {
            self.discard_suffix(shard, key, position.floor);
        }
    }

    pub(super) fn key_hint(&self, recovered: &Recovered<CwTxEnvelope>) -> Option<B256> {
        let tx = recovered.inner();
        let previous = tx.nonce().checked_sub(1)?;
        let sender = recovered.signer();
        let shard = self.shards[Self::shard_index(sender)].lock();
        let queue = shard.by_sender.get(&(sender, tx.nonce_key()))?;
        queue.entries.get(&previous)?.tx.authorization_hint
    }

    // Retain the prefix until insertion without linking retired predecessors.
    pub(super) fn prefix(
        &self,
        recovered: &Recovered<CwTxEnvelope>,
        floor: u64,
        fork: B256,
    ) -> Result<Vec<Arc<Queued>>, MempoolError> {
        let tx = recovered.inner();
        if tx.nonce() == floor {
            return Ok(Vec::new());
        }
        let owner = recovered.signer();
        let shard = self.shards[Self::shard_index(owner)].lock();
        let queue = shard
            .by_sender
            .get(&(owner, tx.nonce_key()))
            .ok_or(MempoolError::InvalidNonce)?;
        let mut prefix = Vec::new();
        for (_, entry) in queue.entries.range(floor..tx.nonce()) {
            if !entry.keys.is_empty() && entry.fork != Some(fork) {
                return Err(MempoolError::InvalidNonce);
            }
            prefix.push(Arc::clone(entry));
        }
        if prefix.len() as u64 != tx.nonce() - floor {
            return Err(MempoolError::InvalidNonce);
        }
        Ok(prefix)
    }
}
