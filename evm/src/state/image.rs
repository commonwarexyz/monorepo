//! Keep a bounded set of decoded reads across consecutive blocks.
//!
//! ```text
//!   parent P   -- execute A -->  reads of P + writes of A
//!                                      |
//!                                 digest of A
//!                                      |
//!   child of A -- take ----------------+
//!   child of P -- reload from its own batches
//! ```
//!
//! Cached values carry no journal locations. QMDB resolves those
//! from the batches supplied for each block.

use super::{EvmUnmerkleized, PreloadedDb, StateMisses, map_batch_err, staged::record};
use crate::types::{
    AccountRecord, StateDiff,
    state::{account_key, code_hash_key, storage_db_keys, storage_value_u256},
};
use alloy_primitives::{Address, B256, Bytes, U256};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use evm2::bytecode::Bytecode;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct Image {
    pub(crate) db: PreloadedDb,
    code_bytes: usize,
}

impl Image {
    /// Keep the same history window as a fresh read of the ring.
    pub(crate) fn parent(&mut self, height: u64, hash: B256) {
        self.db
            .block_hashes
            .retain(|&h, _| h >= height.saturating_sub(256) && h < height);
        self.db.block_hashes.insert(height - 1, hash);
    }

    /// Fill only gaps in this parent. The caller supplies its exact fork.
    pub(crate) async fn load<E: Context + Spawner, S: Strategy>(
        &mut self,
        batches: &EvmUnmerkleized<E, S>,
        misses: StateMisses,
    ) -> Result<(), ExecutionError> {
        // Only the application of an execution diff can change a known value.
        let addresses: Vec<_> = misses.accounts.iter().copied().map(account_key).collect();
        let slots = storage_db_keys(misses.storage.iter().copied(), &Sequential);
        let codes: Vec<_> = misses.codes.iter().copied().map(code_hash_key).collect();
        let (accounts, storage, code) = futures::try_join!(
            async {
                if addresses.is_empty() {
                    Ok(Vec::new())
                } else {
                    batches.0.get_many(&addresses).await
                }
            },
            async {
                if slots.is_empty() {
                    Ok(Vec::new())
                } else {
                    batches.1.get_many(&slots).await
                }
            },
            async {
                if codes.is_empty() {
                    Ok(Vec::new())
                } else {
                    batches.2.get_many(&codes).await
                }
            },
        )
        .map_err(map_batch_err)?;

        // Cache explicit zeros and absences so a suspended read always resumes.
        self.db
            .accounts
            .extend(misses.accounts.into_iter().zip(accounts));
        for ((address, slot), value) in misses.storage.into_iter().zip(storage) {
            self.db.insert_storage(
                address,
                slot,
                value.as_ref().map_or(U256::ZERO, storage_value_u256),
            );
        }
        for (hash, value) in misses.codes.into_iter().zip(code) {
            self.code_bytes += self.db.cache_code(hash, || {
                Bytecode::new_legacy(value.map_or_else(Bytes::new, |code| code.0))
            });
        }
        Ok(())
    }

    /// Incorporate cold reads and advance them to the executed state.
    /// A wipe discards the view instead of walking all cached slots.
    pub(crate) fn advance(
        mut self,
        loaded: Option<Arc<PreloadedDb>>,
        diff: &StateDiff,
        strategy: &impl Strategy,
        budget: usize,
    ) -> Option<Self> {
        if budget == 0 || !diff.cleared_storage.is_empty() {
            return None;
        }

        // A complete allocation is installed by the first block's diff.
        // Partial snapshots include known absences as well as live values.
        let db = &mut self.db;
        if let Some(loaded) = loaded {
            db.block_hashes.clone_from(&loaded.block_hashes);
            if loaded.complete {
                db.reserve_storage(budget);
                db.complete = true;
            } else if !db.complete {
                db.accounts
                    .extend(loaded.accounts.iter().map(|(&k, &v)| (k, v)));
                db.storage
                    .extend(loaded.storage.iter().map(|(&k, &v)| (k, v)));
                for (&hash, code) in &loaded.codes {
                    self.code_bytes += db.cache_code(hash, || code.clone());
                }
            }
        }

        // Never retain a caller's backing buffer for a short slice of code.
        for update in &diff.code {
            self.code_bytes += db.cache_code(update.hash, || {
                Bytecode::new_legacy(Bytes::copy_from_slice(&update.code))
            });
            if self.code_bytes > budget {
                return None;
            }
        }

        // An explicit zero is a known value in a partial view.
        db.apply_values(diff, strategy, record);

        // Only count the final contents. A repeated write occupies the
        // same position, even when the parent is already at capacity.
        let bytes = db.accounts.len() * size_of::<(Address, Option<AccountRecord>)>()
            + db.storage.len() * size_of::<((Address, U256), U256)>()
            + db.codes.len() * size_of::<B256>()
            + self.code_bytes;
        (bytes <= budget).then_some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CodeDiff, StorageDiff};
    use alloy_primitives::keccak256;
    use commonware_parallel::Sequential;

    #[test]
    fn reserve_keeps_an_absent_slot_distinct_from_a_known_zero() {
        // Reserving positions must not add a single decoded value.
        let owner = Address::repeat_byte(7);
        let mut db = PreloadedDb::default();
        db.insert_storage(owner, U256::ONE, U256::ZERO);
        db.reserve_storage(32 * size_of::<((Address, U256), U256)>());
        assert!(db.storage.capacity() >= 16);
        assert_eq!(db.storage.len(), 1);
        assert_eq!(db.loaded_storage(&owner, &U256::ONE), Some(U256::ZERO));
        assert_eq!(db.loaded_storage(&owner, &U256::ZERO), None);
    }

    #[test]
    fn redeployment_reuses_decoded_code_after_a_cached_miss() {
        let code = Bytes::from_static(&[0x60, 0x01, 0x00]);
        let hash = keccak256(&code);
        let budget = size_of::<B256>() + code.len();
        let deployment = StateDiff {
            code: vec![CodeDiff { hash, code }],
            ..Default::default()
        };

        // A lookup before the first deployment records an empty value.
        let mut loaded = PreloadedDb::default();
        loaded.insert_code(hash, Bytes::new());
        let view = Image::default()
            .advance(Some(Arc::new(loaded)), &deployment, &Sequential, budget)
            .unwrap();
        let first = view.db.codes[&hash].clone();
        assert_eq!(first.original_bytes(), deployment.code[0].code);

        // Both retained snapshots and the next block keep the decoded object.
        let mut snapshot = view.db.clone_isolated();
        snapshot.apply_diff(&deployment);
        assert!(std::ptr::eq(first.bytes(), snapshot.codes[&hash].bytes()));
        let next = view
            .advance(None, &deployment, &Sequential, budget)
            .unwrap();
        assert!(std::ptr::eq(first.bytes(), next.db.codes[&hash].bytes()));
        assert_eq!(next.code_bytes, first.len());
    }

    #[test]
    fn image_budget_counts_unique_values_and_discards_wipes() {
        let code = Bytes::from_static(&[0x60, 0x01, 0x00]);
        let address = Address::repeat_byte(7);
        let mut diff = StateDiff {
            code: vec![CodeDiff {
                hash: keccak256(&code),
                code,
            }],
            storage: vec![StorageDiff {
                address,
                slot: U256::ZERO,
                value: U256::ONE,
            }],
            ..StateDiff::default()
        };
        let limit =
            size_of::<B256>() + diff.code[0].code.len() + size_of::<((Address, U256), U256)>();
        let advance =
            |view: Image, diff: &StateDiff, budget| view.advance(None, diff, &Sequential, budget);

        // A disabled cache cannot retain even an empty view.
        assert!(advance(Image::default(), &StateDiff::default(), 0).is_none());
        assert!(advance(Image::default(), &diff, limit - 1).is_none());
        let view = advance(Image::default(), &diff, limit).unwrap();

        // Rewriting a slot at capacity retains a known zero. A new
        // slot or a storage wipe discards the entire view.
        diff.storage[0].value = U256::ZERO;
        let view = advance(view, &diff, limit).unwrap();
        assert_eq!(
            view.db.loaded_storage(&address, &U256::ZERO),
            Some(U256::ZERO)
        );
        diff.storage[0].slot = U256::ONE;
        assert!(advance(view, &diff, limit).is_none());
        diff.cleared_storage.push(address);
        assert!(advance(Image::default(), &diff, usize::MAX).is_none());
    }
}
