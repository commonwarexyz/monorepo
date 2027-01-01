//! Resolve the state that gives a transaction authority to spend.
//!
//! ```text
//!   sender -----> policy, balance, nonce
//!   witness ----> slot ID ---------> public key or WOTS+C spending key
//! ```

use super::{EvmUnmerkleized, PreloadedDb, StagedState};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_primitives::{Address, B256, TxKind, U256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS as MANAGER, AaAuthMode, BootstrapSpec, CwTxEnvelope, KeyType,
    TxAaNative,
    aa::{
        KeySlotMeta, encode_key_blob, key_blob_id, slot_account_meta, slot_active_key_id,
        slot_key_blob_registered, slot_key_escrow, slot_key_id, slot_key_meta, slot_key_selectors,
        slot_key_target, slot_nonce_2d, wots,
    },
};
use commonware_glue::stateful::ExecutionError;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::Context;

fn payment_slots(owner: Address, id: B256) -> [U256; 2] {
    [wots::slot_label(owner, id), wots::slot_head(owner, id)]
}

struct Signer {
    id: U256,
    meta: U256,
    hint: Option<B256>,
}

#[derive(Default)]
struct Additional {
    slots: Vec<U256>,
    codes: Vec<B256>,
}

impl Additional {
    // A rotation can change both the algorithm and the key between
    // admission and execution. Only a matching live ID validates a hint.
    fn resolve(mut self, db: &PreloadedDb, owner: Address, signer: Signer) -> Self {
        let Signer { id, meta, hint } = signer;
        let word = db.storage[&(MANAGER, id)];
        if word.is_zero() {
            return self;
        }
        let id = B256::from(word.to_be_bytes::<32>());
        if KeySlotMeta::decode_word(db.storage[&(MANAGER, meta)])
            .is_some_and(|key| key.key_type == KeyType::WotsC)
        {
            if hint != Some(id) {
                self.slots.extend(payment_slots(owner, id));
            }
        } else {
            self.codes.push(id);
        }
        self
    }

    fn merge(mut self, other: Self) -> Self {
        self.slots.extend(other.slots);
        self.codes.extend(other.codes);
        self
    }
}

#[derive(Default)]
pub(crate) struct Preload {
    pub(crate) accounts: Vec<Address>,
    pub(crate) storage: Vec<(Address, U256)>,
    signers: Vec<(Address, Signer)>,
}

impl Preload {
    fn registered(&mut self, owner: Address, slot: u16, hint: Option<B256>) {
        let id = slot_key_id(owner, slot);
        let meta = slot_key_meta(owner, slot);
        self.words([meta, id]);
        if let Some(hint) = hint {
            self.words(payment_slots(owner, hint));
        }
        self.signers.push((owner, Signer { id, meta, hint }));
    }

    fn words(&mut self, slots: impl IntoIterator<Item = U256>) {
        self.storage.extend(slots.into_iter().map(|s| (MANAGER, s)));
    }

    /// Admission needs only authorization. Access lists can name arbitrary contract state.
    pub(crate) fn authorize(
        &mut self,
        owner: Address,
        native: Option<&TxAaNative>,
        hint: Option<B256>,
    ) {
        self.accounts.push(owner);
        if let Some(tx) = native.filter(|tx| tx.auth_mode == AaAuthMode::VoteKeys as u8) {
            // The registry check needs exactly the canonical slots validated
            // by the decoder. There is no wallet or account-manager state.
            self.access_list(&tx.access_list);
            return;
        }
        let Some(tx) = native else {
            return;
        };
        self.words([slot_account_meta(owner)]);

        // Activation installs every slot, including owners outside the signing quorum.
        if !tx.bootstrap_spec.is_empty()
            && let Ok(spec) = BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec)
        {
            for (index, key) in spec.keys.iter().enumerate() {
                let Some(kind) = KeyType::from_u8(key.key_type) else {
                    continue;
                };
                let Ok(blob) = encode_key_blob(kind, &key.pubkey) else {
                    continue;
                };
                let id = key_blob_id(&blob);
                let slot = (index + 1) as u16;
                self.words([
                    slot_key_meta(owner, slot),
                    slot_key_id(owner, slot),
                    slot_active_key_id(owner, id),
                    slot_key_blob_registered(id),
                ]);
                if kind == KeyType::WotsC {
                    self.words(payment_slots(owner, id));
                }
            }
        }

        // Bootstrap carries the complete public keys in the transaction.
        if tx.auth_mode == AaAuthMode::BootstrapPq as u8 {
            return;
        }
        for witness in &tx.signers {
            self.registered(owner, witness.key_slot, hint);
        }
        if tx.nonce_key != 0 {
            let slot = tx.nonce_key;
            self.words([
                slot_nonce_2d(owner, slot),
                slot_key_target(owner, slot),
                slot_key_selectors(owner, slot),
                slot_key_escrow(owner, slot),
            ]);
        }
    }

    /// Only load the words the decoder needs to authenticate a custom call.
    /// Native keys can name a second read through the live key directory.
    pub(crate) fn custom(
        &mut self,
        recovered: &Recovered<CwTxEnvelope>,
        hint: Option<B256>,
    ) -> bool {
        let tx = recovered.inner();
        let Some(custom) = tx.custom().filter(|_| tx.as_aa_native().is_none()) else {
            return false;
        };
        self.accounts.push(recovered.signer());
        let mut read = |address, slot| {
            self.accounts.push(address);
            self.storage.push((address, slot));
        };
        if let Some(slot) = tx.nonce_slot() {
            read(slot.address, slot.nonce);
            if let Some(allowance) = slot.allowance {
                read(slot.address, allowance);
            }
        }
        custom.authorization(recovered.signer(), hint, &mut read);
        true
    }

    /// Execution also reads the destination and declared contract dependencies.
    pub(crate) fn add(&mut self, tx: &Recovered<CwTxEnvelope>, hint: Option<B256>) {
        if !self.custom(tx, hint) {
            self.authorize(tx.signer(), tx.inner().as_aa_native(), hint);
        }
        if tx
            .inner()
            .as_aa_native()
            .is_some_and(|tx| tx.auth_mode == AaAuthMode::VoteKeys as u8)
        {
            return;
        }
        if let TxKind::Call(to) = tx.inner().kind() {
            self.accounts.push(to);
        }
        if let Some(list) = tx.inner().access_list() {
            self.access_list(list);
        }
    }

    fn access_list(&mut self, list: &alloy_eips::eip2930::AccessList) {
        for item in list.iter() {
            self.accounts.push(item.address);
            self.storage.extend(
                item.storage_keys
                    .iter()
                    .map(|s| (item.address, U256::from_be_bytes(s.0))),
            );
        }
    }

    pub(crate) fn dedup(&mut self, strategy: &impl Strategy) {
        strategy.sort_unstable_by(&mut self.accounts, Ord::cmp);
        self.accounts.dedup();
        strategy.sort_unstable_by(&mut self.storage, Ord::cmp);
        self.storage.dedup();
    }

    /// Resolve all authorization reads against the same parent.
    pub(crate) async fn load<E: Context + Spawner, S: Strategy>(
        self,
        batches: EvmUnmerkleized<E, S>,
        strategy: &impl Strategy,
    ) -> Result<PreloadedDb, ExecutionError> {
        Ok(self
            .stage(batches, PreloadedDb::default(), strategy)
            .await?
            .into_snapshot())
    }

    #[boxed]
    pub(crate) async fn stage<E: Context + Spawner, S: Strategy>(
        mut self,
        batches: EvmUnmerkleized<E, S>,
        snapshot: PreloadedDb,
        strategy: &impl Strategy,
    ) -> Result<StagedState<E, S>, ExecutionError> {
        let accounts = std::mem::take(&mut self.accounts);
        let storage = std::mem::take(&mut self.storage);
        let staged = StagedState::stage(batches, accounts, storage, snapshot, strategy).await?;
        self.resolve(staged, strategy).await
    }

    pub(crate) async fn expand_while<E: Context + Spawner, S: Strategy, T>(
        mut self,
        staged: StagedState<E, S>,
        strategy: &impl Strategy,
        worker: impl Future<Output = T>,
    ) -> Result<(StagedState<E, S>, T), ExecutionError> {
        let accounts = std::mem::take(&mut self.accounts);
        let storage = std::mem::take(&mut self.storage);
        let (staged, result) = staged
            .expand_while(accounts, storage, Default::default(), strategy, worker)
            .await?;
        Ok((self.resolve(staged, strategy).await?, result))
    }

    async fn resolve<E: Context + Spawner, S: Strategy>(
        self,
        staged: StagedState<E, S>,
        strategy: &impl Strategy,
    ) -> Result<StagedState<E, S>, ExecutionError> {
        // Read each signer's metadata once. Concurrent groups can share
        // a key, so deduplicate the follow-up reads before assigning slots.
        let db = staged.snapshot();
        let mut extra = strategy.fold(
            self.signers,
            Additional::default,
            |extra, (owner, signer)| extra.resolve(db, owner, signer),
            Additional::merge,
        );
        if extra.slots.is_empty() && extra.codes.is_empty() {
            return Ok(staged);
        }
        strategy.sort_unstable_by(&mut extra.slots, Ord::cmp);
        extra.slots.dedup();
        let storage = extra
            .slots
            .into_iter()
            .map(|slot| (MANAGER, slot))
            .collect();
        let codes = extra.codes.into_iter().collect();
        let (staged, ()) = staged
            .expand_while(Vec::new(), storage, codes, strategy, std::future::ready(()))
            .await?;
        Ok(staged)
    }

    pub(crate) fn extend(&mut self, lists: Vec<Self>) {
        self.accounts
            .reserve(lists.iter().map(|p| p.accounts.len()).sum());
        self.storage
            .reserve(lists.iter().map(|p| p.storage.len()).sum());
        self.signers
            .reserve(lists.iter().map(|p| p.signers.len()).sum());
        for list in lists {
            self.accounts.extend(list.accounts);
            self.storage.extend(list.storage);
            self.signers.extend(list.signers);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_preload_follows_the_parent_after_rotation() {
        // The transaction names slot two. Only the parent knows the live ID.
        let owner = Address::repeat_byte(1);
        let id_slot = slot_key_id(owner, 2);
        let live = B256::repeat_byte(2);
        let old = B256::repeat_byte(3);
        let mut parent = PreloadedDb::default();
        parent.insert_storage(MANAGER, id_slot, U256::from_be_bytes(live.0));
        let mut meta = KeySlotMeta {
            active: true,
            role: commonware_evm_rules::TxAuthRole::FullAccess,
            key_type: KeyType::WotsC,
            weight: 1,
            valid_after: 0,
            valid_until: 0,
            selector_count: 0,
        };
        parent.insert_storage(MANAGER, slot_key_meta(owner, 2), meta.encode_word());

        // A matching hint puts both reads in the first batch. A stale or
        // missing hint must expand that batch with the parent's slots.
        let resolve = |hint, db: &PreloadedDb| {
            let mut keys = Preload::default();
            keys.registered(owner, 2, hint);
            let mut expected = vec![slot_key_meta(owner, 2), id_slot];
            if let Some(id) = hint {
                expected.extend([wots::slot_label(owner, id), wots::slot_head(owner, id)]);
            }
            assert_eq!(
                keys.storage,
                expected
                    .into_iter()
                    .map(|slot| (MANAGER, slot))
                    .collect::<Vec<_>>()
            );
            let (owner, signer) = keys.signers.pop().unwrap();
            Additional::default().resolve(db, owner, signer)
        };
        for hint in [Some(live), Some(old), None] {
            let extra = resolve(hint, &parent);
            assert!(extra.codes.is_empty());
            if hint == Some(live) {
                assert!(extra.slots.is_empty());
            } else {
                assert_eq!(
                    extra.slots,
                    [wots::slot_label(owner, live), wots::slot_head(owner, live)]
                );
            }
        }

        // A stateless replacement needs its blob even with a matching hint.
        meta.key_type = KeyType::MlDsa65;
        parent.insert_storage(MANAGER, slot_key_meta(owner, 2), meta.encode_word());
        let extra = resolve(Some(live), &parent);
        assert_eq!(extra.codes, [live]);
        assert!(extra.slots.is_empty());
    }
}
