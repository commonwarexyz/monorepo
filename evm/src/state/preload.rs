//! Resolve the state that gives a transaction authority to spend.
//!
//! ```text
//!   sender -----> policy, balance, nonce
//!   witness ----> slot ID ---------> public key or WOTS+C spending key
//! ```

use super::{EvmUnmerkleized, PreloadedDb, StagedState, StateMisses};
use ahash::{AHashMap, AHashSet};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, TxKind, U256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS as MANAGER, AaAuthMode, BASE_SYSTEM_ACCOUNTS, BootstrapSpec,
    CwTxEnvelope, KeyType,
    aa::{
        KeySlotMeta, encode_key_blob, key_blob_id, slot_active_key_id, slot_key_blob_registered,
        slot_key_escrow, slot_key_id, slot_key_meta, slot_key_selectors, slot_key_target,
        slot_nonce_2d, tx::AaEnvelope, wots,
    },
};
use commonware_glue::stateful::ExecutionError;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use evm2::evm::TxStateChanges;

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
    fn registered(&mut self, owner: Address, meta: U256, id: U256, hint: Option<B256>) {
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
    pub(crate) fn authorize(&mut self, recovered: &Recovered<CwTxEnvelope>, hint: Option<B256>) {
        let owner = recovered.signer();
        self.accounts.push(owner);
        let Some(tx) = recovered.inner().as_custom::<AaEnvelope>() else {
            self.custom(recovered, hint);
            return;
        };
        if tx.auth_mode == AaAuthMode::VoteKeys as u8 {
            // The registry check needs exactly the canonical slots validated
            // by the decoder. There is no wallet or account-manager state.
            self.access_list(&tx.access_list);
            return;
        }

        // The decoder hashed these slots alongside the signing payload.
        let (account, signers) = tx.authorization_slots();
        self.words([account]);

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
        for (meta, id) in signers {
            self.registered(owner, meta, id, hint);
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

    fn custom(&mut self, recovered: &Recovered<CwTxEnvelope>, hint: Option<B256>) {
        let tx = recovered.inner();
        let Some(custom) = tx.custom() else {
            return;
        };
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
    }

    /// Execution also reads the destination and declared contract dependencies.
    pub(crate) fn add(&mut self, tx: &Recovered<CwTxEnvelope>, hint: Option<B256>) {
        self.authorize(tx, hint);
        if tx
            .inner()
            .as_aa_native()
            .is_some_and(|tx| tx.auth_mode == AaAuthMode::VoteKeys as u8)
        {
            return;
        }
        self.call(tx);
    }

    fn call(&mut self, tx: &Recovered<CwTxEnvelope>) {
        self.accounts.push(match tx.inner().kind() {
            TxKind::Call(to) => to,
            TxKind::Create => tx.signer().create(tx.inner().nonce()),
        });
        if let Some(list) = tx.inner().access_list() {
            self.access_list(list);
        }
    }

    // Once the account manager is covered, a native wallet can only
    // contribute its sender, destination and signed hints.
    fn declarations(&mut self, tx: &Recovered<CwTxEnvelope>, manager_covered: bool) {
        if manager_covered
            && tx
                .inner()
                .as_aa_native()
                .is_some_and(|tx| tx.auth_mode != AaAuthMode::VoteKeys as u8)
        {
            self.accounts.push(tx.signer());
            self.call(tx);
        } else {
            self.add(tx, None);
        }
    }

    pub(crate) fn access_list(&mut self, list: &AccessList) {
        for item in list.iter() {
            self.accounts.push(item.address);
            self.storage.extend(
                item.storage_keys
                    .iter()
                    .map(|s| (item.address, U256::from_be_bytes(s.0))),
            );
        }
    }

    /// Resolve the implicit inputs of a completed call from its own starting
    /// state. A local pool hint may be stale or absent on a validator.
    pub(crate) fn unlisted(
        tx: &Recovered<CwTxEnvelope>,
        changes: TxStateChanges<'_>,
        authorization_slots: usize,
    ) -> AccessList {
        // Authorization precedes the user call. Only a call that loaded
        // more manager slots needs to identify the original payment keys.
        let manager = changes.account_changes_for(&MANAGER);
        let covered = authorization_slots != 0
            && manager
                .as_ref()
                .is_some_and(|m| m.storage.slots.len() == authorization_slots);
        let mut known = Self::default();
        known.declarations(tx, covered);
        known.accounts.extend(BASE_SYSTEM_ACCOUNTS);
        if let Some(manager) = manager {
            let slots = &manager.storage.slots;
            for (owner, signer) in std::mem::take(&mut known.signers) {
                if let Some(meta) = slots.get(&signer.meta)
                    && KeySlotMeta::decode_word(meta.value.original)
                        .is_some_and(|key| key.key_type == KeyType::WotsC)
                    && let Some(id) = slots.get(&signer.id)
                {
                    known.words(payment_slots(owner, B256::from(id.value.original)));
                }
            }
        }

        // The transaction journal contains reads even on cache hits and
        // reverts. A suspended or discarded attempt contributes nothing.
        known.accounts.sort_unstable();
        known.storage.sort_unstable();
        let mut extra = AccessList::default();
        for account in changes.account_changes() {
            let address = account.address;
            if covered && address == MANAGER {
                continue;
            }
            let storage_keys: Vec<_> = account
                .storage
                .slots
                .keys()
                .filter(|&&slot| known.storage.binary_search(&(address, slot)).is_err())
                .copied()
                .map(B256::from)
                .collect();
            if !storage_keys.is_empty() || known.accounts.binary_search(&address).is_err() {
                extra.0.push(AccessListItem {
                    address,
                    storage_keys,
                });
            }
        }
        extra
    }

    /// Any included envelope can supply a key for the whole block.
    pub(crate) fn supplemental<'a>(
        extra: AccessList,
        included: impl Iterator<Item = &'a Recovered<CwTxEnvelope>>,
    ) -> AccessList {
        if extra.is_empty() {
            return extra;
        }

        // Index only the outstanding reads. A later call may supply any of
        // these keys, but a candidate left in the pool cannot cover a read.
        let mut missing = AHashMap::<Address, AHashSet<B256>>::new();
        for item in extra.0 {
            missing
                .entry(item.address)
                .or_default()
                .extend(item.storage_keys);
        }

        // Wallet authorization can only supply slots of the account manager.
        // Reuse the scratch space for each included transaction.
        let mut known = Self::default();
        for tx in included {
            known.declarations(tx, !missing.contains_key(&MANAGER));
            for (address, slot) in known.storage.drain(..) {
                if let Some(slots) = missing.get_mut(&address) {
                    slots.remove(&B256::from(slot));
                }
            }
            for address in known.accounts.drain(..).chain(BASE_SYSTEM_ACCOUNTS) {
                if missing.get(&address).is_some_and(|slots| slots.is_empty()) {
                    missing.remove(&address);
                }
            }
            known.signers.clear();
            if missing.is_empty() {
                return AccessList::default();
            }
        }

        // Hash table iteration must never influence the block commitment.
        let mut list = AccessList(
            missing
                .into_iter()
                .map(|(address, slots)| AccessListItem {
                    address,
                    storage_keys: slots.into_iter().collect(),
                })
                .collect(),
        );
        list.sort();
        list
    }

    pub(crate) fn missing(&self, parent: &PreloadedDb, misses: &mut StateMisses) {
        misses.accounts.extend(
            self.accounts
                .iter()
                .copied()
                .filter(|a| parent.loaded_account(a).is_none()),
        );
        misses.storage.extend(
            self.storage
                .iter()
                .copied()
                .filter(|(a, s)| parent.loaded_storage(a, s).is_none()),
        );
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
            keys.registered(owner, slot_key_meta(owner, 2), id_slot, hint);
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
