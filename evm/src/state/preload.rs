//! Resolve the state that gives a transaction authority to spend.
//!
//! ```text
//!   sender -----> policy, balance, nonce
//!   recovered --> active slot -----> permission
//!   witness ----> slot ID ---------> public key or WOTS+C lane
//! ```

use super::{EvmDatabases, EvmReaders, PreloadedDb, StagedState, StateMisses};
use crate::mempool::PoolTx;
use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, TxKind, U256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS as MANAGER, AaAuthMode, BootstrapSpec, KeyType, TxAaNative,
    aa::{
        encode_key_blob, key_blob_id, slot_account_meta, slot_active_key_id,
        slot_key_blob_registered, slot_key_escrow, slot_key_id, slot_key_meta, slot_key_selectors,
        slot_key_target, slot_nonce_2d,
        storage::{active_slot, slot_ethereum_signer},
        wots,
    },
    tx::TX_AA_NATIVE_TYPE,
};
use commonware_glue::stateful::{ExecutionError, db::DatabaseSet as _};
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::Context;

// A rotation between admission and proposal can change the key in this slot.
pub(crate) struct PaymentLane {
    owner: Address,
    id_slot: U256,
    lane: u8,
    hint: Option<B256>,
}

impl PaymentLane {
    fn slots(&self, id: B256) -> [(Address, U256); 2] {
        [
            wots::slot_header(self.owner, id),
            wots::slot_lane(self.owner, id, self.lane),
        ]
        .map(|slot| (MANAGER, slot))
    }

    pub(crate) fn missing(&self, parent: &PreloadedDb) -> Option<[(Address, U256); 2]> {
        let word = parent.storage[&(MANAGER, self.id_slot)];
        let id = B256::from(word.to_be_bytes::<32>());
        if word.is_zero() || self.hint == Some(id) {
            return None;
        }
        Some(self.slots(id))
    }
}

enum Signer {
    Ethereum(U256),
    Registered(u16),
}

#[derive(Default)]
pub(crate) struct Preload {
    pub(crate) accounts: Vec<Address>,
    pub(crate) storage: Vec<(Address, U256)>,
    pub(crate) lanes: Vec<PaymentLane>,
    signers: Vec<(Address, Signer)>,
}

impl Preload {
    fn payment(&mut self, lane: PaymentLane) {
        if let Some(id) = lane.hint {
            self.storage.extend(lane.slots(id));
        }
        self.lanes.push(lane);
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
        self.words([slot_account_meta(owner)]);
        let Some(tx) = native.filter(|tx| tx.auth_mode != AaAuthMode::ImplicitSecp256k1 as u8)
        else {
            let reverse = slot_ethereum_signer(owner);
            self.words([reverse]);
            self.signers.push((owner, Signer::Ethereum(reverse)));
            return;
        };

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
                    self.words([wots::slot_header(owner, id)]);
                    self.words((0..wots::LANES).map(|lane| wots::slot_lane(owner, id, lane as u8)));
                }
            }
        }

        // A payment can open the account or use a lane already opened by a sibling.
        if tx.auth_mode == AaAuthMode::BootstrapPq as u8 {
            return;
        }
        for w in &tx.signers {
            let id_slot = slot_key_id(owner, w.key_slot);
            self.words([slot_key_meta(owner, w.key_slot), id_slot]);
            if !tx.is_wots_payment() {
                self.signers.push((owner, Signer::Registered(w.key_slot)));
            }
            if let Ok(proof) = wots::Witness::parse(&w.signature) {
                self.payment(PaymentLane {
                    owner,
                    id_slot,
                    lane: proof.lane(),
                    hint,
                });
            }
        }
        if tx.nonce_key != 0 && !tx.is_wots_payment() {
            let slot = tx.nonce_key;
            self.words([
                slot_nonce_2d(owner, slot),
                slot_key_target(owner, slot),
                slot_key_selectors(owner, slot),
                slot_key_escrow(owner, slot),
            ]);
        }
    }

    /// Proposals also read the destination and any declared contract dependencies.
    pub(crate) fn add(&mut self, tx: &PoolTx) {
        let native = (tx.raw.first() == Some(&TX_AA_NATIVE_TYPE))
            .then(|| TxAaNative::decode_2718(&tx.raw).ok())
            .flatten();
        self.authorize(tx.sender, native.as_ref(), tx.wots_key_id);
        let ethereum;
        let (to, list) = if let Some(aa) = &native {
            (aa.to, Some(&aa.access_list))
        } else if let Ok(env) = alloy_consensus::TxEnvelope::decode_2718_exact(&tx.raw) {
            ethereum = env;
            (ethereum.kind(), ethereum.access_list())
        } else {
            return;
        };
        if let TxKind::Call(to) = to {
            self.accounts.push(to);
        }
        for item in list.into_iter().flat_map(|l| l.iter()) {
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

    /// Read the validator's applied parent while its three databases agree on the height.
    pub(crate) async fn load<E: Context + Spawner, S: Strategy>(
        self,
        readers: &EvmReaders<E, S>,
        strategy: &impl Strategy,
    ) -> Result<PreloadedDb, ExecutionError> {
        let batches = EvmDatabases::<E, S>::new_batches(readers).await?;
        let mut db = PreloadedDb::default();
        let staged =
            StagedState::stage(batches, self.accounts, self.storage, &mut db, strategy).await?;

        // Resolve only references stored in the account manager. A witness
        // cannot cause a contract's access list to be fetched during admission.
        let mut extra = StateMisses::default();
        for lane in self.lanes {
            if let Some(slots) = lane.missing(&db) {
                extra.storage.extend(slots);
            }
        }
        for (owner, kind) in self.signers {
            match kind {
                Signer::Ethereum(reverse) => {
                    if let Some(slot) = active_slot(db.storage[&(MANAGER, reverse)]) {
                        extra.storage.insert((MANAGER, slot_key_meta(owner, slot)));
                    }
                }
                Signer::Registered(slot) => {
                    let word = db.storage[&(MANAGER, slot_key_id(owner, slot))];
                    if !word.is_zero() {
                        extra.codes.insert(B256::from(word.to_be_bytes::<32>()));
                    }
                }
            }
        }
        extra.storage.retain(|key| !db.storage.contains_key(key));
        if !extra.is_empty() {
            staged.expand(&mut db, None, extra).await?;
        }
        Ok(db)
    }

    pub(crate) fn merge(mut self, other: Self) -> Self {
        self.accounts.extend(other.accounts);
        self.storage.extend(other.storage);
        self.lanes.extend(other.lanes);
        self.signers.extend(other.signers);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_preload_follows_the_parent_after_rotation() {
        // The transaction names slot two and lane three. Only the parent knows the live ID.
        let owner = Address::repeat_byte(1);
        let id_slot = slot_key_id(owner, 2);
        let live = B256::repeat_byte(2);
        let old = B256::repeat_byte(3);
        let mut parent = PreloadedDb::default();
        parent.insert_storage(MANAGER, id_slot, U256::from_be_bytes(live.0));
        let slots = |id| {
            [
                (MANAGER, wots::slot_header(owner, id)),
                (MANAGER, wots::slot_lane(owner, id, 3)),
            ]
        };

        // A matching hint puts both reads in the first batch. A stale or
        // missing hint must expand that batch with the parent's slots.
        for hint in [Some(live), Some(old), None] {
            let mut keys = Preload::default();
            keys.payment(PaymentLane {
                owner,
                id_slot,
                lane: 3,
                hint,
            });
            assert_eq!(
                keys.storage,
                hint.into_iter().flat_map(slots).collect::<Vec<_>>()
            );
            let missing = keys.lanes[0].missing(&parent);
            assert_eq!(missing, (hint != Some(live)).then(|| slots(live)));
        }
    }
}
