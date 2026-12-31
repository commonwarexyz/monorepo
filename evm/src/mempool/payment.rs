//! A queued transaction can advance a spending key without giving its
//! contract call any speculative effect. Each signer follows its own key.
//!
//! ```text
//! account nonce     5             6              7
//! signer            WOTS+C        Ed25519        WOTS+C
//! spending key      K2 -> K3      unchanged      K3 -> K4
//! ```

use super::{
    Branch, Mempool, MempoolError, Position, Queue, QueueKey, ShardState, admission::Snapshot,
};
use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS as MANAGER, AaAuthMode, BootstrapSpec, KeyType, TxAaNative,
    aa::{
        AccountMeta, KeySlotMeta, slot_account_meta, slot_key_id, slot_key_meta,
        wots::{self, SigningState, Witness},
    },
};
use evm2::evm::DatabaseRef as _;

/// One signed transition retained alongside the original bytes.
#[derive(Clone, Copy)]
pub(super) struct Change {
    pub slot: u16,
    pub head: SigningState,
    next: U256,
    opens: bool,
}

impl Change {
    fn successor(self) -> SigningState {
        SigningState {
            word: self.next,
            ..self.head
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct PaymentPlan {
    pub change: Change,
    pub live: Option<SigningState>,
    pub predecessor: Option<B256>,
}

impl PaymentPlan {
    // Predict the next verification input from the proposed witness.
    // The prediction is valid only if the entire prefix authenticates.
    pub(super) fn successor(&self, predecessor: B256, tx: &TxAaNative) -> Option<Self> {
        let [signer] = tx.signers.as_slice() else {
            return None;
        };
        if tx.auth_mode != AaAuthMode::Registered as u8 || signer.key_slot != self.change.slot {
            return None;
        }
        let proof = Witness::parse(&signer.signature).ok()?;
        let head = self.change.successor();
        if wots::cursor(head.word) != Some(proof.cursor()) {
            return None;
        }
        Some(Self {
            change: Change {
                slot: signer.key_slot,
                head,
                next: proof.successor(),
                opens: false,
            },
            live: self.live,
            predecessor: Some(predecessor),
        })
    }

    /// Recheck the prefix under the sender lock. A prerequisite can leave
    /// the pool between signature verification and insertion.
    pub fn check_prefix(&self, queue: &Queue, floor: u64, nonce: u64) -> Result<(), MempoolError> {
        let mut expected = self.live;
        let mut last = None;
        for entry in queue.entries.range(floor..nonce).map(|(_, entry)| entry) {
            if let Some(change) = entry.change(self.change.slot) {
                if !expected.map_or(change.opens, |head| head == change.head) {
                    return Err(MempoolError::InvalidNonce);
                }
                last = Some(entry.tx.hash);
                expected = Some(change.successor());
            }
        }
        if last != self.predecessor || expected != Some(self.change.head) {
            return Err(MempoolError::InvalidNonce);
        }
        Ok(())
    }
}

impl Branch {
    // A reset may leave the account nonce unchanged. Only retire the old
    // bid if the slot and spending key already matched in applied state.
    fn confirmed(&self, key: QueueKey, change: &Change) -> bool {
        let Self::Pending { covered, path } = self else {
            return true;
        };
        let id = slot_key_id(key.0, change.slot);
        let head = wots::slot_head(key.0, change.head.id);
        !covered.contains_key(&key)
            && path.iter().all(|block| {
                block
                    .upgrade()
                    .is_some_and(|b| !b.wrote(MANAGER, id) && !b.wrote(MANAGER, head))
            })
    }
}

impl Mempool {
    /// A relayed reset can retire a whole prefix without using the owner's
    /// nonce. A speculative reset must leave the competing branch intact.
    pub(super) fn retire_payments(
        &self,
        shard: &mut ShardState,
        key: QueueKey,
        position: &Position,
        branch: &Branch,
    ) {
        let floor = position.floor;
        let Some(queue) = shard.by_sender.get(&key) else {
            return;
        };
        if queue
            .entries
            .first_key_value()
            .is_none_or(|(&n, _)| n > floor)
        {
            return;
        }

        // Only a verified payment using a confirmed key can release funds.
        for plan in &position.payments {
            let Some(live) = plan.live else { continue };
            if !branch.confirmed(key, &plan.change) {
                continue;
            }
            self.prune_before(shard, key, floor);
            let Some(old) = shard
                .by_sender
                .get(&key)
                .and_then(|q| q.entries.get(&floor))
                .and_then(|entry| entry.change(plan.change.slot))
            else {
                continue;
            };
            if old.head.id != live.id || wots::cursor(old.head.word) < wots::cursor(live.word) {
                self.discard_suffix(shard, key, floor);
                return;
            }
        }
    }

    fn previous_key(
        &self,
        key: QueueKey,
        slot: u16,
        floor: u64,
        nonce: u64,
    ) -> Option<(B256, SigningState)> {
        let shard = self.shards[Self::shard_index(key.0)].lock();
        let entries = &shard.by_sender.get(&key)?.entries;
        entries.range(floor..nonce).rev().find_map(|(_, entry)| {
            let change = entry.change(slot)?;
            Some((entry.tx.hash, change.successor()))
        })
    }

    pub(super) fn payment_hint(&self, tx: &TxAaNative) -> Option<B256> {
        let [signer] = tx.signers.as_slice() else {
            return None;
        };
        if tx.nonce == 0 || signer.signature.len() != wots::WITNESS_LEN {
            return None;
        }

        // Only a queued opening needs extra manager reads. A live slot
        // can always resolve its own key ID from the selected database.
        let shard = self.shards[Self::shard_index(tx.sender)].lock();
        let queue = shard.by_sender.get(&(tx.sender, tx.nonce_key))?;
        let previous = queue.entries.get(&(tx.nonce - 1))?;
        Some(previous.change(signer.key_slot)?.head.id)
    }

    pub(super) fn plan_payments(
        &self,
        state: &Snapshot<'_>,
        tx: &TxAaNative,
        floor: u64,
    ) -> Result<Vec<PaymentPlan>, MempoolError> {
        let owner = tx.sender;
        let key = (owner, tx.nonce_key);
        let read = |slot| state.get_storage(&MANAGER, &slot);
        let invalid = || MempoolError::InvalidTransaction("invalid WOTS+C spending key".into());
        let mut plans = Vec::new();

        // Project only the single-key opening that Wallet::native signs.
        let opening = if tx.auth_mode == AaAuthMode::BootstrapPq as u8 {
            let spec = BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec).map_err(|_| invalid())?;
            let [first] = spec.keys.as_slice() else {
                return Ok(plans);
            };
            if first.key_type != KeyType::WotsC as u8 || first.weight != 1 || spec.threshold != 1 {
                return Ok(plans);
            }
            Some(SigningState::initial(&first.pubkey).map_err(|_| invalid())?)
        } else {
            None
        };

        // Witness length is only a read hint. The registered slot determines
        // which verifier runs, including for passkeys of the same length.
        for signer in &tx.signers {
            let Ok(proof) = Witness::parse(&signer.signature) else {
                continue;
            };
            let slot = signer.key_slot;
            let live = if AccountMeta::decode_word(read(slot_account_meta(owner))?).aa_enabled {
                let Some(meta) = KeySlotMeta::decode_word(read(slot_key_meta(owner, slot))?) else {
                    continue;
                };
                if meta.key_type != KeyType::WotsC {
                    continue;
                }
                let id = B256::from(read(slot_key_id(owner, slot))?.to_be_bytes::<32>());
                Some(SigningState {
                    id,
                    header: read(wots::slot_header(owner, id))?,
                    word: read(wots::slot_head(owner, id))?,
                })
            } else {
                let account = state.get_account(&owner)?.unwrap_or_default();
                if slot != 1
                    || account.nonce != 0
                    || !matches!(account.code_hash, B256::ZERO | KECCAK256_EMPTY)
                {
                    return Err(invalid());
                }
                None
            };

            // Only a payment already admitted to the pool can supply a key.
            // Ignore entries already consumed by the selected parent.
            let prior = if tx.nonce > floor {
                self.previous_key(key, slot, floor, tx.nonce)
            } else {
                None
            };
            let (head, predecessor) = match prior {
                Some((h, state)) => (state, Some(h)),
                None => (live.or(opening).ok_or(MempoolError::InvalidNonce)?, None),
            };
            if wots::cursor(head.word) != Some(proof.cursor())
                || live.is_some_and(|root| root.id != head.id || root.header != head.header)
            {
                return Err(invalid());
            }
            let change = Change {
                slot,
                head,
                next: proof.successor(),
                opens: opening.is_some() && live.is_none(),
            };
            plans.push(PaymentPlan {
                change,
                live,
                predecessor,
            });
        }
        Ok(plans)
    }
}
