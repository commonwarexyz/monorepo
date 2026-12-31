//! Check raw transactions with the same handlers that prepare them for execution.
//! Validation discards all writes and never enters the user's call frame.

use super::{Branch, Mempool, MempoolError, PoolTx, Position};
use crate::{
    node::NodeHandle,
    state::{EvmDatabases, PreloadedDb, preload::Preload},
    types::MAX_TX_BYTES,
};
use ahash::AHashSet;
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::{Decodable2718 as _, Typed2718 as _};
use alloy_primitives::{Address, B256, Bytes, U256, U512};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_keccak::Keccak256;
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, AaAuthMode, CwBlockEnv, CwEvmTypes, CwTxEnvelope, TxAaNative,
    aa::{
        slot_active_key_id, slot_key_escrow, slot_nonce_2d,
        storage::write_nonce_2d,
        wots::{self, Payment},
    },
    build_evm,
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
};
use commonware_glue::stateful::{ExecutionError, db::DatabaseSet as _};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use evm2::{
    Evm,
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::TxEnvelope,
    evm::{AccountInfo, DatabaseRef, DbRef},
    registry::HandlerError,
};
use std::sync::Arc;

// A speculative read can record a miss and retry. Admission needs a definite
// answer on the first read, especially for a revoked signer or session nonce.
pub(super) struct Snapshot<'a>(&'a PreloadedDb);

impl DatabaseRef for Snapshot<'_> {
    type Error = MempoolError;

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.0
            .loaded_account(address)
            .ok_or(MempoolError::StateAuthenticationRequired)
    }

    fn get_code_by_hash(&self, hash: &B256) -> Result<Bytecode, Self::Error> {
        self.0
            .loaded_code(hash)
            .ok_or(MempoolError::StateAuthenticationRequired)
    }

    fn get_storage(&self, address: &Address, slot: &U256) -> Result<U256, Self::Error> {
        self.0
            .loaded_storage(address, slot)
            .ok_or(MempoolError::StateAuthenticationRequired)
    }

    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let height =
            u64::try_from(*number).map_err(|_| MempoolError::StateAuthenticationRequired)?;
        self.0
            .block_hashes
            .get(&height)
            .copied()
            .ok_or(MempoolError::StateAuthenticationRequired)
    }
}

impl From<HandlerError> for MempoolError {
    fn from(err: HandlerError) -> Self {
        match err {
            HandlerError::Database(_) => Self::StateAuthenticationRequired,
            HandlerError::IntrinsicGasTooLow { got, .. }
            | HandlerError::GasLimitBelowFloor { got, .. } => Self::InvalidGasLimit(got),
            other => Self::InvalidTransaction(other.to_string()),
        }
    }
}

struct Decoded {
    raw: Bytes,
    hash: B256,
    recovered: Arc<Recovered<CwTxEnvelope>>,
    relayed: bool,
}

impl Decoded {
    // Implicit signatures have no registered slot. In the other modes,
    // length schedules the work and the opening or slot chooses the verifier.
    fn payment_candidate(&self) -> Option<&TxAaNative> {
        self.recovered.inner().as_aa_native().filter(|tx| {
            tx.auth_mode != AaAuthMode::ImplicitSecp256k1 as u8
                && tx
                    .signers
                    .iter()
                    .any(|w| w.signature.len() == wots::WITNESS_LEN)
        })
    }
}

type Entry = Result<Decoded, MempoolError>;

impl<E: Context + Spawner, S: Strategy> NodeHandle<E, S> {
    /// Authenticate and queue one transaction on the latest executed branch.
    /// The proposer checks it again against the parent chosen by consensus.
    pub async fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        self.admit(vec![(raw, None)], &Sequential)
            .await
            .pop()
            .expect("one transaction")
    }

    pub(crate) async fn admit(
        &self,
        entries: Vec<(Bytes, Option<(B256, Address)>)>,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        // Decode, recover Ethereum senders and plan the reads before taking the apply lock.
        let pool = self.mempool().inner;
        let count = entries.len();
        let decoder = pool.clone();
        let (entries, reads) = strategy
            .spawn(count, move |strategy| {
                let entries = decoder.decode_batch(
                    entries.len(),
                    |i| (&entries[i].0, entries[i].1),
                    &strategy,
                );
                let mut reads = Preload::default();
                for entry in entries.iter().flatten() {
                    let owner = entry.recovered.signer();
                    let native = entry.recovered.inner().as_aa_native();
                    let hint = entry
                        .payment_candidate()
                        .and_then(|tx| decoder.payment_hint(tx));
                    reads.authorize(owner, native, hint);
                    if let Some(id) = hint {
                        reads
                            .storage
                            .push((ACCOUNT_MANAGER_ADDRESS, slot_active_key_id(owner, id)));
                    }
                }
                if !reads.accounts.is_empty() {
                    reads.accounts.push(ACCOUNT_MANAGER_ADDRESS);
                    reads.dedup(&strategy);
                }
                (entries, reads)
            })
            .await;

        if entries.iter().all(Result::is_err) {
            return entries
                .into_iter()
                .filter_map(Result::err)
                .map(Err)
                .collect();
        }

        // A state-syncing node has no applied view yet. A live apply holds this
        // lock until its accounts, storage, code and next base fee agree.
        let unavailable = || vec![Err(MempoolError::StateAuthenticationRequired); count];
        let Some(readers) = self.state().readers() else {
            return unavailable();
        };
        let guard = self.finalized_height.view.lock().await;
        let Some(head) = guard.as_ref() else {
            return unavailable();
        };

        // Fork one executed tip for every authorization read in the batch.
        // The parent supplies the timestamp, next fee and consumed reservations.
        let pending = self.finalized_height.pending(head, &reads.accounts);
        let (state, timestamp, base_fee, branch) = if pending.is_none()
            && let Some(genesis) = &head.genesis
        {
            (
                Arc::clone(genesis),
                head.timestamp,
                pool.base_fee(),
                Branch::Applied,
            )
        } else {
            let (batches, timestamp, base_fee, branch) = match pending {
                Some((tip, timestamp, base_fee, branch)) => (
                    EvmDatabases::<E, S>::fork_batches(&tip),
                    timestamp,
                    base_fee,
                    branch,
                ),
                None => {
                    let Ok(batches) = EvmDatabases::<E, S>::new_batches(&readers).await else {
                        return unavailable();
                    };
                    (batches, head.timestamp, pool.base_fee(), Branch::Applied)
                }
            };
            match reads.load::<E, S>(batches, &Sequential).await {
                Ok(db) => (Arc::new(db), timestamp, base_fee, branch),
                Err(ExecutionError::Closed) => return unavailable(),
                Err(err) => panic!("loading admission state failed: {err:?}"),
            }
        };
        drop(guard);

        // No signature verification or external publication holds up apply.
        strategy
            .spawn(count, move |strategy| {
                pool.admit(&entries, &state, timestamp, base_fee, &branch, &strategy)
            })
            .await
    }
}

impl Mempool {
    /// Validates a signed transaction against a current committed snapshot.
    /// Supply the same accounts, storage and key blobs as transaction preparation.
    pub fn submit_raw_tx_with_db(
        &self,
        raw: Bytes,
        state: &PreloadedDb,
        current_timestamp: u64,
    ) -> Result<B256, MempoolError> {
        self.submit_batch_with_db(&[raw], state, current_timestamp, &Sequential)
            .pop()
            .expect("one transaction")
    }

    /// Checks a batch against one committed snapshot. Admissions and results
    /// follow input order so an earlier entry can fill a later entry's nonce gap.
    pub fn submit_batch_with_db(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        timestamp: u64,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let entries = self.decode_batch(raws.len(), |i| (&raws[i], None), strategy);
        self.admit(
            &entries,
            state,
            timestamp,
            self.base_fee(),
            &Branch::Applied,
            strategy,
        )
    }

    fn admit(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        timestamp: u64,
        base_fee: u64,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let block = BlockEnv::<CwEvmTypes> {
            timestamp: U256::from(timestamp),
            gas_limit: U256::from(self.config.max_tx_gas_limit),
            basefee: U256::from(base_fee),
            ext: CwBlockEnv {
                state_gas_per_byte: self.config.state_gas_per_byte,
                ..Default::default()
            },
            ..Default::default()
        };

        // A contiguous signing chain can be checked against one parent
        // and published under one sender lock. Mixed and partial batches
        // retain per-entry results, including after a failed predecessor.
        if let Some(results) = self.admit_chain(entries, state, block, branch, strategy) {
            return results;
        }

        // Split before the next use of a one-time key. Independent wallets
        // verify together. The next group reads only admitted predecessors.
        //
        //   input     A0  B0  A1  B1  B2
        //   groups   [A0  B0][A1  B1][B2]
        let mut results = Vec::with_capacity(entries.len());
        let mut seen = AHashSet::new();
        let mut remaining = entries;
        while !remaining.is_empty() {
            seen.clear();
            let end = remaining
                .iter()
                .position(|entry| {
                    entry
                        .as_ref()
                        .ok()
                        .and_then(Decoded::payment_candidate)
                        .is_some_and(|tx| !seen.insert((tx.sender, tx.nonce_key)))
                })
                .unwrap_or(remaining.len());
            let (group, rest) = remaining.split_at(end);
            remaining = rest;

            // Workers share one parent and reuse their EVM read caches.
            let checked = strategy.map_collect_vec(group.chunks(16), |chunk| {
                self.check_batch(
                    state,
                    block,
                    chunk.iter().map(|entry| {
                        let entry = entry.as_ref().map_err(Clone::clone)?;
                        Ok((entry, self.plan(entry, &Snapshot(state))?))
                    }),
                )
            });

            // Publish in input order so a rejected bid never supplies a key.
            results.extend(checked.into_iter().flatten().map(|result| {
                let (tx, position) = result?;
                self.insert(tx, Some(position), branch)
            }));
        }
        results
    }

    // Each verdict covers exactly the checks appended by that request.
    fn check_batch<'a>(
        &self,
        state: &PreloadedDb,
        block: BlockEnv<CwEvmTypes>,
        entries: impl Iterator<Item = Result<(&'a Decoded, Position), MempoolError>>,
    ) -> Vec<Result<(PoolTx, Position), MempoolError>> {
        let mut evm = build_evm(self.config.chain_id, block, DbRef::new(Snapshot(state)), []);
        let mut payments = Vec::with_capacity(entries.size_hint().0);
        let txs = entries
            .map(|entry| {
                let (entry, position) = entry?;
                let start = payments.len();
                let (tx, checks) = self.prepare(entry, &position, &mut evm)?;
                payments.extend(checks);
                Ok((tx, position, start..payments.len()))
            })
            .collect::<Vec<Result<_, MempoolError>>>();

        // No proof exists for a trusted relay or a failed local check.
        let mut verified = Payment::authenticate(payments);
        txs.into_iter()
            .map(|request| {
                let (tx, mut position, checks) = request?;
                if !checks.is_empty() {
                    let proofs = verified[checks]
                        .iter_mut()
                        .map(Option::take)
                        .collect::<Option<Arc<[_]>>>()
                        .ok_or_else(|| {
                            MempoolError::InvalidSignature("invalid WOTS+C payment".into())
                        })?;
                    position.verified = Some(proofs);
                }
                Ok((tx, position))
            })
            .collect()
    }

    // A failure leaves the queue untouched. The caller can then admit
    // valid entries individually against their actual predecessors.
    fn admit_chain(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        block: BlockEnv<CwEvmTypes>,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Option<Vec<Result<B256, MempoolError>>> {
        if entries.len() < 2 || entries.len() > self.config.max_txs_per_sender {
            return None;
        }
        let first = entries[0].as_ref().ok()?;
        let tx = first.payment_candidate()?;
        let key = (tx.sender, tx.nonce_key);
        let second = entries[1].as_ref().ok()?.payment_candidate()?;
        if second.sender != tx.sender || second.nonce != tx.nonce.checked_add(1)? {
            return None;
        }

        // Bind the whole chain to one wallet, nonce sequence and signer.
        // Project only the signing key. Balances and permissions still
        // come from the same snapshot for every transaction.
        let root = self.plan(first, &Snapshot(state)).ok()?;
        let [mut plan] = *root.payments.as_slice() else {
            return None;
        };
        let end = tx.nonce.checked_add(entries.len() as u64)?;
        if end - root.floor > self.config.max_txs_per_sender as u64 {
            return None;
        }
        let mut projected = Vec::with_capacity(entries.len());
        let mut previous = first.hash;
        for (i, entry) in entries.iter().enumerate() {
            let entry = entry.as_ref().ok()?;
            let payment = entry.payment_candidate()?;
            if entry.relayed
                || (payment.sender, payment.nonce_key) != key
                || payment.nonce != tx.nonce + i as u64
                || payment.signers.len() != 1
            {
                return None;
            }
            if i != 0 {
                plan = plan.successor(previous, payment)?;
            }
            projected.push((entry, plan));
            previous = entry.hash;
        }

        // Verify every link before any part of the prefix can be selected.
        let checked = strategy.map_collect_vec(projected.chunks(16), |chunk| {
            self.check_batch(
                state,
                block,
                chunk.iter().map(|&(entry, plan)| {
                    Ok((
                        entry,
                        Position {
                            recovered: Arc::clone(&entry.recovered),
                            floor: root.floor,
                            balance: root.balance,
                            allowance: root.allowance,
                            payments: vec![plan],
                            verified: None,
                        },
                    ))
                }),
            )
        });
        let checked = checked
            .into_iter()
            .flatten()
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let size = checked
            .iter()
            .try_fold(0usize, |sum, (tx, _)| sum.checked_add(tx.raw.len()))?;
        let cost: U512 = checked.iter().map(|(tx, _)| tx.max_cost()).sum();

        // Recheck the live predecessor and reserve the combined maximum
        // cost once. Replacement and eviction need the ordinary path.
        let mut shard = self.shards[Self::shard_index(key.0)].lock();
        if let Some(queue) = shard.by_sender.get(&key)
            && (queue.entries.len() > self.config.max_txs_per_sender - checked.len()
                || queue
                    .entries
                    .last_key_value()
                    .is_some_and(|(&n, _)| n >= tx.nonce))
        {
            return None;
        }
        let (head, position) = &checked[0];
        self.replacement(&shard, head, Some(position), branch, cost)
            .ok()?;
        if checked
            .iter()
            .any(|(tx, pos)| pos.verified.is_none() || shard.by_hash.contains_key(&tx.hash))
            || !self.try_reserve_capacity(checked.len(), size)
        {
            return None;
        }
        let mut results = Vec::with_capacity(checked.len());
        for (tx, position) in checked {
            results.push(Ok(tx.hash));
            shard.put(tx, None, Some(position));
        }
        drop(shard);

        // Notifications are observable only after the complete prefix.
        self.publish(results.iter().flatten().copied());
        Some(results)
    }

    fn decode_batch<'a>(
        &self,
        count: usize,
        entry: impl Fn(usize) -> (&'a Bytes, Option<(B256, Address)>) + Sync,
        strategy: &impl Strategy,
    ) -> Vec<Entry> {
        // Limit hashing as well as decoding. An oversized input gets its own
        // error and never occupies a digest in the batch.
        let limit = self.config.max_bytes.min(MAX_TX_BYTES);
        let inputs = (0..count).map(|i| entry(i)).collect::<Vec<_>>();
        let bounded = inputs
            .iter()
            .filter_map(|(raw, _)| (raw.len() <= limit).then_some(*raw))
            .collect::<Vec<_>>();
        let hashes = Keccak256::hash_many(&bounded, strategy);
        let mut hashes = hashes.into_iter();
        let checked = inputs
            .into_iter()
            .map(|(raw, approval)| {
                if raw.len() > MAX_TX_BYTES {
                    return Err(MempoolError::InvalidEncoding(format!(
                        "transaction exceeds {MAX_TX_BYTES} bytes"
                    )));
                }
                if raw.len() > self.config.max_bytes {
                    return Err(MempoolError::Full);
                }
                let hash = B256::from(hashes.next().expect("one digest per bounded input").0);
                Ok((raw, hash, approval))
            })
            .collect::<Vec<_>>();
        strategy.map_collect_vec(checked, |item| {
            let (raw, hash, approval) = item?;
            let approved = approval
                .filter(|(h, _)| *h == hash)
                .map(|(_, sender)| sender);
            let (tx, sender) = decode(raw, self.config.chain_id, approved)?;
            let relayed = approved == Some(sender);
            let gas_limit = tx.gas_limit();
            if gas_limit < commonware_evm_rules::evm::BASE_GAS
                || gas_limit > self.config.max_tx_gas_limit
            {
                return Err(MempoolError::InvalidGasLimit(gas_limit));
            }
            if self.shards[Self::shard_index(sender)]
                .lock()
                .by_hash
                .contains_key(&hash)
            {
                return Err(MempoolError::AlreadyKnown(hash));
            }

            Ok(Decoded {
                raw: raw.clone(),
                hash,
                recovered: Arc::new(Recovered::new_unchecked(tx, sender)),
                relayed,
            })
        })
    }

    fn plan(&self, entry: &Decoded, snapshot: &Snapshot<'_>) -> Result<Position, MempoolError> {
        let sender = entry.recovered.signer();
        let tx = entry.recovered.inner();
        let nonce_key = tx.as_aa_native().map_or(0, |tx| tx.nonce_key);
        let account = snapshot.get_account(&sender)?.unwrap_or_default();
        let (floor, allowance) = if nonce_key == 0 {
            (account.nonce, U256::MAX)
        } else {
            let nonce_slot = slot_nonce_2d(sender, nonce_key);
            let allowance_slot = slot_key_escrow(sender, nonce_key);
            let floor = u64::try_from(snapshot.get_storage(&ACCOUNT_MANAGER_ADDRESS, &nonce_slot)?)
                .map_err(|_| MempoolError::InvalidNonce)?;
            let allowance = snapshot.get_storage(&ACCOUNT_MANAGER_ADDRESS, &allowance_slot)?;
            (floor, allowance)
        };
        if tx.nonce() < floor || tx.nonce() - floor >= self.config.max_txs_per_sender as u64 {
            return Err(MempoolError::InvalidNonce);
        }

        // Only stateful witnesses need a key from an earlier transaction.
        let payments = match entry.payment_candidate() {
            Some(tx) => self.plan_payments(snapshot, tx, floor)?,
            None => Vec::new(),
        };
        Ok(Position {
            recovered: Arc::clone(&entry.recovered),
            floor,
            balance: account.balance,
            allowance,
            payments,
            verified: None,
        })
    }

    fn prepare(
        &self,
        entry: &Decoded,
        position: &Position,
        evm: &mut Evm<'_, CwEvmTypes>,
    ) -> Result<(PoolTx, Vec<Payment>), MempoolError> {
        let recovered = &entry.recovered;
        let sender = recovered.signer();
        let tx = recovered.inner();
        let nonce = tx.nonce();
        let nonce_key = tx.as_aa_native().map_or(0, |tx| tx.nonce_key);
        let Position {
            floor, payments, ..
        } = position;

        // The handler discards these writes along with its own preparation.
        if nonce > *floor {
            if nonce_key == 0 {
                evm.state_mut()
                    .account(&sender)
                    .map_err(HandlerError::from)?
                    .set_nonce(nonce);
            } else {
                write_nonce_2d(evm, sender, nonce_key, nonce).map_err(HandlerError::from)?;
            }
            for plan in payments {
                if plan.predecessor.is_some()
                    && let Err(err) = plan.change.head.project(evm, sender, plan.live.is_none())
                {
                    evm.state_mut().clear_transaction_state();
                    return Err(HandlerError::from(err).into());
                }
            }
        }
        let checks = if entry.relayed {
            commonware_evm_rules::aa::tx::validate_relayed(evm, recovered)?;
            Vec::new()
        } else {
            Payment::prepare(evm, recovered)?
        };

        // The proposer treats the key ID as a read hint and reloads it from its parent.
        let wots_key_id = payments.first().map(|plan| plan.change.head.id);
        Ok((
            PoolTx {
                raw: entry.raw.clone(),
                hash: entry.hash,
                sender,
                nonce_key,
                nonce,
                value: tx.value(),
                gas_limit: tx.gas_limit(),
                max_fee_per_gas: tx.max_fee_per_gas(),
                max_priority_fee_per_gas: tx.priority_fee_or_price(),
                tx_type: tx.ty(),
                relayed_sender: entry.relayed && tx.as_aa_native().is_none(),
                wots_key_id,
            },
            checks,
        ))
    }
}

pub(crate) fn decode(
    raw: &[u8],
    expected: u64,
    approved: Option<Address>,
) -> Result<(CwTxEnvelope, Address), MempoolError> {
    // Validate the mode before it selects account or session storage.
    // The handler binds the witnesses to the explicit sender.
    if raw.first() == Some(&TX_AA_NATIVE_TYPE) {
        let tx = TxAaNative::decode_2718(raw).map_err(MempoolError::InvalidEncoding)?;
        tx.validate_stateless(expected)
            .map_err(MempoolError::InvalidTransaction)?;
        let sender = tx.sender;
        return Ok((tx.into(), sender));
    }

    // An authenticated relay can supply the Ethereum sender for admission.
    // The proposer recovers it from the original envelope before execution.
    let envelope = alloy_consensus::TxEnvelope::decode_2718_exact(raw)
        .map_err(|e| MempoolError::InvalidEncoding(e.to_string()))?;
    if envelope.chain_id() != Some(expected) {
        return Err(MempoolError::WrongChainId {
            expected,
            got: envelope.chain_id(),
        });
    }
    if matches!(envelope, alloy_consensus::TxEnvelope::Eip4844(_)) {
        return Err(MempoolError::InvalidEncoding(
            "blob transactions are disabled".into(),
        ));
    }
    let sender = match approved {
        Some(sender) => sender,
        None => recover_eth_tx_sender(&envelope).map_err(MempoolError::InvalidSignature)?,
    };
    let tx = match envelope {
        alloy_consensus::TxEnvelope::Legacy(s) => TxEnvelope::Legacy(s.into_parts().0),
        alloy_consensus::TxEnvelope::Eip2930(s) => TxEnvelope::Eip2930(s.into_parts().0),
        alloy_consensus::TxEnvelope::Eip1559(s) => TxEnvelope::Eip1559(s.into_parts().0),
        alloy_consensus::TxEnvelope::Eip7702(s) => TxEnvelope::Eip7702(s.into_parts().0.into()),
        alloy_consensus::TxEnvelope::Eip4844(_) => unreachable!("checked above"),
    };
    Ok((tx.into(), sender))
}
