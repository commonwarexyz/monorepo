//! Check raw transactions with the same handlers that prepare them for execution.
//! Validation discards all writes and never enters the user's call frame.

use super::{Mempool, MempoolError, PoolTx, Position};
use crate::{
    node::NodeHandle,
    state::{PreloadedDb, preload::Preload},
    types::MAX_TX_BYTES,
};
use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::{Decodable2718 as _, Typed2718 as _};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, CwTxEnvelope, TxAaNative,
    aa::{slot_key_escrow, slot_key_id, slot_nonce_2d, storage::write_nonce_2d, wots::Payment},
    build_evm,
    tx::{TX_AA_NATIVE_TYPE, recover_eth_tx_sender},
};
use commonware_glue::stateful::ExecutionError;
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
struct Snapshot<'a>(&'a PreloadedDb);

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
    recovered: Recovered<CwTxEnvelope>,
    relayed: bool,
}

type Entry = Result<Decoded, MempoolError>;

impl<E: Context + Spawner, S: Strategy> NodeHandle<E, S> {
    /// Authenticate and queue one signed transaction against locally applied state.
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
                let entries = strategy
                    .map_collect_vec(entries, |(raw, approval)| decoder.decode(&raw, approval));
                let mut reads = Preload::default();
                for entry in entries.iter().flatten() {
                    reads.authorize(
                        entry.recovered.signer(),
                        entry.recovered.inner().as_aa_native(),
                        None,
                    );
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
        let timestamp = head.timestamp;
        let base_fee = pool.base_fee();
        let state = if let Some(genesis) = &head.genesis {
            Arc::clone(genesis)
        } else {
            match reads.load::<E, S>(&readers, &Sequential).await {
                Ok(db) => Arc::new(db),
                Err(ExecutionError::Closed) => return unavailable(),
                Err(err) => panic!("loading committed admission state failed: {err:?}"),
            }
        };
        drop(guard);

        // No signature verification or external publication holds up apply.
        strategy
            .spawn(count, move |strategy| {
                pool.admit(&entries, &state, timestamp, base_fee, &strategy)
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
        let entries = strategy.map_collect_vec(raws, |raw| self.decode(raw, None));
        self.admit(&entries, state, timestamp, self.base_fee(), strategy)
    }

    fn admit(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        timestamp: u64,
        base_fee: u64,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        // Workers share only committed state. Each group reuses its EVM read cache.
        let block = BlockEnv::<CwEvmTypes> {
            timestamp: U256::from(timestamp),
            gas_limit: U256::from(self.config.max_tx_gas_limit),
            basefee: U256::from(base_fee),
            ..Default::default()
        };
        let groups = strategy.map_collect_vec(entries.chunks(16), |group| {
            let mut evm = build_evm(self.config.chain_id, block, DbRef::new(Snapshot(state)), []);
            let mut payments = Vec::with_capacity(group.len());
            let txs = group
                .iter()
                .map(|entry| {
                    let entry = entry.as_ref().map_err(Clone::clone)?;
                    let start = payments.len();
                    let (tx, position, checks) = self.prepare(entry, state, &mut evm)?;
                    payments.extend(checks);
                    Ok((tx, position, start..payments.len()))
                })
                .collect::<Vec<Result<_, MempoolError>>>();

            // Each verdict covers only the checks appended by that request.
            let valid = Payment::verify_batch(&payments);
            txs.into_iter()
                .map(|request| {
                    let (tx, position, checks) = request?;
                    if valid[checks].iter().any(|&ok| !ok) {
                        return Err(MempoolError::InvalidSignature(
                            "invalid WOTS+C payment".into(),
                        ));
                    }
                    Ok((tx, position))
                })
                .collect::<Vec<_>>()
        });

        // No request can reserve space or displace another transaction before authentication.
        groups
            .into_iter()
            .flatten()
            .map(|result| {
                let (tx, position) = result?;
                self.insert(tx, position)
            })
            .collect()
    }

    fn decode(&self, raw: &Bytes, approval: Option<(B256, Address)>) -> Entry {
        // Check the wire limit before decoding variable-length fields.
        if raw.len() > MAX_TX_BYTES {
            return Err(MempoolError::InvalidEncoding(format!(
                "transaction exceeds {MAX_TX_BYTES} bytes"
            )));
        }
        if raw.len() > self.config.max_bytes {
            return Err(MempoolError::Full);
        }
        let hash = keccak256(raw);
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
            recovered: Recovered::new_unchecked(tx, sender),
            relayed,
        })
    }

    fn prepare(
        &self,
        entry: &Decoded,
        state: &PreloadedDb,
        evm: &mut Evm<'_, CwEvmTypes>,
    ) -> Result<(PoolTx, Position, Vec<Payment>), MempoolError> {
        let recovered = &entry.recovered;
        let sender = recovered.signer();
        let tx = recovered.inner();

        // Only ordinary and session nonces can queue behind pending predecessors.
        // WOTS+C checks the exact live head, including its generation, in the handler.
        let nonce = tx.nonce();
        let aa = tx.as_aa_native();
        let nonce_key = aa.map_or(0, TxAaNative::pool_lane);
        let payment = aa.is_some_and(TxAaNative::is_wots_payment);
        let snapshot = Snapshot(state);
        let account = snapshot.get_account(&sender)?.unwrap_or_default();
        let balance = account.balance;
        let (floor, position) = if payment {
            (nonce, Position::Payment { balance })
        } else {
            let (floor, allowance) = if nonce_key == 0 {
                (account.nonce, U256::MAX)
            } else {
                let session = nonce_key as u16;
                let nonce_slot = slot_nonce_2d(sender, session);
                let allowance_slot = slot_key_escrow(sender, session);
                let floor =
                    u64::try_from(snapshot.get_storage(&ACCOUNT_MANAGER_ADDRESS, &nonce_slot)?)
                        .map_err(|_| MempoolError::InvalidNonce)?;
                let allowance = snapshot.get_storage(&ACCOUNT_MANAGER_ADDRESS, &allowance_slot)?;
                (floor, allowance)
            };
            (
                floor,
                Position::Sequence {
                    floor,
                    balance,
                    allowance,
                },
            )
        };
        if nonce < floor || nonce - floor >= self.config.max_txs_per_sender as u64 {
            return Err(MempoolError::InvalidNonce);
        }

        // Project just the nonce in the discarded validation overlay. Insertion
        // checks that the whole prefix still exists under the sender lock.
        if nonce > floor {
            if nonce_key == 0 {
                evm.state_mut()
                    .account(&sender)
                    .map_err(HandlerError::from)?
                    .set_nonce(nonce);
            } else {
                write_nonce_2d(evm, sender, nonce_key as u16, nonce).map_err(HandlerError::from)?;
            }
        }
        let checks = if entry.relayed {
            commonware_evm_rules::aa::tx::validate_relayed(evm, recovered)?;
            Vec::new()
        } else {
            Payment::prepare(evm, recovered)?
        };

        // The proposer treats the key ID as a read hint and reloads it from its parent.
        let wots_key_id = tx
            .as_aa_native()
            .filter(|aa| aa.is_wots_payment())
            .and_then(|aa| {
                let slot = slot_key_id(sender, aa.signers[0].key_slot);
                state
                    .storage
                    .get(&(ACCOUNT_MANAGER_ADDRESS, slot))
                    .map(|word| B256::from(word.to_be_bytes::<32>()))
            });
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
            position,
            checks,
        ))
    }
}

fn decode(
    raw: &[u8],
    expected: u64,
    approved: Option<Address>,
) -> Result<(CwTxEnvelope, Address), MempoolError> {
    // Native senders are explicit. The handler binds the witnesses to that address.
    if raw.first() == Some(&TX_AA_NATIVE_TYPE) {
        let tx = TxAaNative::decode_2718(raw).map_err(MempoolError::InvalidEncoding)?;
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
