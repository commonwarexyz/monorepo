//! Group transactions by sender and shared storage hints. The hints can
//! omit accesses, so cross-group conflicts still require ordered execution.
//!
//! ```text
//! position     0      1      2      3
//! sender       A      B      A      C
//! slot         x      y      z      x
//! group 1      A ----------> A ---> C
//! group 2             B
//! ```

use super::{InputTx, ParallelTxOutcome, execute_detached, wots};
use crate::{
    state::PreloadedDb,
    types::{AccountRecord, StateDiff},
};
use ahash::AHashMap;
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, U256};
use commonware_evm_rules::{CwEvmTypes, EIP2935_HISTORY_ADDRESS, build_evm};
use commonware_parallel::Strategy;
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{AccountInfo, Database, DatabaseRef as _, Db},
    precompiles::Precompile,
};
use std::convert::Infallible;

// A staged position identifies one exact EVM key in this parent. A group
// records all its reads, including those from reverted frames and peeks.
struct Reads<'a> {
    parent: &'a PreloadedDb,
    accounts: Vec<usize>,
    slots: Vec<usize>,
    history: bool,
}

impl Database for Reads<'_> {
    type Error = Infallible;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Infallible> {
        self.history |= *address == EIP2935_HISTORY_ADDRESS;
        let Some((index, _, record)) = self.parent.accounts.get_full(address) else {
            return self.parent.get_account(address);
        };
        self.accounts.push(index);
        Ok(record.map(|record| record.to_account_info()))
    }

    fn get_code_by_hash(&mut self, hash: &B256) -> Result<Bytecode, Infallible> {
        self.parent.get_code_by_hash(hash)
    }

    fn get_storage(&mut self, address: &Address, slot: &U256) -> Result<U256, Infallible> {
        self.history |= *address == EIP2935_HISTORY_ADDRESS;
        let Some((index, _, value)) = self.parent.storage.get_full(&(*address, *slot)) else {
            return self.parent.get_storage(address, slot);
        };
        self.slots.push(index);
        Ok(*value)
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Infallible> {
        self.history = true;
        self.parent.get_block_hash(number)
    }
}

// A writer owns its position across all transactions in its group. Multiple
// readers can share a position only while no group writes to it.
struct Writes<V> {
    owners: Vec<usize>,
    values: Vec<Option<V>>,
}

impl<V: Copy> Writes<V> {
    fn new(len: usize) -> Self {
        Self {
            owners: vec![usize::MAX; len],
            values: vec![None; len],
        }
    }

    fn put(&mut self, index: usize, group: usize, value: V) -> Option<()> {
        let owner = &mut self.owners[index];
        if *owner != usize::MAX && *owner != group {
            return None;
        }
        *owner = group;
        self.values[index] = Some(value);
        Some(())
    }

    fn permits(&self, group: usize, reads: &[usize]) -> bool {
        reads
            .iter()
            .all(|&i| self.owners[i] == usize::MAX || self.owners[i] == group)
    }
}

pub(super) struct Changes {
    accounts: Vec<Option<AccountRecord>>,
    storage: Vec<Option<U256>>,
}

impl Changes {
    pub(super) fn account(&self, parent: &PreloadedDb, address: Address) -> Option<AccountInfo> {
        let index = parent.accounts.get_index_of(&address)?;
        self.accounts[index].map(|record| record.to_account_info())
    }

    // The history write is disjoint from the groups. A tip can instead
    // overwrite the last balance in a group, including the sender's own.
    pub(super) fn finish(
        mut self,
        parent: &PreloadedDb,
        mut system: StateDiff,
        strategy: &impl Strategy,
    ) -> StateDiff {
        let mut new_accounts = Vec::new();
        for update in system.accounts.drain(..) {
            let record = AccountRecord {
                nonce: update.nonce,
                balance: update.balance,
                code_hash: update.code_hash,
            };
            if let Some(index) = parent.accounts.get_index_of(&update.address) {
                self.accounts[index] = Some(record);
            } else {
                new_accounts.push((update.address, Some(record)));
            }
        }

        // Expansion appends slots. Restore key order for the exported diff,
        // dropping writes that restored the value present before the block.
        let (accounts, storage) = strategy.join(
            || {
                let mut out = self
                    .accounts
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, current)| {
                        let current = current?;
                        let (&address, &prior) =
                            parent.accounts.get_index(i).expect("matched account index");
                        (prior != Some(current)).then_some((address, Some(current)))
                    })
                    .collect::<Vec<_>>();
                out.extend(new_accounts);
                if !out.is_sorted_by_key(|x| x.0) {
                    strategy.sort_unstable_by(&mut out, |a, b| a.0.cmp(&b.0));
                }
                out
            },
            || {
                let mut out = self
                    .storage
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, current)| {
                        let current = current?;
                        let (&key, &prior) =
                            parent.storage.get_index(i).expect("matched storage index");
                        (prior != current).then_some((key, current))
                    })
                    .collect::<Vec<_>>();
                out.extend(
                    system
                        .storage
                        .drain(..)
                        .map(|s| ((s.address, s.slot), s.value)),
                );
                if !out.is_sorted_by_key(|x| x.0) {
                    strategy.sort_unstable_by(&mut out, |a, b| a.0.cmp(&b.0));
                }
                out
            },
        );
        let mut diff =
            StateDiff::from_sorted(accounts, storage, Default::default(), Default::default());
        diff.code = system.code;
        diff
    }
}

/// Join the transitive set of senders and hinted slots before assigning
/// workers. Scanning by position at the end preserves the order of every group.
fn groups(txs: &[InputTx]) -> Vec<Vec<usize>> {
    const fn root(parents: &mut [usize], mut i: usize) -> usize {
        while parents[i] != i {
            parents[i] = parents[parents[i]];
            i = parents[i];
        }
        i
    }

    // Join each transaction with the first user of its sender and each slot.
    let mut parents: Vec<usize> = (0..txs.len()).collect();
    let mut senders = AHashMap::new();
    let mut slots = AHashMap::new();
    for (i, input) in txs.iter().enumerate() {
        let tx = &input.tx;
        let sender = *senders.entry(tx.signer()).or_insert(i);
        let group = root(&mut parents, sender);
        parents[i] = group;
        if let Some(list) = tx.inner().access_list() {
            for item in list.iter() {
                for &slot in &item.storage_keys {
                    let first = *slots.entry((item.address, slot)).or_insert(i);
                    let other = root(&mut parents, first);
                    parents[other] = group;
                }
            }
        }
    }

    // A shared slot may have joined two groups after their first transactions.
    let mut groups = AHashMap::<usize, Vec<usize>>::new();
    for i in 0..txs.len() {
        groups.entry(root(&mut parents, i)).or_default().push(i);
    }
    groups.into_values().collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute<S: Strategy>(
    batch: &wots::Batch<'_>,
    chain_id: u64,
    env: BlockEnv<CwEvmTypes>,
    strategy: &S,
    parent: &PreloadedDb,
    precompiles: &[Precompile<CwEvmTypes>],
    txs: &[InputTx],
) -> Option<(Vec<ParallelTxOutcome>, Changes)> {
    let groups = groups(txs);
    let runs = strategy.map_collect_vec(&groups, |indices| {
        let mut reads = Reads {
            parent,
            accounts: Vec::new(),
            slots: Vec::new(),
            history: false,
        };
        let mut evm = build_evm(
            chain_id,
            env,
            Db::new(&mut reads),
            precompiles.iter().cloned(),
        );
        let mut results = Vec::with_capacity(indices.len());
        for &i in indices {
            let out = execute_detached(batch, &mut evm, i, &txs[i].tx).ok()?;
            if Some(&i) != indices.last() {
                evm.overlay_db_mut().commit_pending(&out.pending_state);
            }
            results.push((i, out));
        }
        drop(evm);

        // Resolve writes while their cache lines are local to the worker.
        // Creation, deletion, code changes and wipes require ordered execution.
        let mut accounts = Vec::new();
        let mut slots = Vec::new();
        for (_, out) in &results {
            for change in out.pending_state.account_changes() {
                let addr = change.address;
                if addr == EIP2935_HISTORY_ADDRESS
                    || change.created
                    || change.selfdestructed
                    || change.storage.wiped
                    || change.code.is_some()
                {
                    return None;
                }
                if change.is_info_changed() {
                    let info = change.current.filter(|info| !info.is_empty())?;
                    let index = parent.accounts.get_index_of(&addr)?;
                    accounts.push((
                        index,
                        AccountRecord {
                            nonce: info.nonce,
                            balance: info.balance,
                            code_hash: info.code_hash,
                        },
                    ));
                }
                for (&key, value) in change.storage.changed_slots() {
                    let index = parent.storage.get_index_of(&(addr, key))?;
                    slots.push((index, value.current));
                }
            }
        }
        Some((reads, accounts, slots, results))
    });

    // Merge in group order and retain only the last write to each position.
    let mut accounts = Writes::new(parent.accounts.len());
    let mut slots = Writes::new(parent.storage.len());
    let mut ordered = (0..txs.len()).map(|_| None).collect::<Vec<_>>();
    let mut accesses = Vec::with_capacity(runs.len());
    for (group, run) in runs.into_iter().enumerate() {
        let (reads, records, words, outcomes) = run?;
        if reads.history {
            return None;
        }
        accesses.push(reads);
        for (index, record) in records {
            accounts.put(index, group, record)?;
        }
        for (index, value) in words {
            slots.put(index, group, value)?;
        }
        for (i, out) in outcomes {
            ordered[i] = Some(out);
        }
    }

    // Reads outside the staged set either recorded a miss or observed a
    // definitive absence at genesis. A write outside that set already failed.
    for (group, reads) in accesses.into_iter().enumerate() {
        if !accounts.permits(group, &reads.accounts) || !slots.permits(group, &reads.slots) {
            return None;
        }
    }
    Some((
        ordered.into_iter().collect::<Option<_>>()?,
        Changes {
            accounts: accounts.values,
            storage: slots.values,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GenesisAccount,
        parallel::{execute_groups, execute_sequential},
    };
    use alloy_consensus::{TxEip1559, transaction::Recovered};
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::{Bytes, TxKind};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_evm_rules::{
        CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID,
        EIP2935_HISTORY_BYTECODE, FeePolicy, StaticCommitteePolicy,
    };
    use commonware_glue::stateful::ExecutionError;
    use commonware_parallel::Sequential;
    use commonware_utils::ordered::Set;
    use evm2::ethereum::TxEnvelope;
    use std::{collections::BTreeMap, sync::Arc};

    #[test]
    fn shared_slot_joins_sender_groups_in_block_order() {
        let order = |trader, market| {
            let tx = TxEip1559 {
                access_list: AccessList(vec![AccessListItem {
                    address: Address::repeat_byte(12),
                    storage_keys: vec![B256::repeat_byte(market)],
                }]),
                ..Default::default()
            };
            InputTx {
                raw: Bytes::new(),
                hint: None,
                tx: Recovered::new_unchecked(
                    CwTxEnvelope::Ethereum(TxEnvelope::Eip1559(tx)),
                    Address::repeat_byte(trader),
                ),
            }
        };

        // The last order joins two existing groups. A different market
        // at the same contract can still execute independently.
        let mut txs = [order(1, 1), order(2, 2), order(3, 3), order(1, 2)];
        let mut joined = groups(&txs);
        joined.sort();
        assert_eq!(joined, [vec![0, 1, 3], vec![2]]);
        txs[3] = order(1, 1);
        let mut separate = groups(&txs);
        separate.sort();
        assert_eq!(separate, [vec![0, 3], vec![1], vec![2]]);
    }

    #[test]
    fn independent_calls_match_ordered_execution_and_conflicts_retry() {
        // Nonempty calldata stores one. Empty calldata succeeds only when slot zero is unset.
        let a = Address::repeat_byte(10);
        let b = Address::repeat_byte(11);
        let contract = Address::repeat_byte(12);
        let mut alloc = BTreeMap::new();
        for sender in [a, b] {
            alloc.insert(
                sender,
                GenesisAccount {
                    balance: U256::from(10u128.pow(20)),
                    ..Default::default()
                },
            );
        }
        for (addr, code) in [
            (EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE),
            (
                contract,
                Bytes::from_static(&[
                    0x36, 0x15, 0x60, 0x0a, 0x57, 0x60, 0x01, 0x5f, 0x55, 0x00, 0x5b, 0x5f, 0x54,
                    0x15, 0x60, 0x14, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00,
                ]),
            ),
        ] {
            alloc.insert(
                addr,
                GenesisAccount {
                    nonce: 1,
                    code,
                    ..Default::default()
                },
            );
        }
        let mut parent = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
        parent.insert_storage(contract, U256::ZERO, U256::ZERO);
        parent.insert_account(Address::ZERO, None);
        let db = Arc::new(parent);
        let signer = ed25519::PrivateKey::from_seed(19).public_key();
        let staking = StaticCommitteePolicy::new(Set::try_from(vec![signer]).unwrap());

        // Exercise the same handlers on already recovered messages in both paths.
        let decode = |raw: &Bytes, sender| {
            let tx = TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce: u64::from(raw[0]),
                to: TxKind::Call(Address::repeat_byte(raw[1])),
                input: raw.slice(2..),
                gas_limit: 150_000,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1,
                max_priority_fee_per_gas: 1,
                ..Default::default()
            };
            Ok(Recovered::new_unchecked(
                CwTxEnvelope::Ethereum(TxEnvelope::Eip1559(tx)),
                sender,
            ))
        };
        let ordered = |txs: &[(Bytes, Address)]| {
            execute_sequential(
                DEFAULT_CHAIN_ID,
                &staking,
                FeePolicy::default(),
                &db,
                1,
                B256::ZERO,
                1,
                DEFAULT_BLOCK_GAS_LIMIT,
                DEFAULT_BASE_FEE,
                Address::ZERO,
                Default::default(),
                txs,
                false,
                decode,
            )
            .unwrap()
        };
        let parallel = |parent: &Arc<PreloadedDb>, txs: &[(Bytes, Address)]| {
            let inputs = txs
                .iter()
                .map(|(raw, sender)| {
                    Ok::<_, ExecutionError>(InputTx {
                        raw: raw.clone(),
                        hint: None,
                        tx: decode(raw, *sender)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            execute_groups(
                DEFAULT_CHAIN_ID,
                &staking,
                FeePolicy::default(),
                &Sequential,
                Arc::clone(parent),
                1,
                B256::ZERO,
                1,
                DEFAULT_BLOCK_GAS_LIMIT,
                DEFAULT_BASE_FEE,
                Address::ZERO,
                Default::default(),
                &inputs,
            )
        };
        let proposal = |txs: &[(Bytes, Address)]| parallel(&db, txs);

        // The contract reads slot zero without an access list. The proposer
        // needs the discovered slot when it expands the staged batch.
        let mut cold = db.clone_isolated();
        cold.complete = false;
        cold.storage.swap_remove(&(contract, U256::ZERO));
        let mut cold = Arc::new(cold);
        let read = [(Bytes::from_static(&[0, 12]), a)];
        assert!(parallel(&cold, &read).is_err());
        let misses = cold.take_misses();
        assert!(misses.storage.contains(&(contract, U256::ZERO)));

        // Supply only the requested keys. A nonzero word changes the
        // apparent success of the speculative call into a revert.
        assert!(proposal(&read).unwrap().receipts[0].status);
        let view = Arc::get_mut(&mut cold).unwrap();
        for account in misses.accounts {
            view.insert_account(account, None);
        }
        for (address, slot) in misses.storage {
            let value = U256::from(u8::from(address == contract && slot.is_zero()));
            view.insert_storage(address, slot, value);
        }
        assert!(!parallel(&cold, &read).unwrap().receipts[0].status);

        // A observes its own write despite the interleaved call from B.
        let mut txs = [
            (Bytes::from_static(&[0, 12, 1]), a),
            (Bytes::from_static(&[0, 13]), b),
            (Bytes::from_static(&[1, 12]), a),
        ];
        let serial = ordered(&txs);
        let concurrent = proposal(&txs).unwrap();
        assert!(!serial.receipts[2].status);
        assert_eq!(serial.receipts, concurrent.receipts);
        assert_eq!(serial.diff, concurrent.diff);
        assert_eq!(serial.committed_nonces, concurrent.committed_nonces);

        // B now reads A's slot with no declared access list. Its isolated call
        // would succeed. Serial execution reverts it, so the batch cannot stand.
        txs[1].0 = Bytes::from_static(&[0, 12]);
        assert!(!ordered(&txs).receipts[1].status);
        assert!(proposal(&txs).is_err());

        // Two writes to the same slot also require ordered execution.
        txs[1].0 = Bytes::from_static(&[0, 12, 1]);
        assert!(ordered(&txs).receipts[1].status);
        assert!(proposal(&txs).is_err());
    }
}
