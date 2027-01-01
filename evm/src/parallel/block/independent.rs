//! Schedule likely dependencies in block order. Every database read
//! and every surviving write independently checks the observed order.
//!
//! ```text
//!   position       0      1      2      3
//!   sender         A      B      C      A
//!   slot           x      y      z      y
//!
//!   A writes x --+
//!   B writes y --+--> A writes y
//!   C writes z
//! ```

use super::{InputTx, ParallelTxOutcome, execute_detached, verification};
use crate::{
    state::{PreloadedDb, preload::Preload},
    types::{AccountDiff, AccountRecord, StateDiff, StorageDiff},
};
use ahash::{AHashMap, RandomState};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, U256};
use commonware_evm_rules::{CwEvmTypes, EIP2935_HISTORY_ADDRESS, build_evm};
use commonware_parallel::Strategy;
use commonware_utils::sync::Mutex;
use evm2::{
    BlockStateAccumulator,
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{
        AccountChangeRef, AccountInfo, Database, DatabaseRef as _, Db, DbRef, StateChangeSink as _,
        StorageChange,
    },
    precompiles::Precompile,
};
use std::{
    cell::Cell, cmp::Reverse, collections::BinaryHeap, convert::Infallible, hash::Hash,
    num::NonZeroUsize, ops::Range,
};

#[derive(Default)]
struct Node {
    waiting: usize,
    children: Range<usize>,
    depth: usize,
}

struct Schedule {
    nodes: Vec<Node>,
    children: Vec<usize>,
    ready: BinaryHeap<(usize, Reverse<usize>)>,
}

impl Schedule {
    fn new(txs: &[InputTx]) -> Self {
        let mut nodes: Vec<Node> = (0..txs.len()).map(|_| Node::default()).collect();
        let mut children = Vec::with_capacity(txs.len());
        let mut accounts = AHashMap::with_capacity(txs.len());
        let mut slots = AHashMap::with_capacity(txs.len());
        let mut linked = vec![usize::MAX; txs.len()];

        // Walk backward so every successor already has a depth. Store
        // consecutive uses of several keys by the same pair only once.
        //
        //   input       0    1    2    3
        //   sender      A    B    B    A
        //   slot        x    x    x    y
        //
        //   children   [2 | 3 1]
        //   parent      1    0
        for (i, input) in txs.iter().enumerate().rev() {
            let start = children.len();
            let mut depth = 0;
            let mut link = |next: Option<usize>| {
                if let Some(j) = next
                    && j != i
                    && linked[j] != i
                {
                    linked[j] = i;
                    nodes[j].waiting += 1;
                    depth = depth.max(nodes[j].depth + 1);
                    children.push(j);
                }
            };
            link(accounts.insert(input.tx.signer(), i));
            let tx = input.tx.inner();
            if !tx.value().is_zero()
                && let Some(recipient) = tx.to()
            {
                link(accounts.insert(recipient, i));
            }
            if let Some(list) = tx.access_list() {
                for item in list.iter() {
                    for &slot in &item.storage_keys {
                        link(slots.insert((item.address, slot), i));
                    }
                }
            }
            nodes[i].children = start..children.len();
            nodes[i].depth = depth;
        }

        // Start the longest chains first, breaking ties by block position.
        let ready = nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.waiting == 0)
            .map(|(i, node)| (node.depth, Reverse(i)))
            .collect();
        Self {
            nodes,
            children,
            ready,
        }
    }

    // Publish writes before releasing successors. No worker waits for
    // another job, so the same schedule works on a single thread.
    fn claim(&mut self, finished: Option<usize>) -> Option<usize> {
        if let Some(i) = finished {
            for &child in &self.children[self.nodes[i].children.clone()] {
                let node = &mut self.nodes[child];
                node.waiting -= 1;
                if node.waiting == 0 {
                    self.ready.push((node.depth, Reverse(child)));
                }
            }
        }
        self.ready.pop().map(|(_, Reverse(i))| i)
    }
}

// Position zero is the parent. Only the most recent write and the
// highest reader of that version are needed to detect a stale read.
//
//   read  3 -> write 2   reject, reader 3 missed the write
//   write 3 -> read  2   reject, reader 2 saw a future version
//   read  3 -> read  2   both can observe the same value
struct Version<V> {
    reader: usize,
    writer: usize,
    // Until the first write, this is the value at the immutable parent.
    // Only a positive writer position contributes to the block diff.
    value: Option<V>,
}

struct Table<K, V> {
    hash: RandomState,
    shards: Vec<Mutex<AHashMap<K, Version<V>>>>,
}

impl<K: Copy + Eq + Hash, V: Copy> Table<K, V> {
    fn new(len: usize) -> Self {
        // Allocate for the block's working set, even with a large parent cache.
        let count = len.clamp(1, 256);
        Self {
            hash: RandomState::new(),
            shards: (0..count)
                .map(|_| Mutex::new(AHashMap::with_capacity(len / count)))
                .collect(),
        }
    }

    fn shard(&self, key: K) -> &Mutex<AHashMap<K, Version<V>>> {
        &self.shards[self.hash.hash_one(key) as usize % self.shards.len()]
    }

    fn read(
        &self,
        key: K,
        position: usize,
        load: impl FnOnce() -> Option<V>,
    ) -> Result<Option<V>, ()> {
        let mut shard = self.shard(key).lock();
        let version = shard.entry(key).or_insert_with(|| Version {
            reader: 0,
            writer: 0,
            value: load(),
        });
        if version.writer > position {
            return Err(());
        }
        version.reader = version.reader.max(position);
        Ok(version.value)
    }

    fn write(&self, key: K, position: usize, value: V) -> Option<()> {
        let mut shard = self.shard(key).lock();
        let version = shard.entry(key).or_insert(Version {
            reader: 0,
            writer: 0,
            value: None,
        });
        if version.reader > position || version.writer >= position {
            return None;
        }
        version.writer = position;
        version.value = Some(value);
        Some(())
    }

    // Resolve writes against the backing snapshot while the tables are
    // still partitioned. Commit establishes key order after staging.
    fn collect<T: Send>(
        self,
        strategy: &impl Strategy,
        mut system: Vec<T>,
        diff: impl Fn(K, V) -> Option<T> + Send + Sync,
    ) -> Vec<T>
    where
        K: Send,
        V: Send,
    {
        let parts = strategy.map_collect_vec(self.shards, |shard| {
            shard
                .into_inner()
                .into_iter()
                .filter(|(_, version)| version.writer != 0)
                .filter_map(|(key, version)| diff(key, version.value?))
                .collect::<Vec<_>>()
        });
        system.reserve(parts.iter().map(Vec::len).sum());
        for part in parts {
            system.extend(part);
        }
        system
    }

    fn keys(self) -> impl Iterator<Item = K> {
        self.shards
            .into_iter()
            .flat_map(|shard| shard.into_inner().into_keys())
    }

    fn writes(self) -> impl Iterator<Item = (K, V)> {
        self.shards.into_iter().flat_map(|shard| {
            shard
                .into_inner()
                .into_iter()
                .filter(|(_, version)| version.writer != 0)
                .filter_map(|(k, v)| Some((k, v.value?)))
        })
    }
}

pub(super) struct Changes {
    accounts: Table<Address, AccountRecord>,
    storage: Table<(Address, U256), U256>,
}

// Reads include peeks and reverted frames. An out-of-order read or a
// history dependency invalidates the pass even if the call reverts.
struct Reads<'a> {
    parent: &'a PreloadedDb,
    changes: &'a Changes,
    position: usize,
    invalid: &'a Cell<bool>,
}

impl Database for Reads<'_> {
    type Error = Infallible;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Infallible> {
        if *address == EIP2935_HISTORY_ADDRESS {
            self.invalid.set(true);
        }
        match self.changes.accounts.read(*address, self.position, || {
            self.parent.account_record(address)
        }) {
            Ok(Some(record)) => Ok(Some(record.to_account_info())),
            Ok(None) => Ok(None),
            Err(()) => {
                self.invalid.set(true);
                Ok(None)
            }
        }
    }

    fn get_code_by_hash(&mut self, hash: &B256) -> Result<Bytecode, Infallible> {
        self.parent.get_code_by_hash(hash)
    }

    fn get_storage(&mut self, address: &Address, slot: &U256) -> Result<U256, Infallible> {
        if *address == EIP2935_HISTORY_ADDRESS {
            self.invalid.set(true);
        }
        match self
            .changes
            .storage
            .read((*address, *slot), self.position, || {
                Some(
                    self.parent
                        .get_storage(address, slot)
                        .expect("infallible snapshot"),
                )
            }) {
            Ok(Some(value)) => Ok(value),
            Ok(None) => unreachable!("storage reads return a word"),
            Err(()) => {
                self.invalid.set(true);
                Ok(U256::ZERO)
            }
        }
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Infallible> {
        self.invalid.set(true);
        self.parent.get_block_hash(number)
    }
}

impl Changes {
    pub(super) fn account(&self, address: Address) -> Option<AccountInfo> {
        let shard = self.accounts.shard(address).lock();
        Some(
            shard
                .get(&address)
                .filter(|v| v.writer != 0)?
                .value?
                .to_account_info(),
        )
    }

    // A system call after the user transactions needs every final write.
    pub(super) fn apply(self, parent: &PreloadedDb, state: &mut BlockStateAccumulator) {
        for (address, current) in self.accounts.writes() {
            let original = parent
                .accounts
                .get(&address)
                .copied()
                .flatten()
                .map(|a| a.to_account_info());
            let _ = state.account(AccountChangeRef {
                address,
                original: original.as_ref(),
                current: Some(&current.to_account_info()),
                created: original.is_none(),
                selfdestructed: false,
            });
        }
        for ((address, key), current) in self.storage.writes() {
            let original = parent
                .storage
                .get(&(address, key))
                .copied()
                .unwrap_or_default();
            let _ = state.storage(StorageChange {
                address,
                key,
                original,
                current,
            });
        }
    }

    pub(super) fn finish(
        self,
        parent: &PreloadedDb,
        mut system: StateDiff,
        strategy: &impl Strategy,
    ) -> StateDiff {
        // A tip can change an already written balance. The history update
        // is disjoint from the user transactions.
        system.accounts.retain(|update| {
            let mut shard = self.accounts.shard(update.address).lock();
            let Some(record) = shard
                .get_mut(&update.address)
                .filter(|v| v.writer != 0)
                .and_then(|v| v.value.as_mut())
            else {
                return true;
            };
            *record = AccountRecord {
                nonce: update.nonce,
                balance: update.balance,
                code_hash: update.code_hash,
            };
            false
        });

        // A later transaction can restore the parent value.
        let (accounts, storage) = strategy.join(
            || {
                self.accounts
                    .collect(strategy, system.accounts, |address, current| {
                        let prior = parent.accounts.get(&address).copied().flatten();
                        (prior != Some(current)).then_some(AccountDiff {
                            address,
                            exists: true,
                            nonce: current.nonce,
                            balance: current.balance,
                            code_hash: current.code_hash,
                        })
                    })
            },
            || {
                self.storage
                    .collect(strategy, system.storage, |(address, slot), value| {
                        let prior = parent
                            .storage
                            .get(&(address, slot))
                            .copied()
                            .unwrap_or_default();
                        (prior != value).then_some(StorageDiff {
                            address,
                            slot,
                            value,
                        })
                    })
            },
        );
        StateDiff {
            accounts,
            storage,
            code: system.code,
            cleared_storage: Default::default(),
        }
    }
}

/// The access checks finish here. Signature work can outlive the EVM workers.
pub(super) struct Execution {
    checks: verification::Verification,
    changes: Changes,
    ordered: Vec<Option<ParallelTxOutcome>>,
}

impl Execution {
    pub(super) fn new(len: usize) -> Self {
        Self {
            checks: verification::Verification::default(),
            changes: Changes {
                accounts: Table::new(len),
                storage: Table::new(len),
            },
            ordered: (0..len).map(|_| None).collect(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run(
        mut self,
        chain_id: u64,
        env: BlockEnv<CwEvmTypes>,
        strategy: &impl Strategy,
        signatures: &impl Strategy,
        parent: &PreloadedDb,
        precompiles: &[Precompile<CwEvmTypes>],
        txs: &[InputTx],
        range: Range<usize>,
    ) -> Option<Self> {
        let schedule = Mutex::new(Schedule::new(&txs[range.clone()]));
        let changes = &self.changes;
        let execute = |batch: &mut verification::Batch<'_, _>| {
            let invalid = Cell::new(false);
            let mut evm = build_evm(
                chain_id,
                env,
                DbRef::new(parent),
                precompiles.iter().cloned(),
            );
            let mut finished = None;
            let mut outcomes = Vec::new();
            loop {
                // Release the queue lock before touching the EVM or dispatching
                // verification. A job can run inline on this same worker.
                let Some(job) = schedule.lock().claim(finished) else {
                    break;
                };
                let i = range.start + job;
                let position = i + 1;
                evm.set_database(Db::new(Reads {
                    parent,
                    changes,
                    position,
                    invalid: &invalid,
                }));
                *evm.ext_mut() = Default::default();
                let (out, pending) = execute_detached(batch, &mut evm, i, &txs[i]).ok()?;
                if invalid.get() {
                    return None;
                }

                // The table holds values only. Code changes, deletions
                // and wipes require the ordered interpreter.
                for change in pending.account_changes() {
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
                        changes.accounts.write(
                            addr,
                            position,
                            AccountRecord {
                                nonce: info.nonce,
                                balance: info.balance,
                                code_hash: info.code_hash,
                            },
                        )?;
                    }
                    for (&key, value) in change.storage.changed_slots() {
                        changes
                            .storage
                            .write((addr, key), position, value.current)?;
                    }
                }
                outcomes.push((i, out));
                finished = Some(job);
            }
            Some(outcomes)
        };

        // All tasks must complete, even if an earlier worker found a
        // conflict. No speculative write escapes a rejected pass.
        let runs = strategy.run_batches(range.len(), NonZeroUsize::MIN, 1, |batches| {
            batches.map_collect_vec(
                |ranges| ranges,
                |_| self.checks.collect(signatures, execute),
            )
        });
        for run in runs {
            for (i, out) in run? {
                self.ordered[i] = Some(out);
            }
        }
        Some(self)
    }

    // A miss invalidates every result. Keep only the key set, including
    // undeclared reads that succeeded in the decoded parent.
    pub(super) fn into_reads(self) -> Preload {
        let mut keys = Preload::default();
        keys.accounts.extend(self.changes.accounts.keys());
        keys.storage.extend(self.changes.storage.keys());
        keys
    }

    pub(super) fn finish(self) -> (Vec<ParallelTxOutcome>, Changes, verification::Verification) {
        let outcomes = self
            .ordered
            .into_iter()
            .map(|out| out.expect("every transaction has an execution result"))
            .collect();
        (outcomes, self.changes, self.checks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GenesisAccount,
        parallel::{Prepared, block::execute_groups, execute_sequential},
        wallet::{payment, wallet},
    };
    use alloy_consensus::{TxEip1559, transaction::Recovered};
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::{Bytes, TxKind};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_evm_rules::{
        ACCOUNT_MANAGER_ADDRESS, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, EIP2935_HISTORY_BYTECODE, FeePolicy, NATIVE_AA, StakingPolicy as _,
        StaticCommitteePolicy, aa::wots::wallet::Wallet,
    };
    use commonware_glue::stateful::ExecutionError;
    use commonware_parallel::Sequential;
    use commonware_utils::ordered::Set;
    use evm2::ethereum::TxEnvelope;
    use std::{collections::BTreeMap, sync::Arc};

    #[test]
    fn a_shared_slot_orders_only_its_successors() {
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
                verified: None,
                tx: Arc::new(Recovered::new_unchecked(
                    CwTxEnvelope::from(TxEnvelope::Eip1559(tx)),
                    Address::repeat_byte(trader),
                )),
            }
        };

        // Transactions 0 and 1 can run together. Only their joint successor
        // waits. Transaction 2 touches the same contract but another slot.
        let mut txs = [order(1, 1), order(2, 2), order(3, 3), order(1, 2)];
        let mut queue = Schedule::new(&txs);
        assert_eq!(queue.claim(None), Some(0));
        assert_eq!(queue.claim(None), Some(1));
        assert_eq!(queue.claim(Some(0)), Some(2));
        assert_eq!(queue.claim(None), None);
        assert_eq!(queue.claim(Some(1)), Some(3));

        // Two hints for the same edge must release the successor exactly once.
        txs[3] = order(1, 1);
        let mut queue = Schedule::new(&txs);
        assert_eq!(queue.claim(None), Some(0));
        assert_eq!(queue.claim(Some(0)), Some(1));
        assert_eq!(queue.claim(None), Some(2));
        assert_eq!(queue.claim(None), Some(3));
        assert_eq!(queue.claim(None), None);

        // The overlapping sender and slot form one edge from 1 to 2.
        let txs = [order(1, 1), order(2, 1), order(2, 1), order(1, 2)];
        let mut queue = Schedule::new(&txs);
        assert_eq!(queue.children.len(), 3);
        assert_eq!(queue.claim(None), Some(0));
        assert_eq!(queue.claim(None), None);
        assert_eq!(queue.claim(Some(0)), Some(1));
        assert_eq!(queue.claim(None), Some(3));
        assert_eq!(queue.claim(Some(1)), Some(2));
        assert_eq!(queue.claim(None), None);
    }

    #[test]
    fn speculation_rejects_reversed_reads_and_writes() {
        let table = Table::<u64, u64>::new(2);

        // A repeated parent read can reuse a value without exporting a write.
        assert_eq!(table.read(6, 1, || Some(9)).unwrap(), Some(9));
        assert_eq!(
            table.read(6, 2, || panic!("already read")).unwrap(),
            Some(9)
        );

        // A later read has already returned the parent value.
        assert_eq!(table.read(7, 2, || None).unwrap(), None);
        assert!(table.write(7, 1, 41).is_none());

        // An earlier read or write cannot observe a later write.
        table.write(8, 2, 42).unwrap();
        assert!(table.read(8, 1, || None).is_err());
        assert!(table.write(8, 1, 41).is_none());

        // Reading the same version out of order is harmless.
        assert_eq!(table.read(8, 4, || None).unwrap(), Some(42));
        assert_eq!(table.read(8, 3, || None).unwrap(), Some(42));
        table.write(8, 4, 43).unwrap();
        assert_eq!(table.read(8, 5, || None).unwrap(), Some(43));
        assert_eq!(table.writes().collect::<Vec<_>>(), vec![(8, 43)]);
    }

    #[test]
    fn independent_calls_match_ordered_execution_and_conflicts_retry() {
        // Nonempty calldata stores one. Empty calldata reads slots one and
        // zero, then succeeds only when slot zero is unset.
        let [a, b, reader, observer, writer] = [10, 11, 12, 13, 14].map(wallet);
        let contract = Address::repeat_byte(12);
        let mut alloc = BTreeMap::new();
        for signer in [&a, &b, &reader, &observer, &writer] {
            alloc.insert(
                signer.address(),
                GenesisAccount {
                    balance: U256::from(10u128.pow(20)),
                    ..Default::default()
                },
            );
        }
        for (addr, code) in [
            (ACCOUNT_MANAGER_ADDRESS, Bytes::new()),
            (EIP2935_HISTORY_ADDRESS, EIP2935_HISTORY_BYTECODE),
            (
                contract,
                Bytes::from_static(&[
                    0x36, 0x15, 0x60, 0x0a, 0x57, 0x60, 0x01, 0x5f, 0x55, 0x00, 0x5b, 0x60, 0x01,
                    0x54, 0x50, 0x5f, 0x54, 0x15, 0x60, 0x18, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00,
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
        assert!(!parent.storage.contains_key(&(contract, U256::ZERO)));
        parent.insert_account(Address::ZERO, None);
        let db = Arc::new(parent);
        let signer = ed25519::PrivateKey::from_seed(19).public_key();
        let staking = StaticCommitteePolicy::new(Set::try_from(vec![signer]).unwrap());

        // Each opening has its own one-time key. Reuse only the signed bytes across replays.
        let call = |signer: &Wallet, nonce, target, write| {
            let tx = TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                nonce,
                to: TxKind::Call(Address::repeat_byte(target)),
                input: if write {
                    Bytes::from_static(&[1])
                } else {
                    Bytes::new()
                },
                gas_limit: 500_000,
                max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + 1,
                max_priority_fee_per_gas: 1,
                ..Default::default()
            };
            (payment(signer, tx).encode_2718(), signer.address())
        };
        let decode = |raw: &Bytes, sender| {
            let (tx, owner) = NATIVE_AA.decode_custom(raw, DEFAULT_CHAIN_ID).unwrap();
            assert_eq!(sender, owner);
            Ok(Recovered::new_unchecked(tx, owner))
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
        let inputs = |txs: &[(Bytes, Address)]| {
            txs.iter()
                .map(|(raw, sender)| {
                    Ok::<_, ExecutionError>(InputTx {
                        raw: raw.clone(),
                        hint: None,
                        verified: None,
                        tx: Arc::new(decode(raw, *sender)?),
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let parallel = |parent: &Arc<PreloadedDb>, txs: &[(Bytes, Address)]| {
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
                inputs(txs),
            )
        };
        let proposal = |txs: &[(Bytes, Address)]| parallel(&db, txs);

        // The contract hits slot one and misses slot zero. Staging
        // starts with a fresh snapshot and needs both keys.
        let env = BlockEnv::<CwEvmTypes> {
            number: U256::ONE,
            timestamp: U256::ONE,
            gas_limit: U256::from(DEFAULT_BLOCK_GAS_LIMIT),
            basefee: U256::from(DEFAULT_BASE_FEE),
            ..Default::default()
        };
        let mut cold = db.clone_isolated();
        cold.complete = false;
        cold.cleared_storage.insert(ACCOUNT_MANAGER_ADDRESS);
        cold.insert_storage(contract, U256::ONE, U256::ZERO);
        let mut cold = Arc::new(cold);
        let read = [call(&reader, 0, 12, false)];
        let Err(keys) = Prepared::run(
            DEFAULT_CHAIN_ID,
            &staking,
            &Sequential,
            &Sequential,
            &cold,
            env,
            &inputs(&read),
        ) else {
            panic!("missing storage accepted as zero");
        };
        assert!(keys.storage.contains(&(contract, U256::ZERO)));
        assert!(keys.storage.contains(&(contract, U256::ONE)));
        assert!(keys.accounts.contains(&contract));

        // Missing reads remain distinct from a contract revert.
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
            call(&a, 0, 12, true),
            call(&b, 0, 13, false),
            call(&a, 1, 12, false),
        ];
        let serial = ordered(&txs);
        let concurrent = proposal(&txs).unwrap();
        assert!(!serial.receipts[2].status);
        assert_eq!(serial.receipts, concurrent.receipts);
        assert_eq!(serial.diff, concurrent.diff);
        assert_eq!(serial.committed_nonces, concurrent.committed_nonces);

        // Run the first two transactions in either physical order. A
        // separate call for the third preserves the sender's nonce order.
        let across_batches = |txs: &[(Bytes, Address)], first_a: bool| {
            let inputs = inputs(txs);
            let batches = if first_a { [0, 1, 2] } else { [1, 0, 2] };
            batches
                .into_iter()
                .try_fold(Execution::new(txs.len()), |partial, i| {
                    partial.run(
                        DEFAULT_CHAIN_ID,
                        env,
                        &Sequential,
                        &Sequential,
                        &db,
                        &staking.precompiles(),
                        &inputs,
                        i..i + 1,
                    )
                })
        };
        for first_a in [true, false] {
            let (results, _, checks) = across_batches(&txs, first_a).unwrap().finish();
            futures::executor::block_on(checks.finish()).unwrap();
            assert_eq!(
                results.iter().map(|out| out.status).collect::<Vec<_>>(),
                [true, true, false]
            );
        }

        // Undeclared reads and writes are safe only when they actually
        // observe block order. B's read now reverts on the newly written slot.
        for (signer, writes) in [(&observer, false), (&writer, true)] {
            txs[1] = call(signer, 0, 12, writes);
            let serial = ordered(&txs);
            assert_eq!(serial.receipts[1].status, writes);
            let (outcomes, _, checks) = across_batches(&txs, true).unwrap().finish();
            futures::executor::block_on(checks.finish()).unwrap();
            assert_eq!(outcomes[1].status, writes);
            assert!(across_batches(&txs, false).is_none());
            let concurrent = proposal(&txs).unwrap();
            assert_eq!(concurrent.receipts, serial.receipts);
            assert_eq!(concurrent.diff, serial.diff);
        }
    }
}
