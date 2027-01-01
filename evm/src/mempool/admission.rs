//! Check raw transactions with the same handlers that prepare them for execution.
//! Validation discards all writes, including those made by governance calls.

use super::{
    Branch, EIP7825_MAX_TX_GAS_LIMIT, Mempool, MempoolError, PoolTx, Position, Rules, registration,
};
use crate::{
    Fork, Forks,
    node::NodeHandle,
    state::{EvmDatabases, PreloadedDb, preload::Preload},
    types::MAX_TX_BYTES,
};
use ahash::AHashSet;
use alloy_consensus::{Header, Transaction as _, transaction::Recovered};
use alloy_eips::eip2718::Typed2718 as _;
use alloy_primitives::{Address, B256, Bytes, U256, U512};
use commonware_consensus::types::{Epocher as _, Height};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_keccak::Keccak256;
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, CwTxEnvelope, Extension,
    aa::verification::{Check, VerifiedByRelay},
    build_evm, eip1559_next_base_fee,
    evm::{BASE_GAS, DATA_FLOOR_PER_BYTE},
};
use commonware_glue::stateful::{ExecutionError, db::DatabaseSet as _};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use evm2::{
    Evm,
    bytecode::Bytecode,
    env::BlockEnv,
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
    relay: Option<(B256, VerifiedByRelay)>,
}

impl Decoded {
    fn queue(&self) -> super::QueueKey {
        (self.recovered.signer(), self.recovered.inner().nonce_key())
    }
}

type Entry = Result<Decoded, MempoolError>;
type Checked = Result<(PoolTx, Position), MempoolError>;

enum Group<'a> {
    Independent(&'a [Entry]),
    Chain(&'a [Entry]),
}

enum Prepared<'a> {
    Independent(Vec<Checked>),
    Chain(&'a [Entry], Option<Vec<(PoolTx, Position)>>),
}

// Keep one signing overlay per sender. A sender that returns later may
// depend on an earlier admission, so use the ordinary queue order instead.
//
//   input    A0 A1 B0 C0 D0 D1 D2
//   groups  [A0 A1][B0 C0][D0 D1 D2]
fn groups(entries: &[Entry]) -> Option<Vec<Group<'_>>> {
    let mut seen = AHashSet::new();
    let mut groups = Vec::new();
    let mut start = 0;
    let mut end = 0;
    for run in entries.chunk_by(
        |a, b| matches!((a, b), (Ok(a), Ok(b)) if a.recovered.signer() == b.recovered.signer()),
    ) {
        if let Ok(first) = &run[0]
            && !seen.insert(first.recovered.signer())
        {
            return None;
        }
        if run.len() > 1 {
            groups.extend(entries[start..end].chunks(16).map(Group::Independent));
            groups.push(Group::Chain(run));
            start = end + run.len();
        }
        end += run.len();
    }
    groups.extend(entries[start..].chunks(16).map(Group::Independent));
    Some(groups)
}

fn custom_type(raw: &[u8]) -> bool {
    raw.first()
        .copied()
        .is_some_and(commonware_evm_rules::tx::custom_type)
}

fn block(
    rules: Fork,
    timestamp: u64,
    base_fee: u64,
    height: u64,
    epoch: u64,
) -> BlockEnv<CwEvmTypes> {
    BlockEnv::<CwEvmTypes> {
        number: U256::from(height),
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(rules.block_gas_limit),
        basefee: U256::from(rules.base_fee.resolve(base_fee)),
        ext: rules.environment(epoch),
        ..Default::default()
    }
}

#[derive(Clone, Copy)]
struct Admission {
    fork: B256,
    block: BlockEnv<CwEvmTypes>,
}

// Resolve the child of the exact parent that supplies the admission state.
fn child_rules(
    forks: &Forks,
    applied_height: u64,
    branch: &Branch,
    fork: B256,
) -> Result<(u64, u64, Fork), MempoolError> {
    let depth = match branch {
        Branch::Applied | Branch::Retained => 0,
        Branch::Pending { path, .. } => path.len() as u64,
    };
    let height = applied_height
        .checked_add(depth)
        .and_then(|h| h.checked_add(1))
        .ok_or(MempoolError::StateAuthenticationRequired)?;
    let epoch = forks
        .containing(Height::new(height))
        .ok_or(MempoolError::StateAuthenticationRequired)?
        .epoch()
        .get();
    let rules = forks
        .resolve(epoch, fork)
        .map_err(|err| MempoolError::MissingRules(err.to_string()))?;
    Ok((height, epoch, rules))
}

impl<E: Context + Spawner, S: Strategy> NodeHandle<E, S> {
    /// Authenticate and queue one transaction on the latest executed branch.
    /// The proposer checks it again against the parent chosen by consensus.
    pub async fn submit_raw_tx(&self, raw: Bytes) -> Result<B256, MempoolError> {
        self.admit(vec![(raw, None)], &Sequential)
            .await
            .pop()
            .expect("one transaction")
    }

    /// Authenticate a batch against one executed parent and return results in input order.
    pub async fn submit_batch(
        &self,
        raws: Vec<Bytes>,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        self.admit(raws.into_iter().map(|raw| (raw, None)).collect(), strategy)
            .await
    }

    /// Submit verdicts received over an authenticated relay channel.
    ///
    /// A validator always decodes the signed bytes and checks live account state.
    /// It verifies signatures locally when the transaction or signing keys differ
    /// from the relay's verdict. No relay verdict carries over to block execution.
    pub async fn submit_relayed_batch(
        &self,
        entries: Vec<(Bytes, VerifiedByRelay)>,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        self.admit(
            entries
                .into_iter()
                .map(|(raw, proof)| (raw, Some(proof)))
                .collect(),
            strategy,
        )
        .await
    }

    pub(crate) async fn admit(
        &self,
        entries: Vec<(Bytes, Option<VerifiedByRelay>)>,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let pool = self.mempool().inner;
        let count = entries.len();
        let unavailable = || vec![Err(MempoolError::StateAuthenticationRequired); count];
        let Rules::Scheduled(forks) = &pool.rules else {
            return unavailable();
        };

        // Resolve the revision before decoding a supported type. Reject
        // unsupported envelopes even when the state is unavailable.
        let custom = if entries.iter().any(|(raw, _)| custom_type(raw)) {
            let guard = self.finalized_height.view.read().await;
            let Some(head) = guard.as_ref() else {
                return unavailable();
            };
            let (branch, fork) = self.finalized_height.pending(head, &[]).map_or(
                (Branch::Applied, head.next_fork),
                |(_, _, _, branch, id)| (branch, id),
            );
            let rules = match child_rules(forks, head.height, &branch, fork) {
                Ok((_, _, rules)) => rules,
                Err(err) => return vec![Err(err); count],
            };
            Some((fork, rules.extension))
        } else {
            None
        };

        let decoder = pool.clone();
        let genesis = self.state().genesis_hash();
        let (entries, reads) = strategy
            .spawn(count, move |strategy| {
                let entries = decoder.decode_batch(
                    entries.len(),
                    |i| (&entries[i].0, entries[i].1.map(|proof| (genesis, proof))),
                    custom.and_then(|(_, ext)| ext),
                    &strategy,
                );
                let mut reads = Preload::default();
                for entry in entries.iter().flatten() {
                    let hint = decoder.key_hint(&entry.recovered);
                    if reads.custom(&entry.recovered, hint) {
                        continue;
                    }
                    let owner = entry.recovered.signer();
                    let native = entry.recovered.inner().as_aa_native();
                    reads.authorize(owner, native, hint);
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
        let guard = self.finalized_height.view.read().await;
        let Some(head) = guard.as_ref() else {
            return unavailable();
        };
        let Some(readers) = self.state().readers() else {
            return unavailable();
        };

        // Fork one executed tip for every authorization read in the batch.
        // The parent supplies the timestamp, next fee and consumed reservations.
        let (tip, timestamp, base_fee, branch, fork) =
            match self.finalized_height.pending(head, &reads.accounts) {
                Some((tip, timestamp, base_fee, branch, id)) => {
                    (Some(tip), timestamp, base_fee, branch, id)
                }
                None => (
                    None,
                    head.timestamp,
                    head.base_fee,
                    Branch::Applied,
                    head.next_fork,
                ),
            };
        let (height, epoch, rules) = match child_rules(forks, head.height, &branch, fork) {
            Ok(rules) => rules,
            Err(err) => return vec![Err(err); count],
        };
        if custom.is_some_and(|(id, _)| id != fork) {
            return vec![Err(MempoolError::ForkChanged); count];
        }
        let state = match (tip, &head.genesis) {
            (None, Some(genesis)) => Arc::clone(genesis),
            (tip, _) => {
                let batches = if let Some(tip) = tip {
                    EvmDatabases::<E, S>::fork_batches(&tip)
                } else {
                    let Ok(batches) = EvmDatabases::<E, S>::new_batches(&readers).await else {
                        return unavailable();
                    };
                    batches
                };
                match reads.load::<E, S>(batches, &Sequential).await {
                    Ok(db) => Arc::new(db),
                    Err(ExecutionError::Closed) => return unavailable(),
                    Err(err) => panic!("loading admission state failed: {err:?}"),
                }
            }
        };
        let admission = Admission {
            fork,
            block: block(rules, timestamp, base_fee, height, epoch),
        };
        drop(guard);

        // No signature verification or external publication holds up apply.
        strategy
            .spawn(count, move |strategy| {
                pool.admit(&entries, &state, admission, &branch, &strategy)
            })
            .await
    }
}

impl Mempool {
    /// Validates a signed transaction against a standalone pool's snapshot.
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
        let Rules::Static(rules) = self.rules else {
            return vec![Err(MempoolError::NodeAdmissionRequired); raws.len()];
        };
        self.admit_snapshot(
            raws,
            state,
            Admission {
                fork: rules.id(),
                block: block(rules, timestamp, self.base_fee(), 0, 0),
            },
            &Branch::Applied,
            strategy,
        )
    }

    /// Validates a signed transaction using a retained committed snapshot.
    /// See [`Self::submit_batch_with_db_at`] for the snapshot contract.
    pub fn submit_raw_tx_with_db_at(
        &self,
        raw: Bytes,
        state: &PreloadedDb,
        parent: &Header,
        next_fork: B256,
    ) -> Result<B256, MempoolError> {
        self.submit_batch_with_db_at(&[raw], state, parent, next_fork, &Sequential)
            .pop()
            .expect("one transaction")
    }

    /// Validates a batch using state from a trusted committed block.
    /// Supply the parent header and the child revision from the same
    /// finalized block as the state. Submit validator votes through the node.
    pub fn submit_batch_with_db_at(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        parent: &Header,
        next_fork: B256,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let selected = match &self.rules {
            Rules::Scheduled(forks) => {
                child_rules(forks, parent.number, &Branch::Retained, next_fork)
            }
            Rules::Static(rules) => parent
                .number
                .checked_add(1)
                .filter(|_| rules.id() == next_fork)
                .and_then(|height| {
                    height
                        .checked_div(rules.blocks_per_epoch)
                        .map(|epoch| (height, epoch, *rules))
                })
                .ok_or_else(|| MempoolError::MissingRules(next_fork.to_string())),
        };
        let (height, epoch, rules) = match selected {
            Ok(selected) => selected,
            Err(error) => return vec![Err(error); raws.len()],
        };
        let fee = eip1559_next_base_fee(parent, 0);
        self.admit_snapshot(
            raws,
            state,
            Admission {
                fork: next_fork,
                block: block(rules, parent.timestamp, fee, height, epoch),
            },
            &Branch::Retained,
            strategy,
        )
    }

    fn admit_snapshot(
        &self,
        raws: &[Bytes],
        state: &PreloadedDb,
        admission: Admission,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let entries = self.decode_batch(
            raws.len(),
            |i| (&raws[i], None),
            admission.block.ext.extension,
            strategy,
        );
        self.admit(&entries, state, admission, branch, strategy)
    }

    fn admit(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        admission: Admission,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        let Some(groups) = groups(entries) else {
            return self.admit_individually(entries, state, admission, branch, strategy);
        };

        // Workers may project signing keys but never change a live queue.
        let checked = strategy.map_collect_vec(groups, |group| match group {
            Group::Independent(chunk) => {
                Prepared::Independent(self.check_independent(chunk, state, admission, branch))
            }
            Group::Chain(run) => Prepared::Chain(
                run,
                self.check_chain(run, state, admission, branch, strategy),
            ),
        });

        // Earlier bids can evict a later run's predecessor. Recheck each
        // prefix under its sender lock before reserving any capacity.
        let mut results = Vec::with_capacity(entries.len());
        for group in checked {
            match group {
                Prepared::Independent(entries) => {
                    results.extend(entries.into_iter().map(|result| {
                        let (tx, position) = result?;
                        self.insert(tx, Some(position), branch)
                    }))
                }
                Prepared::Chain(run, chain) => {
                    if let Some(hashes) = chain.and_then(|chain| self.insert_chain(chain, branch)) {
                        results.extend(hashes);
                    } else {
                        results.extend(
                            self.admit_individually(run, state, admission, branch, strategy),
                        );
                    }
                }
            }
        }
        results
    }

    fn admit_individually(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        admission: Admission,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Vec<Result<B256, MempoolError>> {
        // Split before a later use of the same nonce queue. Independent wallets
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
                        .map(Decoded::queue)
                        .is_some_and(|key| !seen.insert(key))
                })
                .unwrap_or(remaining.len());
            let (group, rest) = remaining.split_at(end);
            remaining = rest;

            // Workers share one parent and reuse their EVM read caches.
            let checked = strategy.map_collect_vec(group.chunks(16), |chunk| {
                self.check_independent(chunk, state, admission, branch)
            });

            // Publish in input order so a rejected bid never supplies a key.
            results.extend(checked.into_iter().flatten().map(|result| {
                let (tx, position) = result?;
                self.insert(tx, Some(position), branch)
            }));
        }
        results
    }

    fn check_independent(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        admission: Admission,
        branch: &Branch,
    ) -> Vec<Checked> {
        self.check_batch(
            state,
            admission,
            entries.iter().map(|entry| {
                let entry = entry.as_ref().map_err(Clone::clone)?;
                Ok((
                    entry,
                    self.plan(entry, &Snapshot(state), admission.fork, branch)?,
                ))
            }),
            None::<&Sequential>,
        )
    }

    // Each verdict covers exactly the checks appended by that request.
    fn check_batch<'a>(
        &self,
        state: &PreloadedDb,
        admission: Admission,
        entries: impl Iterator<Item = Result<(&'a Decoded, Position), MempoolError>>,
        chain: Option<&impl Strategy>,
    ) -> Vec<Checked> {
        let mut evm = build_evm(
            self.chain_id,
            admission.block,
            DbRef::new(Snapshot(state)),
            self.precompiles.iter().cloned(),
        );
        let mut witnesses = Vec::with_capacity(entries.size_hint().0);
        let txs = entries
            .map(|entry| {
                let (entry, mut position) = entry?;
                let start = witnesses.len();
                let result = self.prepare(entry, &mut position, state, &mut evm);

                // A contiguous batch owns this overlay until all its witnesses
                // pass. Independent requests share only the parent read cache.
                if chain.is_none() && !position.prefix.is_empty() {
                    evm.set_database(DbRef::new(Snapshot(state)));
                }
                let (tx, checks) = result?;
                if chain.is_some() {
                    for key in &position.keys {
                        evm.state_mut().overlay_db_mut().insert_account_storage(
                            &key.address,
                            &key.slot,
                            &key.after,
                        );
                    }
                }
                // Only the exact keys read by the handler can match the relay.
                // Omitted checks leave no reusable evidence for the proposer.
                let delegated = entry.relay.is_some_and(|(genesis, proof)| {
                    Check::relay_binding(genesis, entry.hash, &checks) == Some(proof.0)
                });
                if !delegated {
                    witnesses.extend(checks);
                }
                Ok((tx, position, start..witnesses.len()))
            })
            .collect::<Vec<Result<_, MempoolError>>>();

        // Preparation follows nonce order. Signature checks can still run in parallel.
        let mut verified = if let Some(strategy) = chain.filter(|_| witnesses.len() > 16) {
            let mut checks = witnesses.into_iter();
            let groups = std::iter::from_fn(|| {
                let batch: Vec<_> = checks.by_ref().take(16).collect();
                (!batch.is_empty()).then_some(batch)
            })
            .collect::<Vec<_>>();
            strategy
                .map_collect_vec(groups.into_iter(), Check::authenticate)
                .into_iter()
                .flatten()
                .collect()
        } else {
            Check::authenticate(witnesses)
        };
        txs.into_iter()
            .map(|request| {
                let (tx, mut position, checks) = request?;
                if !checks.is_empty() {
                    let proofs = verified[checks]
                        .iter_mut()
                        .map(Option::take)
                        .collect::<Option<Arc<[_]>>>()
                        .ok_or_else(|| {
                            MempoolError::InvalidSignature("invalid account signature".into())
                        })?;
                    position.verified = Some(proofs);
                }
                Ok((tx, position))
            })
            .collect()
    }

    fn check_chain(
        &self,
        entries: &[Entry],
        state: &PreloadedDb,
        admission: Admission,
        branch: &Branch,
        strategy: &impl Strategy,
    ) -> Option<Vec<(PoolTx, Position)>> {
        if entries.len() < 2 || entries.len() > self.config.max_txs_per_sender {
            return None;
        }
        let first = entries[0].as_ref().ok()?;
        let key = first.queue();
        let tx = first.recovered.inner();

        // One prefix, counter and spending limit cover this contiguous run.
        let end = tx.nonce().checked_add(entries.len() as u64)?;
        for (i, entry) in entries.iter().enumerate() {
            let entry = entry.as_ref().ok()?;
            if entry.queue() != key
                || registration(entry.recovered.inner())
                || entry.recovered.inner().nonce_slot() != tx.nonce_slot()
                || entry.recovered.nonce() != tx.nonce() + i as u64
            {
                return None;
            }
        }
        let mut root = self
            .plan(first, &Snapshot(state), admission.fork, branch)
            .ok()?;
        if end - root.floor > self.config.max_txs_per_sender as u64 {
            return None;
        }
        let mut prefix = std::mem::take(&mut root.prefix);
        let checked = self
            .check_batch(
                state,
                admission,
                entries.iter().map(|entry| {
                    let entry = entry.as_ref().map_err(Clone::clone)?;
                    Ok((
                        entry,
                        Position {
                            fork: admission.fork,
                            recovered: Arc::clone(&entry.recovered),
                            floor: root.floor,
                            balance: root.balance,
                            allowance: root.allowance,
                            prefix: std::mem::take(&mut prefix),
                            keys: Vec::new(),
                            verified: None,
                        },
                    ))
                }),
                Some(strategy),
            )
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .ok()?;

        // A custom handler without deferred witnesses uses individual admission.
        // Only native wallet entries can carry a relay verdict.
        for ((_, position), entry) in checked.iter().zip(entries) {
            if position.verified.is_none() && entry.as_ref().ok()?.relay.is_none() {
                return None;
            }
        }
        Some(checked)
    }

    // A failure leaves the queue untouched. The caller can then admit
    // valid entries individually against their actual predecessors.
    fn insert_chain(
        &self,
        checked: Vec<(PoolTx, Position)>,
        branch: &Branch,
    ) -> Option<Vec<Result<B256, MempoolError>>> {
        let (head, position) = &checked[0];
        let key = (head.sender, head.nonce_key);
        let size = checked
            .iter()
            .try_fold(0usize, |sum, (tx, _)| sum.checked_add(tx.raw.len()))?;
        let cost: U512 = checked.iter().map(|(tx, _)| tx.max_cost()).sum();

        // Recheck the live predecessor and reserve the combined maximum
        // cost once. Retirement, replacement and eviction use individual bids.
        let mut shard = self.shards[Self::shard_index(key.0)].lock();
        if let Some(queue) = shard.by_sender.get(&key)
            && ((matches!(branch, Branch::Applied) && head.nonce == position.floor)
                || queue.entries.len() > self.config.max_txs_per_sender - checked.len()
                || queue
                    .entries
                    .last_key_value()
                    .is_some_and(|(&n, _)| n >= head.nonce))
        {
            return None;
        }
        self.replacement(&shard, head, Some(position), branch, cost)
            .ok()?;
        if checked
            .iter()
            .any(|(tx, _)| shard.by_hash.contains_key(&tx.hash))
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
        entry: impl Fn(usize) -> (&'a Bytes, Option<(B256, VerifiedByRelay)>) + Sync,
        extension: Option<Extension>,
        strategy: &impl Strategy,
    ) -> Vec<Entry> {
        // Limit hashing as well as decoding. An oversized input gets its own
        // error and never occupies a digest in the batch.
        let limit = self.config.max_bytes.min(MAX_TX_BYTES);
        let inputs = (0..count).map(entry).collect::<Vec<_>>();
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
            let (tx, sender) = decode(raw, self.chain_id, extension)?;
            let relay = approval.filter(|_| {
                extension == Some(commonware_evm_rules::NATIVE_AA)
                    && tx.as_aa_native().is_some()
                    && !registration(&tx)
            });
            let gas = tx.gas_limit();
            let cap = if registration(&tx) {
                EIP7825_MAX_TX_GAS_LIMIT
            } else {
                self.config.max_tx_gas_limit.min(EIP7825_MAX_TX_GAS_LIMIT)
            };
            if gas < BASE_GAS || gas > cap {
                return Err(MempoolError::InvalidGasLimit(gas));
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
                relay,
            })
        })
    }

    fn plan(
        &self,
        entry: &Decoded,
        snapshot: &Snapshot<'_>,
        fork: B256,
        branch: &Branch,
    ) -> Result<Position, MempoolError> {
        let sender = entry.recovered.signer();
        let tx = entry.recovered.inner();

        // The registry checks the epoch tag before the signature. It replaces
        // both the wallet nonce and the balance reservation for this call.
        if registration(tx) {
            if matches!(self.rules, Rules::Static(_)) || matches!(branch, Branch::Retained) {
                return Err(MempoolError::NodeAdmissionRequired);
            }
            return Ok(Position {
                fork,
                recovered: Arc::clone(&entry.recovered),
                floor: tx.nonce(),
                balance: U256::ZERO,
                allowance: U256::ZERO,
                keys: Vec::new(),
                prefix: Vec::new(),
                verified: None,
            });
        }
        let account = snapshot.get_account(&sender)?.unwrap_or_default();
        let (floor, allowance) = if let Some(slot) = tx.nonce_slot() {
            let floor = u64::try_from(snapshot.get_storage(&slot.address, &slot.nonce)?)
                .map_err(|_| MempoolError::InvalidNonce)?;
            let allowance = match slot.allowance {
                Some(key) => snapshot.get_storage(&slot.address, &key)?,
                None => U256::MAX,
            };
            (floor, allowance)
        } else {
            (account.nonce, U256::MAX)
        };
        if tx.nonce() < floor || tx.nonce() - floor >= self.config.max_txs_per_sender as u64 {
            return Err(MempoolError::InvalidNonce);
        }

        Ok(Position {
            fork,
            recovered: Arc::clone(&entry.recovered),
            floor,
            balance: account.balance,
            allowance,
            prefix: self.prefix(&entry.recovered, floor, fork)?,
            keys: Vec::new(),
            verified: None,
        })
    }

    fn prepare(
        &self,
        entry: &Decoded,
        position: &mut Position,
        state: &PreloadedDb,
        evm: &mut Evm<'_, CwEvmTypes>,
    ) -> Result<(PoolTx, Vec<Check>), MempoolError> {
        let recovered = &entry.recovered;
        let sender = recovered.signer();
        let tx = recovered.inner();
        let gas = tx.gas_limit();
        let budget = evm.block().gas_limit.to::<u64>();
        if gas > budget || entry.raw.len() as u64 > budget / DATA_FLOOR_PER_BYTE {
            return Err(MempoolError::InvalidGasLimit(gas));
        }
        if !registration(tx) && U256::from(tx.max_fee_per_gas()) < evm.block().basefee {
            return Err(MempoolError::InvalidTransaction(
                "max fee below the block base fee".into(),
            ));
        }
        let nonce = tx.nonce();
        let counter = tx.nonce_slot();
        // Rebuild the signing state from this parent's nonce onward. The
        // snapshot may omit unrelated signers. A required read of an absent
        // word still fails in the handler, never falling back to a queued value.
        for prior in &position.prefix {
            for key in &prior.keys {
                if state.loaded_storage(&key.address, &key.slot).is_none() {
                    continue;
                }
                let live = evm
                    .state_mut()
                    .read_committed_storage(&key.address, &key.slot)
                    .map_err(HandlerError::from)?;
                if key.before != live {
                    return Err(MempoolError::InvalidNonce);
                }
                evm.state_mut().overlay_db_mut().insert_account_storage(
                    &key.address,
                    &key.slot,
                    &key.after,
                );
            }
        }

        // The handler discards the proposed nonce and its own preparation.
        if nonce > position.floor {
            if let Some(slot) = counter {
                evm.state_mut()
                    .storage_slot(&slot.address, slot.nonce)
                    .map_err(HandlerError::from)?
                    .set(U256::from(nonce));
            } else {
                evm.state_mut()
                    .account(&sender)
                    .map_err(HandlerError::from)?
                    .set_nonce(nonce);
            }
        }
        let checks = Check::prepare(evm, recovered)?;

        // The proposer treats the key ID as a read hint and reloads it from its parent.
        let (keys, authorization_hint) = evm.ext_mut().take_signing_keys();
        position.keys = keys;
        Ok((
            PoolTx {
                raw: entry.raw.clone(),
                hash: entry.hash,
                sender,
                nonce_key: counter.map_or(0, |slot| slot.index.get()),
                nonce,
                value: tx.value(),
                gas_limit: tx.gas_limit(),
                max_fee_per_gas: tx.max_fee_per_gas(),
                max_priority_fee_per_gas: tx.priority_fee_or_price(),
                tx_type: tx.ty(),
                authorization_hint,
            },
            checks,
        ))
    }
}

pub(crate) fn decode(
    raw: &[u8],
    expected: u64,
    extension: Option<Extension>,
) -> Result<(CwTxEnvelope, Address), MempoolError> {
    extension
        .ok_or_else(|| MempoolError::InvalidEncoding("transactions are disabled".into()))?
        .decode_custom(raw, expected)
        .map_err(MempoolError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BaseFee, BlockLimits, mempool::MempoolConfig, state::GenesisAccount};
    use alloy_primitives::{TxKind, keccak256};
    use commonware_cryptography::Secret;
    use commonware_evm_rules::{
        AaAuthMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, KeyType, NATIVE_AA, TxAaNative,
        aa::{
            verification::{RelayKey, RelayRequest},
            wots::wallet::Wallet,
        },
    };
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_utils::NZUsize;
    use std::{collections::BTreeMap, sync::Weak};

    fn wallets<const N: usize>(seeds: [u8; N]) -> ([Wallet; N], PreloadedDb) {
        let wallets = seeds.map(|seed| Wallet::native(&Secret::new([seed; 32]), DEFAULT_CHAIN_ID));
        let mut alloc = BTreeMap::new();
        alloc.insert(
            ACCOUNT_MANAGER_ADDRESS,
            GenesisAccount {
                nonce: 1,
                ..Default::default()
            },
        );
        for wallet in &wallets {
            alloc.insert(
                wallet.address(),
                GenesisAccount {
                    balance: U256::MAX,
                    ..Default::default()
                },
            );
        }
        (
            wallets,
            PreloadedDb::from_genesis_alloc(&alloc, Default::default()),
        )
    }

    fn payment(wallet: &Wallet, nonce: u64, tip: u128) -> Bytes {
        let call = TxAaNative {
            chain_id: DEFAULT_CHAIN_ID,
            sender: wallet.address(),
            auth_mode: AaAuthMode::Registered as u8,
            nonce_key: 0,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) + tip,
            gas_limit: 500_000,
            to: TxKind::Call(Address::repeat_byte(7)),
            value: U256::from(17),
            data: Bytes::new(),
            access_list: Default::default(),
            access_mode: 0,
            bootstrap_spec: Bytes::new(),
            signers: Vec::new(),
        };
        wallet
            .payment(call, 1, nonce, |_| true)
            .unwrap()
            .encode_2718()
    }

    #[test]
    fn relay_rejects_malformed_inputs_without_shifting_later_verdicts() {
        let ([wallet], _) = wallets([58]);
        let genesis = B256::repeat_byte(4);
        let opening = RelayRequest {
            raw: payment(&wallet, 0, 1),
            keys: vec![],
        };
        let registered = RelayRequest {
            raw: payment(&wallet, 1, 1),
            keys: vec![RelayKey {
                kind: KeyType::WotsC,
                public: wallet.public_key_at(1),
            }],
        };
        let verify = |chain, batch: &[RelayRequest]| {
            VerifiedByRelay::verify_batch(chain, genesis, batch, &Sequential)
        };
        let good = [opening.clone(), registered.clone()];
        let expected = verify(DEFAULT_CHAIN_ID, &good);
        assert!(expected.iter().all(Result::is_ok));
        assert!(
            verify(DEFAULT_CHAIN_ID + 1, &good)
                .iter()
                .all(Result::is_err)
        );

        // Place invalid inputs on both sides of a signature batch boundary.
        let mut batch = good.iter().cycle().take(20).cloned().collect::<Vec<_>>();
        batch[0].keys = registered.keys.clone();
        batch[1].keys[0].public = wallet.public_key_at(0);
        batch[2].raw = Bytes::new();
        batch[3].keys[0].kind = KeyType::FnDsa512Draft;
        batch[14].raw = [opening.raw.as_ref(), &[0]].concat().into();
        batch[15].keys[0].public = vec![0; MAX_TX_BYTES + 1].into();
        batch[16].raw = vec![0; MAX_TX_BYTES + 1].into();
        batch[17].keys[0].public = registered.keys[0].public.slice(1..);
        let verdicts = verify(DEFAULT_CHAIN_ID, &batch);
        assert_eq!(verdicts.len(), batch.len());
        for (index, result) in verdicts.iter().enumerate() {
            if matches!(index, 0..=3 | 14..=17) {
                assert!(result.is_err(), "malformed input {index}");
            } else {
                assert_eq!(result, &expected[index % 2]);
            }
        }
    }

    #[test]
    fn relayed_prefix_uses_live_keys_without_exporting_local_proofs() {
        let ([wallet], state) = wallets([59]);
        let genesis = B256::repeat_byte(4);
        let rules = Fork::default();
        let admission = Admission {
            fork: rules.id(),
            block: block(rules, 0, DEFAULT_BASE_FEE, 1, 0),
        };
        let pool = Mempool::new(MempoolConfig::default());

        // Each payment after the opening uses its predecessor's next key.
        let requests = (0..4)
            .map(|n| RelayRequest {
                raw: payment(&wallet, n, 1),
                keys: (n > 0)
                    .then(|| RelayKey {
                        kind: KeyType::WotsC,
                        public: wallet.public_key_at(n),
                    })
                    .into_iter()
                    .collect(),
            })
            .collect::<Vec<_>>();
        let proofs =
            VerifiedByRelay::verify_batch(DEFAULT_CHAIN_ID, genesis, &requests, &Sequential)
                .into_iter()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let decode = |extension| {
            pool.decode_batch(
                requests.len(),
                |i| {
                    let proof = match i {
                        1 => None,
                        2 => Some((B256::ZERO, proofs[i])),
                        _ => Some((genesis, proofs[i])),
                    };
                    (&requests[i].raw, proof)
                },
                Some(extension),
                &Sequential,
            )
        };

        // A host reusing the native decoder under its own revision stays local.
        let custom = Extension {
            id: B256::repeat_byte(6),
            ..NATIVE_AA
        };
        assert!(
            decode(custom)
                .iter()
                .all(|e| e.as_ref().unwrap().relay.is_none())
        );

        // Only the ordinary request and the mismatched genesis require local checks.
        let entries = decode(NATIVE_AA);
        let chain = pool
            .check_chain(&entries, &state, admission, &Branch::Applied, &Sequential)
            .unwrap();
        assert_eq!(
            chain
                .iter()
                .map(|(_, position)| position.verified.is_some())
                .collect::<Vec<_>>(),
            [false, true, true, false],
        );
        let result = pool.insert_chain(chain, &Branch::Applied).unwrap();
        assert_eq!(result.len(), requests.len());
        assert!(result.iter().all(Result::is_ok));
        assert_eq!(pool.pending_nonce(wallet.address(), 0), Some(4));
    }

    #[test]
    fn wallet_runs_match_ordered_admission_on_a_retained_parent() {
        let ([a, b, c, d], state) = wallets([51, 52, 53, 54]);
        let rules = Fork::default();
        let parent = Header {
            gas_limit: rules.block_gas_limit,
            gas_used: rules.block_gas_limit / 2,
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            ..Default::default()
        };
        let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let mut raws = [
            payment(&a, 0, 1),
            payment(&a, 1, 1),
            payment(&b, 0, 1),
            payment(&c, 0, 1),
            payment(&d, 0, 1),
            payment(&d, 1, 1),
        ];

        // Moving B between A's payments forces the ordinary queue order.
        for grouped in [true, false] {
            if !grouped {
                raws.swap(1, 2);
            }
            let pool = Mempool::new(MempoolConfig::default());
            let entries = pool.decode_batch(
                raws.len(),
                |i| (&raws[i], None),
                rules.extension,
                &Sequential,
            );
            if grouped {
                assert!(matches!(
                    groups(&entries).as_deref(),
                    Some([
                        Group::Chain([_, _]),
                        Group::Independent([_, _]),
                        Group::Chain([_, _])
                    ])
                ));
            } else {
                assert!(groups(&entries).is_none());
            }

            // Results and notifications must retain the caller's order.
            let mut pending = pool.subscribe_pending();
            let reference = Mempool::new(MempoolConfig::default());
            let expected = raws.each_ref().map(|raw| {
                reference.submit_raw_tx_with_db_at(raw.clone(), &state, &parent, rules.id())
            });
            assert_eq!(expected, raws.each_ref().map(|raw| Ok(keccak256(raw))));
            assert_eq!(
                pool.submit_batch_with_db_at(&raws, &state, &parent, rules.id(), &parallel),
                expected
            );
            for raw in &raws {
                assert_eq!(pending.try_recv(), Ok(keccak256(raw)));
            }
            assert!(pending.try_recv().is_err());
            assert_eq!(pool.status(), reference.status());
        }
    }

    #[test]
    fn a_rejected_run_cannot_evict_an_admitted_prefix() {
        let ([a, b, c], state) = wallets([55, 56, 57]);
        let config = MempoolConfig {
            max_txs: 3,
            ..Default::default()
        };

        // Only B's first payment fits. C outbids both wallets, but its
        // opening signature covers a different amount.
        let mut forged = TxAaNative::decode_2718(&payment(&c, 0, 2)).unwrap();
        forged.value += U256::ONE;
        let raws = [
            payment(&a, 0, 1),
            payment(&a, 1, 1),
            payment(&b, 0, 1),
            payment(&b, 1, 1),
            forged.encode_2718(),
            payment(&c, 1, 2),
        ];
        let reference = Mempool::new(config.clone());
        let expected = raws
            .each_ref()
            .map(|raw| reference.submit_raw_tx_with_db(raw.clone(), &state, 0));
        let pool = Mempool::new(config);
        let results = pool.submit_batch_with_db(&raws, &state, 0, &Sequential);
        assert_eq!(results, expected);
        assert!(results[..3].iter().all(Result::is_ok));
        assert_eq!(results[3], Err(MempoolError::Full));
        assert!(matches!(results[4], Err(MempoolError::InvalidSignature(_))));
        assert_eq!(results[5], Err(MempoolError::InvalidNonce));
        assert_eq!(pool.status(), reference.status());
        for raw in &raws[..3] {
            assert!(pool.get_tx(keccak256(raw)).is_some());
        }
    }

    #[test]
    fn a_prepared_run_requires_its_exact_live_predecessor() {
        let ([a], state) = wallets([58]);
        let rules = Fork::default();
        let admission = Admission {
            fork: rules.id(),
            block: block(rules, 0, DEFAULT_BASE_FEE, 1, 0),
        };
        let pool = Mempool::new(MempoolConfig::default());
        let head = pool
            .submit_raw_tx_with_db(payment(&a, 0, 1), &state, 0)
            .unwrap();
        let raws = [payment(&a, 1, 1), payment(&a, 2, 1)];
        let entries = pool.decode_batch(
            raws.len(),
            |i| (&raws[i], None),
            rules.extension,
            &Sequential,
        );
        let chain = pool
            .check_chain(&entries, &state, admission, &Branch::Applied, &Sequential)
            .unwrap();
        assert_eq!(pool.status().0, 1);

        // Restore the same bytes after eviction. The old reservation no
        // longer owns this prefix, even though every hash still matches.
        let opening = pool.get_tx(head).unwrap().raw.clone();
        pool.evict_hashes(&[head]);
        assert_eq!(pool.submit_raw_tx_with_db(opening, &state, 0), Ok(head));
        assert!(pool.insert_chain(chain, &Branch::Applied).is_none());
        assert_eq!(pool.status().0, 1);
        assert!(pool.get_tx(head).is_some());
        assert_eq!(
            pool.submit_batch_with_db(&raws, &state, 0, &Sequential),
            raws.each_ref().map(|raw| Ok(keccak256(raw)))
        );
    }

    #[test]
    fn admission_uses_the_fork_committed_by_the_selected_parent() {
        let genesis = Fork {
            blocks_per_epoch: 2,
            block_gas_limit: 100_000,
            ..Fork::default()
        };
        let upgraded = Fork {
            block_gas_limit: 50_000,
            base_fee: BaseFee::Eip1559 { minimum: 40 },
            state_gas_per_byte: 100,
            require_access_lists: true,
            ..genesis
        };
        let mut forks = Forks::new(genesis).unwrap();
        let id = forks.install(upgraded).unwrap();

        let (height, epoch, rules) =
            child_rules(&forks, 0, &Branch::Applied, genesis.id()).unwrap();
        assert_eq!((height, epoch, rules), (1, 0, genesis));

        let pending = Branch::Pending {
            covered: BTreeMap::new(),
            path: vec![Weak::new()],
        };
        let (height, epoch, rules) = child_rules(&forks, 0, &pending, id).unwrap();
        assert_eq!((height, epoch, rules), (2, 1, upgraded));
        let env = block(rules, 10, 38, height, epoch);
        assert_eq!(env.gas_limit, U256::from(50_000));
        assert_eq!(env.basefee, U256::from(40));
        assert_eq!(env.ext.state_gas_per_byte, 100);
        assert!(env.ext.require_access_lists);
        assert!(matches!(
            child_rules(&forks, 0, &pending, B256::ZERO),
            Err(MempoolError::MissingRules(_))
        ));
    }

    #[test]
    fn fixed_price_admission_uses_the_child_fork_after_a_full_parent() {
        // A signed cap of exactly 1 gwei covers only the fixed-price child.
        let ([wallet], db) = wallets([73]);
        let raw = payment(&wallet, 0, 0);
        let dynamic = Fork::default();
        let fixed = Fork {
            base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE),
            ..dynamic
        };
        let parent = Header {
            number: dynamic.blocks_per_epoch - 1,
            gas_limit: dynamic.block_gas_limit,
            gas_used: dynamic.block_gas_limit,
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            ..Default::default()
        };
        let mut forks = Forks::new(dynamic).unwrap();
        let id = forks.schedule(1, fixed).unwrap();
        let pool = Mempool::with_forks(
            MempoolConfig::default(),
            DEFAULT_CHAIN_ID,
            forks,
            Vec::new(),
        );
        assert_eq!(
            pool.submit_raw_tx_with_db_at(raw.clone(), &db, &parent, dynamic.id()),
            Err(MempoolError::InvalidTransaction(
                "max fee below the block base fee".into()
            ))
        );
        let hash = pool
            .submit_raw_tx_with_db_at(raw.clone(), &db, &parent, id)
            .unwrap();

        // A standalone caller cannot override the fixed price at either step.
        let pool = Mempool::with_rules(MempoolConfig::default(), DEFAULT_CHAIN_ID, fixed);
        let adjusted = dynamic.base_fee.next(&parent);
        pool.set_base_fee(adjusted);
        assert_eq!(pool.base_fee(), DEFAULT_BASE_FEE);
        assert_eq!(pool.submit_raw_tx_with_db(raw, &db, 0), Ok(hash));
        let selected = pool.select_for_block(BlockLimits::default(), adjusted);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].hash, hash);
    }

    #[test]
    fn static_rules_use_their_budget_fee_and_list_requirements() {
        let ([wallet], db) = wallets([5]);
        let raw = payment(&wallet, 0, 0);
        let rules = Fork {
            block_gas_limit: 600_000,
            ..Fork::default()
        };
        let pool = Mempool::with_rules(MempoolConfig::default(), DEFAULT_CHAIN_ID, rules);
        let hash = pool.submit_raw_tx_with_db(raw.clone(), &db, 0).unwrap();
        let (entries, _) = pool.select_after(
            &Sequential,
            &Default::default(),
            BlockLimits::new(rules.block_gas_limit).unwrap(),
            rules.base_fee.initial(),
        );
        let [entry] = entries.as_slice() else {
            panic!("expected the admitted transaction");
        };
        assert_eq!(entry.tx.hash, hash);
        let (decoded, _) = entry.decoded(rules.id()).expect("same fork");
        assert!(entry.tx.matches_decoded(&decoded));
        let mut wrong_budget = (*entry.tx).clone();
        wrong_budget.gas_limit -= 1;
        assert!(!wrong_budget.matches_decoded(&decoded));
        assert!(entry.decoded(B256::ZERO).is_none());

        let lower_gas = Fork {
            block_gas_limit: 499_999,
            ..rules
        };
        let higher_fee = Fork {
            base_fee: BaseFee::Eip1559 {
                minimum: DEFAULT_BASE_FEE + 1,
            },
            ..rules
        };
        let strict = Fork {
            require_access_lists: true,
            ..rules
        };
        let submit = |rules| {
            Mempool::with_rules(MempoolConfig::default(), DEFAULT_CHAIN_ID, rules)
                .submit_raw_tx_with_db(raw.clone(), &db, 0)
        };
        assert_eq!(
            submit(lower_gas),
            Err(MempoolError::InvalidGasLimit(500_000))
        );
        assert!(matches!(
            submit(higher_fee),
            Err(MempoolError::InvalidTransaction(_))
        ));
        // A signed empty list is sufficient for a direct transfer.
        assert_eq!(submit(strict), Ok(hash));
        assert!(matches!(
            submit(Fork {
                extension: None,
                ..rules
            }),
            Err(MempoolError::InvalidEncoding(_))
        ));

        let mut forks = Forks::new(rules).unwrap();
        let higher_fee = forks.install(higher_fee).unwrap();
        let scheduled = Mempool::with_forks(
            MempoolConfig::default(),
            DEFAULT_CHAIN_ID,
            forks,
            Vec::new(),
        );
        let parent = Header {
            number: rules.blocks_per_epoch - 1,
            gas_limit: rules.block_gas_limit,
            gas_used: rules.block_gas_limit / 2,
            base_fee_per_gas: Some(rules.base_fee.initial()),
            ..Default::default()
        };
        assert_eq!(
            scheduled.submit_raw_tx_with_db(raw.clone(), &db, 0),
            Err(MempoolError::NodeAdmissionRequired)
        );
        assert!(matches!(
            scheduled.submit_raw_tx_with_db_at(raw.clone(), &db, &parent, B256::ZERO),
            Err(MempoolError::MissingRules(_))
        ));
        assert!(matches!(
            scheduled.submit_raw_tx_with_db_at(raw.clone(), &db, &parent, higher_fee),
            Err(MempoolError::InvalidTransaction(_))
        ));
        assert_eq!(
            scheduled.submit_raw_tx_with_db_at(raw, &db, &parent, rules.id()),
            Ok(hash)
        );
    }
}
