//! Resolve dynamic reads against the same staged parent as the parallel pass.
//!
//! ```text
//!   tx A writes x --> overlay --> tx B reads x, then reads y
//!                                                   |
//!   QMDB stage [x] <------------- expand [y] <------+
//!                                      |
//!                             resume B at SLOAD
//! ```

use super::{BlockExecution, InputTx, Refill};
use crate::{
    BlockLimits,
    state::{PreloadedDb, StagedState, StateMisses, preload::Preload, state_diff_from_accumulator},
};
use alloy_consensus::Transaction as _;
use alloy_eips::{eip2718::Typed2718 as _, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_evm_rules::{
    CanonicalReceipt, CwEvmExt, CwEvmTypes, EIP2935_HISTORY_ADDRESS, FeePolicy, StakingPolicy,
    aa::verification::Batch, build_evm,
};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::Array;
use evm2::{
    BlockStateAccumulator, Evm,
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{
        AccountChangeRef, AccountInfo, StateChangeSink as _, SystemTx, TxResultWithState,
        r#async::{AsyncDatabase, AsyncDb, AsyncError},
    },
    precompiles::{Precompile, Precompiles},
    registry::HandlerError,
};
use std::collections::BTreeMap;

// Keep the original storage error outside the EVM. An invalid transaction
// can be dropped, but a failed expansion consumes the entire parent batch.
struct Parent<E: Context + Spawner, S: Strategy>(Result<StagedState<E, S>, ExecutionError>);

#[derive(Debug, thiserror::Error)]
#[error("parent read failed")]
struct ReadFailed;

impl<E: Context + Spawner, S: Strategy> Parent<E, S> {
    fn snapshot(&self) -> Result<&PreloadedDb, ReadFailed> {
        self.0
            .as_ref()
            .map(|s| s.snapshot().as_ref())
            .map_err(|_| ReadFailed)
    }

    async fn load<F>(
        &mut self,
        expand: impl FnOnce(StagedState<E, S>) -> F,
    ) -> Result<&PreloadedDb, ReadFailed>
    where
        F: Future<Output = Result<StagedState<E, S>, ExecutionError>>,
    {
        if self.0.is_err() {
            return Err(ReadFailed);
        }
        let prior = std::mem::replace(&mut self.0, Err(ExecutionError::Closed));
        self.0 = expand(prior.expect("live batch")).await;
        self.snapshot()
    }
}

impl<E: Context + Spawner, S: Strategy> AsyncDatabase for Parent<E, S> {
    type Error = ReadFailed;

    async fn get_account(&mut self, address: Address) -> Result<Option<AccountInfo>, ReadFailed> {
        if let Some(record) = self.snapshot()?.loaded_account(&address) {
            return Ok(record);
        }
        let db = self
            .load(|state| {
                state.expand(StateMisses {
                    accounts: [address].into(),
                    ..Default::default()
                })
            })
            .await?;
        Ok(db.loaded_account(&address).expect("expanded account"))
    }

    async fn get_storage(&mut self, address: Address, key: U256) -> Result<U256, ReadFailed> {
        if let Some(word) = self.snapshot()?.loaded_storage(&address, &key) {
            return Ok(word);
        }
        let db = self
            .load(|state| state.expand_storage(address, key))
            .await?;
        Ok(db.storage[&(address, key)])
    }

    async fn get_code_by_hash(&mut self, hash: B256) -> Result<Bytecode, ReadFailed> {
        if let Some(code) = self.snapshot()?.loaded_code(&hash) {
            return Ok(code);
        }
        let db = self
            .load(|state| {
                state.expand(StateMisses {
                    codes: [hash].into(),
                    ..Default::default()
                })
            })
            .await?;
        Ok(db.codes[&hash].clone())
    }

    async fn get_block_hash(&mut self, number: U256) -> Result<B256, ReadFailed> {
        if let Some(&hash) = self.snapshot()?.block_hashes.get(&number.to::<u64>()) {
            return Ok(hash);
        }
        let word = self
            .get_storage(EIP2935_HISTORY_ADDRESS, number % U256::from(8191))
            .await?;
        Ok(B256::from(word.to_be_bytes::<32>()))
    }
}

struct Machine(Evm<'static, CwEvmTypes>);

// SAFETY: The machine owns a static EVM. Its erased database and precompile
// provider are checked by evm_is_send before each suspension. There is no
// inspector. Only evm2's Send futures can hold a running interpreter.
unsafe impl Send for Machine {}

impl AsMut<CwEvmExt> for Machine {
    fn as_mut(&mut self) -> &mut CwEvmExt {
        self.0.ext_mut()
    }
}

impl Machine {
    fn new<D: AsyncDatabase + Send + 'static>(mut evm: Evm<'static, CwEvmTypes>) -> Self {
        evm.evm_is_send::<AsyncDb<D>, Precompiles<CwEvmTypes>>();
        Self(evm)
    }

    fn parent<E: Context + Spawner, S: Strategy>(&mut self) -> &mut Parent<E, S> {
        self.0
            .database_as_mut::<AsyncDb<Parent<E, S>>>()
            .expect("staged parent")
            .inner_mut()
    }

    fn take<E: Context + Spawner, S: Strategy>(
        &mut self,
    ) -> Result<StagedState<E, S>, ExecutionError> {
        std::mem::replace(&mut self.parent().0, Err(ExecutionError::Closed))
    }

    fn check<E: Context + Spawner, S: Strategy>(&mut self) -> Result<(), ExecutionError> {
        self.0
            .evm_is_send::<AsyncDb<Parent<E, S>>, Precompiles<CwEvmTypes>>();
        if self.parent::<E, S>().0.is_err() {
            self.take::<E, S>()?;
        }
        Ok(())
    }
}

// A speculative call has its own overlay. Keep the checked machine inside
// this module so replacing the erased database cannot cross a suspension.
pub(super) async fn detached<D: AsyncDatabase + Send + 'static>(
    chain_id: u64,
    block: BlockEnv<CwEvmTypes>,
    db: D,
    precompiles: &[Precompile<CwEvmTypes>],
    input: &InputTx,
    signatures: &impl Strategy,
) -> Result<TxResultWithState<CwEvmTypes>, ExecutionError> {
    let mut vm = Machine::new::<D>(build_evm(
        chain_id,
        block,
        AsyncDb::new(db),
        precompiles.iter().cloned(),
    ));
    // A resumed call authenticates before publishing its writes. Only an
    // exact local admission proof can stand in for signature verification.
    let result = Batch::new(signatures)
        .ordered(&mut vm, true, input.verified.clone(), async |vm| {
            vm.0.transact_async_send(&input.tx)
                .await
                .map(|out| out.detach())
        })
        .await;
    vm.0.evm_is_send::<AsyncDb<D>, Precompiles<CwEvmTypes>>();
    result.map_err(failure)
}

fn failure(error: AsyncError<HandlerError>) -> ExecutionError {
    match error {
        AsyncError::Cancelled => ExecutionError::Closed,
        AsyncError::Inner(HandlerError::Database(_) | HandlerError::Fatal(_)) => {
            ExecutionError::Fatal(Box::new(error))
        }
        AsyncError::Inner(err) => ExecutionError::Invalid(err.to_string()),
        _ => ExecutionError::Fatal(Box::new(error)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_ordered<E, S, P, Staking>(
    chain_id: u64,
    strategy: &S,
    signatures: &S,
    staking: &Staking,
    fee_policy: FeePolicy,
    staged: StagedState<E, S>,
    block: BlockEnv<CwEvmTypes>,
    parent_hash: B256,
    mut txs: Vec<InputTx>,
    mut refill: Option<&mut Refill<'_>>,
) -> Result<(BlockExecution, StagedState<E, S>), ExecutionError>
where
    E: Context + Spawner,
    S: Strategy,
    P: Array,
    Staking: StakingPolicy<P>,
{
    // Keep the parent immutable. Only the EVM overlay sees preceding writes.
    let db = AsyncDb::new(Parent(Ok(staged)));
    let mut vm =
        Machine::new::<Parent<E, S>>(build_evm(chain_id, block, db, staking.precompiles()));
    let mut changes = BlockStateAccumulator::new();
    let mut blobs = BTreeMap::new();
    let mut nonces = BTreeMap::new();
    let mut tips = U256::ZERO;
    let mut gas = 0;
    let mut receipt_inputs = Vec::with_capacity(txs.len());
    let mut included_raws = Vec::with_capacity(txs.len());
    let mut included = Vec::with_capacity(txs.len());
    let mut extra = AccessList::default();
    let mut remaining = BlockLimits::new(block.gas_limit.to())
        .map_err(|e| ExecutionError::Invalid(e.to_string()))?
        .body();
    let mut included_senders = Vec::with_capacity(txs.len());
    let mut rejected_hashes = Vec::new();

    // Write the parent hash before any user can query the history contract.
    let history = SystemTx::new(
        EIP2935_HISTORY_ADDRESS,
        Bytes::copy_from_slice(parent_hash.as_slice()),
    );
    let result =
        vm.0.system_call_async_send(history)
            .await
            .map(|out| out.commit_to(&mut changes));
    vm.check::<E, S>()?;
    let _ = result.map_err(failure)?;

    // A revert still pays gas and consumes its nonce. A handler error never
    // advances the overlay and is fatal to a received block.
    let mut batch = Batch::new(signatures);
    let proposing = refill.is_some();
    'packing: loop {
        for input in txs {
            let tx = input.tx.inner();
            if tx.gas_limit() > block.gas_limit.to::<u64>() - gas {
                if proposing {
                    continue;
                }
                return Err(ExecutionError::Invalid("block gas limit exceeded".into()));
            }
            let sender = input.tx.signer();
            let result = batch
                .ordered(&mut vm, proposing, input.verified, async |vm| {
                    vm.0.transact_async_send(&input.tx).await.map(|out| {
                        // Dropping the uncommitted call leaves the prefix intact.
                        let reads = Preload::unlisted(
                            &input.tx,
                            out.changes(),
                            out.result().ext.authorization_slots,
                        );
                        if proposing {
                            remaining =
                                BlockLimits::reserve(remaining, &input.raw, &extra, &reads)?;
                        }
                        extra.0.extend(reads.0);
                        let (lane, nonce) = match super::explicit_nonce(tx) {
                            Some((key, nonce)) => (key, Some(nonce)),
                            None => (
                                0,
                                out.changes()
                                    .account_changes_for(&sender)
                                    .and_then(|c| c.current.map(|a| a.nonce)),
                            ),
                        };
                        Some((lane, nonce, out.commit_to(&mut changes)))
                    })
                })
                .await;
            vm.check::<E, S>()?;
            let (lane, nonce, result) = match result.map_err(failure) {
                Ok(Some(out)) => out,
                Ok(None) if !included_raws.is_empty() => break 'packing,
                Ok(None) => {
                    // Even an otherwise empty block cannot carry this call.
                    rejected_hashes.push(keccak256(&input.raw));
                    continue;
                }
                Err(ExecutionError::Invalid(_)) if proposing => {
                    rejected_hashes.push(keccak256(&input.raw));
                    continue;
                }
                Err(err) => return Err(err),
            };
            if let Some(nonce) = nonce {
                nonces.insert((sender, lane), nonce);
            }
            tips += result.ext.priority_fee;
            gas += result.tx_gas_used();
            receipt_inputs.push((tx.ty(), result.is_success(), gas, result.logs));
            blobs.extend(result.ext.new_key_blobs);
            included.push(input.tx);
            included_raws.push(input.raw);
            included_senders.push(sender);
        }

        // A rejected predecessor cannot authorize a later nonce. End the
        // selection on that prefix and leave other pending calls in the pool.
        let Some(next) = &mut refill else { break };
        if !rejected_hashes.is_empty() {
            break;
        }
        txs = (next.next)(gas);
        if txs.is_empty() {
            break;
        }
    }

    // The staking hook runs before the recipient receives the block tip.
    if let Some(tx) = staking.on_block_end_system_tx(block.ext.epoch, block.number.to::<u64>()) {
        let result =
            vm.0.system_call_async_send(tx)
                .await
                .map(|out| out.commit_to(&mut changes));
        vm.check::<E, S>()?;
        let _ = result.map_err(failure)?;
    }
    let staged = vm.take::<E, S>()?;
    if !tips.is_zero()
        && let Some(address) = fee_policy.tip_recipient(block.beneficiary)
    {
        let original = changes
            .accounts()
            .find(|(a, _)| *a == address)
            .map(|(_, change)| change.current.clone().filter(|info| !info.is_empty()))
            .unwrap_or_else(|| {
                staged
                    .snapshot()
                    .loaded_account(&address)
                    .expect("staged fee recipient")
            });
        let mut current = original.clone().unwrap_or_default();
        current.balance = current.balance.saturating_add(tips);
        let change = AccountChangeRef {
            address,
            original: original.as_ref(),
            current: Some(&current),
            created: original.is_none(),
            selfdestructed: false,
        };
        let _ = changes.account(change);
    }

    // Failed checks discard the entire private overlay, including system writes.
    batch
        .finish()
        .await
        .map_err(|_| ExecutionError::Invalid("invalid account signature".into()))?;

    // Cumulative gas is fixed in transaction order. Build each receipt's log
    // bloom while collecting the writes that survived frame rollback.
    let (receipts, (diff, supplemental)) = strategy.join(
        || {
            strategy.map_collect_vec(receipt_inputs, |(ty, status, gas, logs)| {
                CanonicalReceipt::new(ty, status, gas, logs)
            })
        },
        || {
            let diff =
                state_diff_from_accumulator(&changes, &blobs.into_iter().collect::<Vec<_>>());
            let supplemental = Preload::supplemental(extra, included.iter().map(AsRef::as_ref));
            (diff, supplemental)
        },
    );
    Ok((
        BlockExecution {
            supplemental,
            included_raws,
            included_senders,
            receipts,
            diff,
            gas_used: gas,
            rejected_hashes,
            committed_nonces: nonces.into_iter().collect(),
        },
        staged,
    ))
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use commonware_parallel::Sequential;
    use commonware_runtime::deterministic;
    use std::thread;

    #[test]
    fn checked_machine_keeps_its_parent_across_workers() {
        type Worker = deterministic::Context;
        let parent = Parent::<Worker, Sequential>(Err(ExecutionError::Closed));
        let vm = build_evm(
            1,
            BlockEnv::<CwEvmTypes>::default(),
            AsyncDb::new(parent),
            [],
        );
        let mut machine = Machine::new::<Parent<Worker, Sequential>>(vm);

        // The erased database must still be the checked parent on the new worker.
        thread::spawn(move || {
            assert!(matches!(
                machine.take::<Worker, Sequential>(),
                Err(ExecutionError::Closed)
            ));
        })
        .join()
        .unwrap();
    }
}
