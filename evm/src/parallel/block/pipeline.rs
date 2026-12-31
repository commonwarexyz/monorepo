//! Overlap expansion of one QMDB batch with execution against its prefix.
//!
//! ```text
//! inputs     derive A and B
//! QMDB          stage A   | expand B |          | commit
//! EVM                     | run A    | run B    | sort diff
//! tries      transactions --------------------->| receipts
//! ```
//!
//! The second batch reads the same parent plus all earlier writes.
//! Both batches share one table for checking access order.

use super::{
    BlockExecution, InputTx, Settled, execute_ordered, finish_groups, independent::Execution,
    settle,
};
use crate::{
    parallel::trie,
    state::{EvmUnmerkleized, PreloadedDb, StagedState, preload::Preload},
};
use alloy_consensus::Transaction as _;
use alloy_primitives::B256;
use commonware_evm_rules::{CwEvmTypes, FeePolicy, StakingPolicy, aa::wots::Verification};
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::Array;
use evm2::env::BlockEnv;
use std::{num::NonZeroUsize, ops::Range, sync::Arc};

// Small blocks make a single pass over the input and staged state.
const PIPELINE_THRESHOLD: usize = 4096;

fn reads(mut keys: Preload, txs: &[InputTx], strategy: &impl Strategy) -> Preload {
    // Each worker produces one list. Concatenate once so large access
    // lists do not get copied at every level of a parallel reduction.
    let lists = strategy.run_batches(txs.len(), NonZeroUsize::MIN, 1, |batches| {
        batches.map_collect_vec(
            |ranges| ranges,
            |range| {
                let mut list = Preload::default();
                for input in &txs[range] {
                    list.add(&input.tx, input.hint);
                }
                list
            },
        )
    });
    keys.extend(lists);
    keys.dedup(strategy);
    keys
}

/// The user part of a block can run before its parent's Ethereum hash
/// exists. A read of BLOCKHASH or the history contract rejects this pass.
pub(crate) struct Prepared {
    settled: Settled,
    root: B256,
}

impl Prepared {
    /// An incomplete pass can supply keys for staging, never values or receipts.
    pub(crate) fn run<P: Array>(
        chain_id: u64,
        staking: &impl StakingPolicy<P>,
        strategy: &impl Strategy,
        signatures: &impl Strategy,
        parent: &PreloadedDb,
        block: BlockEnv<CwEvmTypes>,
        txs: &[InputTx],
    ) -> Result<Self, Preload> {
        // An oversized gas reservation needs ordered execution.
        reserved(block, txs).ok_or_else(Preload::default)?;
        let (execution, root) = strategy.join(
            || {
                Execution::new(txs.len()).run(
                    chain_id,
                    block,
                    strategy,
                    signatures,
                    parent,
                    &staking.precompiles(),
                    txs,
                    0..txs.len(),
                )
            },
            || trie::root(txs, |input| input.raw.as_ref(), strategy),
        );

        // Staging starts from a fresh snapshot of the same parent. A
        // different value can send execution down a different path.
        //
        //   decoded    read x    miss y
        //   staged     load x, y -----> recheck all reads and writes
        if !parent.take_misses().is_empty() {
            return Err(execution.map_or_else(Preload::default, Execution::into_reads));
        }
        let execution = execution.ok_or_else(Preload::default)?;
        Ok(Self {
            settled: settle(execution, block.gas_limit.to(), strategy)
                .map_err(|_| Preload::default())?,
            root,
        })
    }

    /// A complete pass has already settled user gas and nonces, including
    /// reverted calls. System actions consume neither reservation.
    pub(crate) fn usage(
        &self,
        mut consume: impl FnMut((alloy_primitives::Address, u16), u64),
    ) -> u64 {
        for &(key, nonce) in &self.settled.committed_nonces {
            consume(key, nonce);
        }
        self.settled.cumulative_gas
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish<P: Array>(
        mut self,
        proposing: bool,
        chain_id: u64,
        staking: &impl StakingPolicy<P>,
        fee_policy: FeePolicy,
        strategy: &impl Strategy,
        parent: Arc<PreloadedDb>,
        block: BlockEnv<CwEvmTypes>,
        parent_eth_hash: B256,
        txs: &mut Vec<InputTx>,
    ) -> Result<(BlockExecution, B256, Verification), ExecutionError> {
        // Only a complete, conflict-free pass can supply deferred checks.
        // The cold and ordered paths authenticate their own execution.
        let checks = if proposing {
            Verification::default()
        } else {
            std::mem::take(&mut self.settled.checks)
        };
        let output = finish_groups(
            chain_id,
            staking,
            fee_policy,
            strategy,
            parent,
            block,
            parent_eth_hash,
            txs,
            self.settled,
        )?;
        Ok((output, self.root, checks))
    }
}

fn reserved(block: BlockEnv<CwEvmTypes>, txs: &[InputTx]) -> Option<u64> {
    txs.iter()
        .try_fold(block.gas_limit.to::<u64>(), |left, input| {
            left.checked_sub(input.tx.inner().gas_limit())
        })
}

struct Batch {
    indices: Range<usize>,
    keys: Preload,
}

// Prefix writes are visible to the suffix before the first suffix read.
struct Plan {
    first: Batch,
    second: Option<Batch>,
}

impl Plan {
    fn new(txs: &[InputTx], system: Preload, strategy: &impl Strategy) -> Self {
        let batch = |keys, indices: Range<usize>| Batch {
            keys: reads(keys, &txs[indices.clone()], strategy),
            indices,
        };
        if txs.len() <= PIPELINE_THRESHOLD {
            return Self {
                first: batch(system, 0..txs.len()),
                second: None,
            };
        }

        // Both halves use the original transaction positions.
        let split = txs.len().div_ceil(2);
        let (first, second) = strategy.join(
            || batch(system, 0..split),
            || batch(Preload::default(), split..txs.len()),
        );
        Self {
            first,
            second: Some(second),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_staged<E, P, Staking, S>(
    chain_id: u64,
    staking: &Staking,
    fee_policy: FeePolicy,
    strategy: &S,
    signatures: &S,
    batches: EvmUnmerkleized<E, S>,
    db: PreloadedDb,
    system: Preload,
    block: BlockEnv<CwEvmTypes>,
    parent_eth_hash: B256,
    txs: Vec<InputTx>,
    proposing: bool,
) -> Result<(BlockExecution, StagedState<E, S>, B256), ExecutionError>
where
    E: Context + Spawner,
    P: Array,
    Staking: StakingPolicy<P>,
    S: Strategy,
{
    // The transaction trie depends only on the ordered bytes. An ordered
    // proposal that skips a candidate must hash its actual inclusions again.
    let txs = Arc::new(txs);
    let inputs = Arc::clone(&txs);
    let root = strategy.spawn(inputs.len(), move |pool| {
        trie::root(&inputs, |input| input.raw.as_ref(), &pool)
    });

    // Ethereum permits reusing unspent gas. Run such blocks in order so
    // speculation can never spend more than one block's gas.
    let reserved = reserved(block, &txs);
    let Plan { first, second } = if db.complete {
        // Genesis has no positions in QMDB yet.
        Plan {
            first: Batch {
                indices: 0..txs.len(),
                keys: Preload::default(),
            },
            second: None,
        }
    } else if reserved.is_none() {
        let indices = 0..txs.len();
        let keys = reads(system, &txs, strategy);
        Plan {
            first: Batch { indices, keys },
            second: None,
        }
    } else {
        Plan::new(&txs, system, strategy)
    };
    let mut current = first.indices;
    let mut staged = first.keys.stage(batches, db, strategy).await?;

    // Resolve the remaining positions while the first worker sees an immutable
    // prefix. A failed pass leaves only the parent reads for ordered replay.
    let mut execution = reserved.map(|_| Execution::new(txs.len()));
    if let Some(Batch { indices, keys }) = second {
        let inputs = Arc::clone(&txs);
        let snapshot = Arc::clone(staged.snapshot());
        let precompiles = staking.precompiles();
        let checks = signatures.clone();
        let worker = strategy.spawn(current.len(), move |pool| {
            execution?.run(
                chain_id,
                block,
                &pool,
                &checks,
                &snapshot,
                &precompiles,
                &inputs,
                current,
            )
        });
        (staged, execution) = keys.expand_while(staged, strategy, worker).await?;
        current = indices;
    }

    // The last batch inherits the first one's conflict table and result slots.
    let execution = execution.and_then(|partial| {
        partial.run(
            chain_id,
            block,
            strategy,
            signatures,
            staged.snapshot(),
            &staking.precompiles(),
            &txs,
            current,
        )
    });

    // A complete pass preserves both the order and membership of the input.
    let candidate_root = root.await;
    let mut txs = Arc::into_inner(txs).expect("transaction workers have joined");
    if let Some(execution) = execution {
        let result = settle(execution, block.gas_limit.to(), strategy).and_then(|settled| {
            finish_groups(
                chain_id,
                staking,
                fee_policy,
                strategy,
                Arc::clone(staged.snapshot()),
                block,
                parent_eth_hash,
                &mut txs,
                settled,
            )
        });
        match result {
            Ok(output) => return Ok((output, staged, candidate_root)),
            Err(ExecutionError::Invalid(_)) => {}
            Err(error) => return Err(error),
        }
    }

    // A read missed in the first batch remains speculative even if the
    // second batch later loaded its key. Replay sees all resolved positions.
    let misses = staged.snapshot().take_misses();
    if !misses.is_empty() {
        staged = staged.expand(misses).await?;
    }
    let count = txs.len();
    let (output, staged) = execute_ordered(
        chain_id,
        staking,
        fee_policy,
        staged,
        block,
        parent_eth_hash,
        txs,
        proposing,
    )
    .await?;
    let root = if count == output.included_raws.len() {
        candidate_root
    } else {
        trie::root(&output.included_raws, |raw| raw.as_ref(), strategy)
    };
    Ok((output, staged, root))
}
