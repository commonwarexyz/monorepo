//! Overlap expansion of one QMDB batch with execution against its prefix.
//!
//! ```text
//! inputs     derive A and B
//! QMDB          stage A   | expand B |          | commit
//! EVM                     | run A    | run B    | sort diff
//! tries      transactions --------------------->| receipts
//! ```
//!
//! Each batch reads the same parent plus all earlier writes. Staging
//! boundaries and proposal refills share one table for checking access order.

use super::{
    BlockExecution, InputTx, Refill, execute_ordered, finish_groups,
    independent::{Execution, Parent},
    settle,
};
use crate::{
    parallel::trie,
    state::{EvmUnmerkleized, Image, PreloadedDb, StagedState, StateMisses, preload::Preload},
};
use alloy_primitives::B256;
use commonware_evm_rules::{CwEvmTypes, FeePolicy, StakingPolicy, aa::verification::Verification};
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

// A preview and a staged execution resolve misses against the same fork.
// Only the staged path owns journal positions for the final commit.
struct Warm<'a, E: Context + Spawner, S: Strategy> {
    image: &'a mut Image,
    batches: &'a EvmUnmerkleized<E, S>,
}

impl<E: Context + Spawner, S: Strategy> Parent for Warm<'_, E, S> {
    fn snapshot(&self) -> &PreloadedDb {
        &self.image.db
    }

    async fn expand(self, misses: StateMisses) -> Result<Self, ExecutionError> {
        self.image.load::<E, S>(self.batches, misses).await?;
        Ok(self)
    }
}

impl<E: Context + Spawner, S: Strategy> Parent for StagedState<E, S> {
    fn snapshot(&self) -> &PreloadedDb {
        self.snapshot()
    }

    async fn expand(self, misses: StateMisses) -> Result<Self, ExecutionError> {
        self.expand(misses).await
    }
}

impl Execution {
    // An incomplete gas reservation must settle before the next one starts.
    // A conflict returns the expanded parent for an ordered replay.
    #[allow(clippy::too_many_arguments)]
    async fn resolve<P: Array, D: Parent>(
        mut self,
        mut parent: D,
        mut misses: StateMisses,
        txs: &mut Vec<InputTx>,
        chain_id: u64,
        block: BlockEnv<CwEvmTypes>,
        staking: &impl StakingPolicy<P>,
        strategy: &impl Strategy,
        signatures: &impl Strategy,
        expired: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<(D, Option<Self>), ExecutionError> {
        let precompiles = staking.precompiles();
        while self.pending() {
            let end;
            (parent, end) = self
                .resume(
                    parent,
                    txs,
                    chain_id,
                    block,
                    &precompiles,
                    strategy,
                    expired,
                    misses,
                )
                .await?;
            let Some(end) = end else {
                return Ok((parent, None));
            };
            if end == txs.len() {
                break;
            }
            let Some(next) = self.run(
                chain_id,
                block,
                strategy,
                signatures,
                parent.snapshot(),
                &precompiles,
                txs,
                end..txs.len(),
            ) else {
                return Ok((parent, None));
            };
            self = next;
            misses = parent.snapshot().take_misses();
        }
        Ok((parent, Some(self)))
    }
}

/// The user part of a block can run before its parent's Ethereum hash
/// exists. A read of BLOCKHASH or the history contract rejects this pass.
pub(crate) struct Prepared {
    execution: Execution,
    misses: StateMisses,
    root: B256,
}

impl Prepared {
    /// Retain completed calls and the first missing reads until the parent is available.
    pub(crate) fn run<P: Array>(
        chain_id: u64,
        staking: &impl StakingPolicy<P>,
        strategy: &impl Strategy,
        signatures: &impl Strategy,
        parent: &PreloadedDb,
        block: BlockEnv<CwEvmTypes>,
        txs: &[InputTx],
    ) -> Result<Self, Preload> {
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

        // A wholly cold preview only contributes keys. Stage these together
        // with the declared reads before starting the interpreter again.
        let misses = parent.take_misses();
        let execution = execution.ok_or_else(Preload::default)?;
        if execution.pending() && execution.gas_used() == 0 {
            let mut keys = execution.into_reads();
            keys.accounts.extend(misses.accounts);
            keys.storage.extend(misses.storage);
            return Err(keys);
        }
        Ok(Self {
            execution,
            misses,
            root,
        })
    }

    /// Resolve supplemental reads with the first missing reads of a partial preview.
    pub(crate) fn include_reads(&mut self, keys: &Preload, parent: &PreloadedDb) {
        if self.execution.pending() {
            keys.missing(parent, &mut self.misses);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish<P: Array, E: Context + Spawner, S: Strategy>(
        self,
        mut refill: Option<&mut Refill<'_>>,
        chain_id: u64,
        staking: &impl StakingPolicy<P>,
        fee_policy: FeePolicy,
        strategy: &impl Strategy,
        signatures: &impl Strategy,
        image: &mut Image,
        batches: &EvmUnmerkleized<E, S>,
        block: BlockEnv<CwEvmTypes>,
        parent_eth_hash: B256,
        txs: &mut Vec<InputTx>,
    ) -> Result<(BlockExecution, B256, Verification), ExecutionError> {
        // Resume only the calls missing from the preview. A new selection
        // can use the gas released by a completed reservation.
        let prefix = txs.len();
        let mut execution = self.execution;
        let mut misses = self.misses;
        let invalid = || ExecutionError::Invalid("conflicting proposal execution".into());
        loop {
            if execution.pending() {
                execution.declared(txs, &image.db, &mut misses);
                let (_, result) = execution
                    .resolve(
                        Warm::<E, S> { image, batches },
                        misses,
                        txs,
                        chain_id,
                        block,
                        staking,
                        strategy,
                        signatures,
                        refill.as_deref().map(|p| p.expired),
                    )
                    .await?;
                execution = result.ok_or_else(invalid)?;
            }
            let Some(range) = extend(&mut refill, txs, execution.gas_used()) else {
                break;
            };
            execution = execution
                .run(
                    chain_id,
                    block,
                    strategy,
                    signatures,
                    &image.db,
                    &staking.precompiles(),
                    txs,
                    range,
                )
                .ok_or_else(invalid)?;
            misses = image.db.take_misses();
        }

        // The transaction trie covers exactly the final sequence.
        let original = !execution.reordered && txs.len() == prefix;
        let (settled, root) = strategy.join(
            || settle(execution, txs, block.gas_limit.to(), strategy),
            || {
                if original {
                    self.root
                } else {
                    trie::root(txs, |input| input.raw.as_ref(), strategy)
                }
            },
        );
        let mut settled = settled?;

        // Only a complete, conflict-free pass can supply deferred checks.
        // The cold and ordered paths authenticate their own execution.
        let checks = if refill.is_some() {
            Verification::default()
        } else {
            std::mem::take(&mut settled.checks)
        };
        let parent = Arc::new(std::mem::take(&mut image.db));
        let output = finish_groups(
            chain_id,
            staking,
            fee_policy,
            strategy,
            Arc::clone(&parent),
            block,
            parent_eth_hash,
            txs,
            settled,
        );
        image.db = Arc::into_inner(parent).expect("execution workers have joined");
        Ok((output?, root, checks))
    }
}

fn extend(
    refill: &mut Option<&mut Refill<'_>>,
    txs: &mut Vec<InputTx>,
    gas: u64,
) -> Option<Range<usize>> {
    let start = txs.len();
    txs.extend((refill.as_mut()?.next)(gas));
    (txs.len() > start).then_some(start..txs.len())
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
    fn new(txs: &[InputTx], system: Preload, strategy: &impl Strategy, proposing: bool) -> Self {
        let batch = |keys, indices: Range<usize>| Batch {
            keys: reads(keys, &txs[indices.clone()], strategy),
            indices,
        };
        // Let ready calls anywhere in the proposal pass an earlier miss.
        // A follower already knows the order and can pipeline both halves.
        if proposing || txs.len() <= PIPELINE_THRESHOLD {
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
    mut refill: Option<&mut Refill<'_>>,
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

    // Staging boundaries are independent of gas reservations.
    let initial = txs.len();
    let Plan { first, second } = if db.complete {
        // Genesis has no positions in QMDB yet.
        Plan {
            first: Batch {
                indices: 0..txs.len(),
                keys: Preload::default(),
            },
            second: None,
        }
    } else {
        Plan::new(&txs, system, strategy, refill.is_some())
    };
    let mut current = first.indices;
    let mut staged = first.keys.stage(batches, db, strategy).await?;

    // Resolve the remaining positions while the first worker sees an immutable
    // prefix. A failed pass leaves only the parent reads for ordered replay.
    let mut execution = Some(Execution::new(txs.len()));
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

    // The second batch inherits the first one's conflict table and result slots.
    // Finish the initial execution alongside the transaction trie.
    let run = |partial: Execution, parent: &PreloadedDb, inputs: &[InputTx], range| {
        partial.run(
            chain_id,
            block,
            strategy,
            signatures,
            parent,
            &staking.precompiles(),
            inputs,
            range,
        )
    };
    execution = execution.and_then(|partial| run(partial, staged.snapshot(), &txs, current));
    let candidate_root = root.await;
    let mut txs = Arc::into_inner(txs).expect("transaction workers have joined");

    // Expand from the same staged parent after all readers have released it.
    while let Some(partial) = execution.take() {
        if partial.pending() {
            let misses = staged.snapshot().take_misses();
            (staged, execution) = partial
                .resolve(
                    staged,
                    misses,
                    &mut txs,
                    chain_id,
                    block,
                    staking,
                    strategy,
                    signatures,
                    refill.as_deref().map(|p| p.expired),
                )
                .await?;
            continue;
        }
        let Some(next) = extend(&mut refill, &mut txs, partial.gas_used()) else {
            execution = Some(partial);
            break;
        };
        if !staged.snapshot().complete {
            let keys = reads(Preload::default(), &txs[next.clone()], strategy);
            (staged, ()) = keys
                .expand_while(staged, strategy, std::future::ready(()))
                .await?;
        }
        execution = run(partial, staged.snapshot(), &txs, next);
    }

    // Only an unchanged sequence can reuse the transaction trie.
    if let Some(execution) = execution {
        let original = !execution.reordered;
        let result = settle(execution, &txs, block.gas_limit.to(), strategy).and_then(|settled| {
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
            Ok(output) => {
                let root = if original && initial == output.included_raws.len() {
                    candidate_root
                } else {
                    trie::root(&output.included_raws, |raw| raw.as_ref(), strategy)
                };
                return Ok((output, staged, root));
            }
            Err(ExecutionError::Invalid(_)) => {}
            Err(error) => return Err(error),
        }
    }

    // Replay a conflicting pass in order, retaining resolved parent values.
    let misses = staged.snapshot().take_misses();
    if !misses.is_empty() {
        staged = staged.expand(misses).await?;
    }
    let proposing = refill.is_some();
    let (output, staged) = execute_ordered(
        chain_id,
        strategy,
        signatures,
        staking,
        fee_policy,
        staged,
        block,
        parent_eth_hash,
        txs,
        refill,
    )
    .await?;
    // An ordered proposer can both skip and append calls. Equal lengths
    // alone do not identify the original transaction sequence.
    let root = if proposing {
        trie::root(&output.included_raws, |raw| raw.as_ref(), strategy)
    } else {
        candidate_root
    };
    Ok((output, staged, root))
}
