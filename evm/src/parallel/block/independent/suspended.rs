//! A miss parks only the call that issued it. Ready calls publish their
//! changes before their successors start.
//!
//! ```text
//!   workers    A misses x, B finishes, C waits for A
//!   parent              load x                  load y
//!   fiber                      A needs y -----> resume A -> release C
//! ```

use super::{Execution, InputTx, ReadError, Reads, Schedule, outcome};
use crate::{
    parallel::block::ordered,
    state::{PreloadedDb, StateMisses},
};
use alloy_primitives::{Address, B256, U256};
use commonware_evm_rules::CwEvmTypes;
use commonware_glue::stateful::ExecutionError;
use commonware_parallel::Strategy;
use commonware_utils::{channel::oneshot, sync::Mutex};
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{AccountInfo, Database, r#async::AsyncDatabase},
    precompiles::Precompile,
};
use futures::FutureExt as _;
use std::{cell::Cell, future::poll_fn, sync::Arc, task::Poll};

// Each suspended interpreter owns a stack. Bound live stacks independently
// of the number of transactions and keys in the block.
const STACKS: usize = 16;

pub(in crate::parallel::block) trait Parent: Sized + Send {
    fn snapshot(&self) -> &PreloadedDb;
    fn expand(
        self,
        misses: StateMisses,
    ) -> impl Future<Output = Result<Self, ExecutionError>> + Send;
}

enum Query {
    Account(Address, oneshot::Sender<Option<AccountInfo>>),
    Storage(Address, U256, oneshot::Sender<U256>),
    Code(B256, oneshot::Sender<Bytecode>),
    History(oneshot::Sender<B256>),
}

impl Query {
    // A missing value keeps its reply channel until expansion finishes.
    fn answer(self, db: &mut Reads<'_>) -> Result<(), Self> {
        match self {
            Self::Account(address, tx) => match db.get_account(&address) {
                Ok(value) => {
                    let _ = tx.send(value);
                }
                Err(_) => return Err(Self::Account(address, tx)),
            },
            Self::Storage(address, slot, tx) => match db.get_storage(&address, &slot) {
                Ok(value) => {
                    let _ = tx.send(value);
                }
                Err(_) => return Err(Self::Storage(address, slot, tx)),
            },
            Self::Code(hash, tx) => match db.get_code_by_hash(&hash) {
                Ok(value) => {
                    let _ = tx.send(value);
                }
                Err(_) => return Err(Self::Code(hash, tx)),
            },
            Self::History(tx) => return Err(Self::History(tx)),
        }
        Ok(())
    }
}

// Each interpreter yields at most one read at a time. The coordinator
// answers it only after the worker owning that stack has returned.
#[derive(Clone, Default)]
struct Reader(Arc<Mutex<Option<Query>>>);

impl Reader {
    async fn ask<T>(
        &self,
        query: impl FnOnce(oneshot::Sender<T>) -> Query,
    ) -> Result<T, ReadError> {
        let (tx, mut rx) = oneshot::channel();
        *self.0.lock() = Some(query(tx));

        // The coordinator polls each stack explicitly after replying. Only
        // an empty slot may suspend it. Awaiting a delivered reply can also
        // yield when the runtime's cooperative budget runs out.
        poll_fn(|_| match rx.try_recv() {
            Ok(value) => Poll::Ready(Ok(value)),
            Err(oneshot::error::TryRecvError::Empty) => Poll::Pending,
            Err(oneshot::error::TryRecvError::Closed) => Poll::Ready(Err(ReadError::Conflict)),
        })
        .await
    }
}

impl AsyncDatabase for Reader {
    type Error = ReadError;

    async fn get_account(&mut self, address: Address) -> Result<Option<AccountInfo>, ReadError> {
        self.ask(|tx| Query::Account(address, tx)).await
    }

    async fn get_storage(&mut self, address: Address, key: U256) -> Result<U256, ReadError> {
        self.ask(|tx| Query::Storage(address, key, tx)).await
    }

    async fn get_code_by_hash(&mut self, hash: B256) -> Result<Bytecode, ReadError> {
        self.ask(|tx| Query::Code(hash, tx)).await
    }

    async fn get_block_hash(&mut self, _: U256) -> Result<B256, ReadError> {
        self.ask(Query::History).await
    }
}

impl Execution {
    // A stable partition keeps the relative order of the completed calls.
    // No completed call has a scheduled predecessor in the deferred tail.
    //
    //   original      A1   B1   A2   C1
    //   destination    2    0    3    1
    //   proposal      B1   C1   A1   A2
    fn ready_first(&mut self, txs: &mut [InputTx], range: std::ops::Range<usize>) {
        let ready = self.ordered[range.clone()]
            .iter()
            .filter(|out| out.is_some())
            .count();
        let mut next = [range.start + ready, range.start];
        let mut dest: Vec<_> = range
            .clone()
            .map(|i| {
                let target = &mut next[usize::from(self.ordered[i].is_some())];
                let j = *target;
                *target += 1;
                j
            })
            .collect();
        for i in range.clone() {
            while dest[i - range.start] != i {
                let j = dest[i - range.start];
                txs.swap(i, j);
                self.ordered.swap(i, j);
                dest.swap(i - range.start, j - range.start);
                self.reordered = true;
            }
        }
    }

    // A proposal may leave pending calls in the pool. The completed subset
    // contains every predecessor that supplied a value to another call.
    fn defer(&mut self, txs: &mut Vec<InputTx>) {
        let mut results = self.ordered.iter();
        txs.retain(|_| results.next().is_some_and(Option::is_some));
        self.ordered.retain(Option::is_some);
        self.reordered = true;
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::parallel::block) async fn resume<P: Parent>(
        &mut self,
        mut parent: P,
        txs: &mut Vec<InputTx>,
        chain_id: u64,
        block: BlockEnv<CwEvmTypes>,
        precompiles: &[Precompile<CwEvmTypes>],
        strategy: &impl Strategy,
        expired: Option<&(dyn Fn() -> bool + Sync)>,
        mut misses: StateMisses,
    ) -> Result<(P, Option<usize>), ExecutionError> {
        let range = self.pending.take().expect("unfinished reservation");
        if expired.is_some() {
            self.ready_first(txs, range.clone());
        }
        let indices: Vec<_> = range
            .clone()
            .filter(|&i| self.ordered[i].is_none())
            .collect();
        let mut schedule = Schedule::new(indices.iter().map(|&i| &txs[i]));
        let base = if expired.is_some() {
            range.end
        } else {
            range.start
        };
        let mut active = Vec::new();
        let mut remaining = indices.len();

        // Only the coordinator owns the parent across I/O. Reject a conflict
        // before giving the interpreter a value from the wrong version.
        while remaining > 0 {
            if !misses.is_empty() {
                if remaining < range.end && expired.is_some_and(|expired| expired()) {
                    drop(active);
                    self.defer(txs);
                    return Ok((parent, Some(txs.len())));
                }
                parent = parent.expand(misses).await?;
                misses = StateMisses::default();
            }

            // Each worker runs to completion or the next database read.
            // No worker owns a stack or a read lock across QMDB I/O.
            while active.len() < STACKS
                && let Some(job) = schedule.pop()
            {
                let reader = Reader::default();
                let input = &txs[indices[job]];
                let call = ordered::detached(
                    chain_id,
                    block,
                    reader.clone(),
                    precompiles,
                    input,
                    strategy,
                );
                active.push((job, Box::pin(call), reader));
            }
            let (finished, parked) =
                strategy.map_partition_collect_vec(active, |(job, mut call, reader)| {
                    let done = call.as_mut().now_or_never().map(|result| (job, result));
                    ((job, call, reader), done)
                });
            active = parked;

            // Commit a call to the private overlay before making a successor ready.
            for (job, result) in finished {
                let i = indices[job];
                let detached = match result {
                    Ok(value) => value,
                    Err(ExecutionError::Invalid(_)) => return Ok((parent, None)),
                    Err(error) => return Err(error),
                };
                let (out, pending) = outcome(&txs[i], detached);
                if self.changes.publish(base + i + 1, &pending).is_none() {
                    return Ok((parent, None));
                }
                self.gas_used += out.tx_gas;
                self.ordered[i] = Some(out);
                schedule.release(job);
                remaining -= 1;
            }

            // Batch all newly discovered keys. The next lookup checks the
            // version again, including writes published by other stacks.
            let mut replied = false;
            for (job, _, reader) in &active {
                let query = reader
                    .0
                    .lock()
                    .take()
                    .expect("suspension at a database read");
                let error = Cell::new(None);
                let mut db = Reads {
                    parent: parent.snapshot(),
                    changes: &self.changes,
                    position: base + indices[*job] + 1,
                    error: &error,
                };
                match query.answer(&mut db) {
                    Ok(()) => replied = true,
                    Err(query) if matches!(error.get(), Some(ReadError::Missing)) => {
                        *reader.0.lock() = Some(query);
                    }
                    Err(_) => return Ok((parent, None)),
                }
            }
            if !replied && (active.len() == STACKS || schedule.ready.is_empty()) {
                misses = parent.snapshot().take_misses();
            }
        }
        Ok((parent, Some(range.end)))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, tokio};
    use std::pin::pin;

    // The interpreter can run on a runtime worker. Only an unanswered read
    // may park its stack, even after consuming the worker's cooperative budget.
    #[test]
    fn a_ready_reply_always_resumes_the_stack() {
        tokio::Runner::default().start(|ctx| async move {
            ctx.child("execution")
                .shared(true)
                .spawn(|_| async move {
                    let mut db = Reader::default();
                    let coordinator = db.clone();
                    for i in 0..512 {
                        let key = U256::from(i);
                        let mut read = pin!(db.get_storage(Address::ZERO, key));
                        assert!(read.as_mut().now_or_never().is_none());
                        let Some(Query::Storage(_, slot, send)) = coordinator.0.lock().take()
                        else {
                            panic!("missing storage request");
                        };
                        send.send(slot).unwrap();
                        let result = read
                            .as_mut()
                            .now_or_never()
                            .expect("reply already supplied");
                        assert_eq!(result.unwrap(), key);
                    }
                })
                .await
                .unwrap();
        });
    }
}
