//! Closed-loop EVM transactions. Presigning finishes before the network barrier.
//! Uniform workloads have one outstanding payment per wallet. A recorded
//! workload can have a contiguous prefix of several payments per wallet.

use super::{
    activity::{Offer, Window},
    config::{Settings, secret, wallet},
    workload::Call,
};
use alloy_primitives::{Address, Bytes, TxKind, keccak256};
use commonware_evm::{
    FinalizedBlock, MempoolError, MempoolHandle,
    rules::{AaAuthMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative, aa::wots::wallet::Wallet},
    state::PreloadedDb,
};
use commonware_parallel::{Sequential, Strategy};
use std::collections::{HashMap, VecDeque};

pub const OPEN_GAS: u64 = 2_000_000;

pub struct Load {
    state: PreloadedDb,
    traffic: Traffic,
}

enum Traffic {
    Uniform(HashMap<Address, VecDeque<Bytes>>),
    Recorded(Window),
}

impl Load {
    pub fn prepare(
        config: &Settings,
        senders: &[Address],
        state: PreloadedDb,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let seed = secret(config.load_seed.as_deref()?);
        if let Some(activity) = &config.activity {
            return Some(Self {
                state,
                traffic: Traffic::Recorded(activity.prepare(config, senders, strategy)),
            });
        }

        // One worker owns each disposable wallet. The process cannot reopen the run directory.
        let queues = strategy.map_collect_vec(0..senders.len(), |index| {
            let wallet = wallet(&seed, index);
            assert_eq!(wallet.address(), senders[index]);
            let trader = index as u64;

            (0..config.rounds)
                .map(|step| {
                    // Prioritize early steps so every wallet opens before steady traffic.
                    sign(
                        &wallet,
                        config.workload.call(trader, step as u64),
                        step as u64,
                        (config.rounds - step) as u128,
                    )
                })
                .collect::<VecDeque<_>>()
        });
        Some(Self {
            state,
            traffic: Traffic::Uniform(senders.iter().copied().zip(queues).collect()),
        })
    }

    pub fn start(&mut self, pool: &MempoolHandle, strategy: &impl Strategy, budget: usize) {
        // The admission mirror grows with the validator's decoded state.
        self.state.reserve_storage(budget);

        // Submit the first offers against genesis.
        match &mut self.traffic {
            Traffic::Uniform(queues) => {
                let first = queues.values().map(|q| q[0].clone()).collect::<Vec<_>>();
                submit(pool, strategy, &self.state, 0, &first);
            }
            Traffic::Recorded(window) => {
                let ready = window.release(std::iter::empty());
                submit_prefixes(pool, strategy, &self.state, 0, window, ready);
            }
        }
    }

    pub fn advance(
        &mut self,
        pool: &MempoolHandle,
        strategy: &impl Strategy,
        block: &FinalizedBlock,
        refill: bool,
    ) {
        // Publish only after both the queue and the applied view advance.
        assert_eq!(block.senders.len(), block.transactions.len());
        let applied = block.senders.iter().zip(&block.transactions);
        let state = &mut self.state;
        let time = block.header.timestamp;
        let update = || state.apply_diff_with_strategy(&block.diff, strategy);
        match &mut self.traffic {
            Traffic::Recorded(window) if !refill => {
                strategy.join(update, || window.acknowledge(applied));
            }
            Traffic::Uniform(queues) => {
                let ((), next) = strategy.join(update, || {
                    let mut next = Vec::with_capacity(block.transactions.len());
                    for (sender, raw) in applied {
                        let queue = queues.get_mut(sender).expect("funded wallet");
                        assert_eq!(queue.pop_front().as_ref(), Some(raw));
                        if let Some(raw) = queue.front() {
                            next.push(raw.clone());
                        }
                    }
                    next
                });
                submit(pool, strategy, state, time, &next);
            }
            Traffic::Recorded(window) => {
                let ((), ready) = strategy.join(update, || window.release(applied));
                submit_prefixes(pool, strategy, state, time, window, ready);
            }
        }
    }

    pub fn drained(&self) -> bool {
        match &self.traffic {
            Traffic::Uniform(queues) => queues.values().all(VecDeque::is_empty),
            Traffic::Recorded(window) => window.drained(),
        }
    }
}

pub(super) fn sign(wallet: &Wallet, call: Call, nonce: u64, tip: u128) -> Bytes {
    // Wallets open before normal calls. Every subsequent payment signs
    // a distinct cursor even when several calls share a block.
    let tx = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender: wallet.address(),
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce,
        max_priority_fee_per_gas: tip,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 4,
        gas_limit: if nonce == 0 { OPEN_GAS } else { call.gas },
        to: TxKind::Call(call.target),
        value: call.value,
        data: call.data,
        access_list: call.access_list,
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: vec![],
    };
    wallet
        .payment(tx, 1, nonce, |r| {
            assert_eq!(r.position, nonce);
            true
        })
        .expect("reserved signing position")
        .encode_2718()
}

fn submit(
    pool: &MempoolHandle,
    strategy: &impl Strategy,
    state: &PreloadedDb,
    time: u64,
    raws: &[Bytes],
) {
    strategy.map_collect_vec(raws.chunks(16), |chunk| {
        let admitted = pool.submit_batch_with_db(chunk, state, time, &Sequential);
        assert_eq!(admitted.len(), chunk.len());
        for result in admitted {
            result.expect("state-backed admission");
        }
    });
}

pub(super) fn submit_prefixes(
    pool: &MempoolHandle,
    strategy: &impl Strategy,
    state: &PreloadedDb,
    time: u64,
    window: &mut Window,
    mut prefixes: Vec<Offer>,
) {
    // Keep dependent nonces on the same worker. Independent wallets
    // can share a signature verification batch.
    let mut singles = Vec::with_capacity(prefixes.len());
    prefixes.retain_mut(|prefix| {
        if prefix.prior.is_none() && prefix.raws.len() == 1 {
            singles.push(prefix.raws.pop().unwrap());
            return false;
        }
        true
    });
    let ((), deferred) = strategy.join(
        || submit(pool, strategy, state, time, &singles),
        || {
            strategy.map_collect_vec(prefixes, |Offer { prior, raws }| {
                // A delayed receipt can leave the local snapshot behind the
                // pool. Wait for it before checking a long dependent suffix.
                let prior = prior.map(|(sender, oldest)| (sender, keccak256(oldest)));
                if let Some((sender, hash)) = prior
                    && pool.pending_tx(hash).is_none()
                {
                    return Some((sender, raws.len()));
                }
                let results = pool.submit_batch_with_db(&raws, state, time, strategy);
                assert_eq!(results.len(), raws.len());
                if results.iter().all(Result::is_ok) {
                    return None;
                }

                // Finalization can prune the prefix before its receipt reaches
                // this snapshot. Only a wholly refused extension can wait.
                let (sender, hash) = prior.expect("initial payment admission");
                assert!(
                    results.iter().all(|result| matches!(
                        result,
                        Err(MempoolError::InvalidNonce | MempoolError::InvalidTransaction(_))
                    )) && pool.pending_tx(hash).is_none(),
                    "unexpected admission failure for {sender}"
                );
                Some((sender, raws.len()))
            })
        },
    );
    for (sender, count) in deferred.into_iter().flatten() {
        window.defer(sender, count);
    }
}
