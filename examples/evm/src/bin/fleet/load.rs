//! Closed-loop EVM transactions. Presigning finishes before the network barrier.
//! Each wallet has one outstanding payment and is refilled only after finality.

use super::{
    config::{Settings, secret, wallet},
    workload::Call,
};
use alloy_primitives::{Address, Bytes, TxKind};
use commonware_evm::{
    FinalizedBlock, MempoolHandle,
    rules::{AaAuthMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative},
    state::PreloadedDb,
};
use commonware_parallel::{Sequential, Strategy};
use std::collections::{HashMap, VecDeque};

pub const OPEN_GAS: u64 = 2_000_000;

pub struct Load {
    state: PreloadedDb,
    queues: HashMap<Address, VecDeque<Bytes>>,
}

impl Load {
    pub fn prepare(
        config: &Settings,
        senders: &[Address],
        state: PreloadedDb,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let seed = secret(config.load_seed.as_deref()?);

        // One worker owns each disposable wallet. The process cannot reopen the run directory.
        let queues = strategy.map_collect_vec(0..senders.len(), |index| {
            let wallet = wallet(&seed, index);
            assert_eq!(wallet.address(), senders[index]);
            let trader = index as u64;
            let mut reserved = 0;
            (0..config.rounds)
                .map(|step| {
                    // Prioritize early steps so every wallet opens before steady traffic.
                    let Call {
                        target,
                        value,
                        data,
                        access_list,
                        gas,
                    } = config.workload.call(trader, step as u64);
                    let tx = TxAaNative {
                        chain_id: DEFAULT_CHAIN_ID,
                        sender: wallet.address(),
                        auth_mode: AaAuthMode::Registered as u8,
                        nonce_key: 0,
                        nonce: step as u64,
                        max_priority_fee_per_gas: (config.rounds - step) as u128,
                        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 2,
                        gas_limit: if step == 0 { OPEN_GAS } else { gas },
                        to: TxKind::Call(target),
                        value,
                        data,
                        access_list,
                        access_mode: 0,
                        bootstrap_spec: Bytes::new(),
                        signers: vec![],
                    };
                    let signed = wallet
                        .payment(tx, 1, step as u64, |r| {
                            assert_eq!(r.generation, 0);
                            assert_eq!(r.position, reserved as u64);
                            reserved += 1;
                            true
                        })
                        .expect("fresh signing position");
                    signed.encode_2718()
                })
                .collect::<VecDeque<_>>()
        });
        Some(Self {
            state,
            queues: senders.iter().copied().zip(queues).collect(),
        })
    }

    pub fn start(&self, pool: &MempoolHandle, strategy: &impl Strategy) {
        let first = self
            .queues
            .values()
            .map(|q| q[0].clone())
            .collect::<Vec<_>>();
        self.submit(pool, strategy, 0, &first);
    }

    pub fn advance(
        &mut self,
        pool: &MempoolHandle,
        strategy: &impl Strategy,
        block: &FinalizedBlock,
    ) {
        self.state.apply_diff(&block.diff);

        // One outstanding request per wallet makes its queue head an exact
        // byte-for-byte witness of what entered the pool.
        assert_eq!(block.senders.len(), block.transactions.len());
        let mut next = Vec::with_capacity(block.transactions.len());
        for (sender, raw) in block.senders.iter().zip(&block.transactions) {
            let queue = self.queues.get_mut(sender).expect("funded wallet");
            assert_eq!(queue.pop_front().as_ref(), Some(raw));
            if let Some(raw) = queue.front() {
                next.push(raw.clone());
            }
        }
        self.submit(pool, strategy, block.header.timestamp, &next);
    }

    fn submit(&self, pool: &MempoolHandle, strategy: &impl Strategy, time: u64, raws: &[Bytes]) {
        // Disjoint senders allow independent admission batches, including
        // signature verification and publication to the sharded pool.
        strategy.map_collect_vec(raws.chunks(128), |chunk| {
            let admitted = pool.submit_batch_with_db(chunk, &self.state, time, &Sequential);
            assert_eq!(admitted.len(), chunk.len());
            for result in admitted {
                result.expect("state-backed admission");
            }
        });
    }

    pub fn drained(&self) -> bool {
        self.queues.values().all(VecDeque::is_empty)
    }
}
