//! Closed-loop EVM transactions. Presigning finishes before the network barrier.
//! Each lane has one outstanding payment and is refilled only after finality.

use super::{
    config::{Settings, secret, wallet},
    workload::Call,
};
use alloy_primitives::{Address, B256, Bytes, TxKind, keccak256};
use commonware_evm::{
    FinalizedBlock, MempoolHandle,
    rules::{AaAuthMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative, aa::wots::LANES},
    state::PreloadedDb,
};
use commonware_parallel::Strategy;
use std::collections::{HashMap, VecDeque};

pub const OPEN_GAS: u64 = 600_000;

pub struct Load {
    state: PreloadedDb,
    queues: Vec<VecDeque<Bytes>>,
    pending: HashMap<B256, usize>,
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
            std::array::from_fn::<_, LANES, _>(|lane| {
                let trader = (index * LANES + lane) as u64;
                let mut reserved = 0;
                (0..config.rounds)
                    .map(|step| {
                        // Prioritize early steps so every lane opens before steady traffic.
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
                            auth_mode: AaAuthMode::WotsC as u8,
                            nonce_key: 0,
                            nonce: 0,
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
                            .payment(tx, 1, lane as u8, step as u64, |r| {
                                assert_eq!(r.generation, 0);
                                assert_eq!(r.position, (reserved * LANES + lane) as u64);
                                reserved += 1;
                                true
                            })
                            .expect("fresh signing position");
                        signed.encode_2718()
                    })
                    .collect::<VecDeque<_>>()
            })
        });
        Some(Self {
            state,
            queues: queues.into_iter().flatten().collect(),
            pending: HashMap::new(),
        })
    }

    pub fn start(&mut self, pool: &MempoolHandle, strategy: &impl Strategy) {
        self.submit(pool, strategy, 0, (0..self.queues.len()).collect());
    }

    pub fn advance(
        &mut self,
        pool: &MempoolHandle,
        strategy: &impl Strategy,
        block: &FinalizedBlock,
    ) {
        self.state.apply_diff(&block.diff);

        // Match each byte string to the exact request admitted by the public mempool.
        let lanes = block
            .transactions
            .iter()
            .map(|raw| {
                self.pending
                    .remove(&keccak256(raw))
                    .expect("unsubmitted or duplicate transaction")
            })
            .collect();
        self.submit(pool, strategy, block.header.timestamp, lanes);
    }

    fn submit(
        &mut self,
        pool: &MempoolHandle,
        strategy: &impl Strategy,
        time: u64,
        lanes: Vec<usize>,
    ) {
        let batch = lanes
            .into_iter()
            .filter_map(|i| self.queues[i].pop_front().map(|raw| (i, raw)))
            .collect::<Vec<_>>();
        let admitted = strategy.map_collect_vec(batch, |(i, raw)| {
            let hash = pool
                .submit_raw_tx_with_db(raw, &self.state, time)
                .expect("state-backed admission");
            (hash, i)
        });
        for (hash, i) in admitted {
            assert!(self.pending.insert(hash, i).is_none());
        }
    }

    pub fn drained(&self) -> bool {
        self.pending.is_empty() && self.queues.iter().all(VecDeque::is_empty)
    }
}
