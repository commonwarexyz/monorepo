//! Replay ordered activity with fresh wallet keys.
//!
//! Each little-endian row is eight bytes.
//!
//! ```text
//!               u32               i32
//! transfer   sender index    recipient index
//! order      trader index    +market (buy) or -market (sell)
//! ```
//!
//! Wallets are zero-based. Markets start at one. No address from a
//! recorded transaction is used as a signing key.

use super::{
    config::{Settings, secret, wallet},
    load::sign,
    workload::{Call, Workload},
};
use alloy_primitives::{Address, Bytes, hex};
use commonware_evm::MempoolConfig;
use commonware_parallel::Strategy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Clone, Serialize, Deserialize)]
pub struct Activity {
    pub wallets: usize,
    pub count: usize,
    pub markets: usize,
    window: usize,
    pub rows: Option<String>,
}

fn records(input: &[u8]) -> impl Iterator<Item = (usize, i32)> {
    let (rows, extra) = input.as_chunks::<8>();
    assert!(extra.is_empty(), "truncated activity row");
    rows.iter().map(|row| {
        let (sender, target) = row.split_first_chunk::<4>().unwrap();
        (
            u32::from_le_bytes(*sender) as usize,
            i32::from_le_bytes(target.try_into().unwrap()),
        )
    })
}

impl Activity {
    pub fn load(workload: Workload, data: &[u8], window: usize) -> Self {
        let count = data.len() / 8;
        assert!(count > 0 && (1..=MempoolConfig::default().max_txs).contains(&window));

        // Check all indexes before allocating a wallet or market per ID.
        let mut used = vec![false; count];
        let mut wallets = 0;
        let mut markets = 0;
        let mut destination = 0;
        for (from, to) in records(data) {
            assert!(from < count, "sender outside the recorded wallet range");
            used[from] = true;
            wallets = wallets.max(from + 1);
            match workload {
                Workload::Transfer => {
                    let recipient = usize::try_from(to).expect("negative recipient");
                    assert_ne!(from, recipient);
                    destination = destination.max(recipient);
                }
                Workload::Clob => {
                    let market = to.unsigned_abs() as usize;
                    assert!((1..=count).contains(&market));
                    markets = markets.max(market);
                }
            }
        }
        assert!(destination < wallets && used[..wallets].iter().all(|x| *x));
        Self {
            wallets,
            count,
            markets,
            window,
            rows: Some(hex::encode(data)),
        }
    }

    pub fn prepare(
        &self,
        config: &Settings,
        addresses: &[Address],
        strategy: &impl Strategy,
    ) -> Window {
        let seed = secret(config.load_seed.as_deref().expect("load generator"));
        let wallets = strategy.map_collect_vec(0..self.wallets, |i| {
            let wallet = wallet(&seed, i);
            assert_eq!(wallet.address(), addresses[i]);
            wallet
        });

        // Open every wallet using the real transaction handler. Wait for the
        // last opening to finalize before submitting any of the recorded calls.
        let mut signed = strategy.map_collect_vec(&wallets, |owner| {
            (
                owner.address(),
                sign(owner, Call::opening(owner.address()), 0, 1),
            )
        });

        // Reserve a distinct position for each row in source order before
        // signing. A hot wallet may appear thousands of times in one trace.
        let data = hex::decode(self.rows.as_ref().expect("leader activity")).expect("activity hex");
        let mut cursors = vec![0u64; wallets.len()];
        let mut positions = HashSet::new();
        let requests = records(&data)
            .map(|(from, to)| {
                cursors[from] += 1;
                let first = matches!(config.workload, Workload::Clob)
                    && positions.insert((from, to.unsigned_abs()));
                (from, to, cursors[from], first)
            })
            .collect::<Vec<_>>();
        assert_eq!(requests.len(), self.count);
        assert!(cursors.iter().all(|n| *n > 0));
        drop(data);
        drop(positions);
        let calls = strategy.map_collect_vec(requests, |(from, to, nonce, first)| {
            let owner = &wallets[from];
            let call = match config.workload {
                Workload::Transfer => Call::transfer(addresses[to as usize]),
                Workload::Clob => Call::order(
                    from as u64,
                    nonce,
                    u64::from(to.unsigned_abs()),
                    to > 0,
                    first,
                ),
            };
            (owner.address(), sign(owner, call, nonce, 1))
        });
        signed.extend(calls);
        Window::new(signed.into(), self.wallets, self.window)
    }
}

#[derive(Default)]
struct Sender {
    queued: VecDeque<Bytes>,
    submitted: usize,
}

/// A contiguous extension of one wallet's pending payments. The oldest
/// pending payment identifies a prefix that can retire during admission.
#[derive(Debug, PartialEq)]
pub struct Offer {
    pub prior: Option<(Address, Bytes)>,
    pub raws: Vec<Bytes>,
}

/// Keep one submitted prefix per wallet. Only an applied receipt releases
/// a place in the window. The mempool decides which calls share a block.
///
/// ```text
/// source     A1  A2  B1  A3  C1  ...
/// window    [A1  A2  B1]             submit A1,A2 and B1
/// B1 lands  [A1  A2  A3]             wait for a receipt from A
/// A1 lands  [A2  A3  C1]             extend A2 with A3 and submit C1
/// ```
pub struct Window {
    source: VecDeque<(Address, Bytes)>,
    active: HashMap<Address, Sender>,
    ready: Vec<Address>,
    openings: usize,
    outstanding: usize,
    capacity: usize,
}

impl Window {
    fn new(source: VecDeque<(Address, Bytes)>, openings: usize, capacity: usize) -> Self {
        Self {
            source,
            active: HashMap::new(),
            ready: Vec::new(),
            openings,
            outstanding: 0,
            capacity,
        }
    }

    pub fn drained(&self) -> bool {
        self.source.is_empty() && self.active.is_empty()
    }

    /// Retire a block's exact signed bytes. A later refill can use all
    /// receipts that arrived while the last offers were being checked.
    pub fn acknowledge<'a>(&mut self, applied: impl Iterator<Item = (&'a Address, &'a Bytes)>) {
        for (sender, raw) in applied {
            let lane = self.active.get_mut(sender).expect("submitted wallet");
            assert_eq!(lane.queued.pop_front().as_ref(), Some(raw));
            lane.submitted -= 1;
            self.outstanding -= 1;
            self.openings = self.openings.saturating_sub(1);
            if lane.queued.is_empty() {
                self.active.remove(sender);
            } else {
                self.ready.push(*sender);
            }
        }
    }

    pub fn release<'a>(
        &mut self,
        applied: impl Iterator<Item = (&'a Address, &'a Bytes)>,
    ) -> Vec<Offer> {
        self.acknowledge(applied);
        let mut ready = std::mem::take(&mut self.ready);

        // Fill from the original sequence, keeping the two phases separate.
        let remaining = if self.openings > 0 {
            self.openings - self.outstanding
        } else {
            self.source.len()
        };
        let take = remaining.min(self.capacity - self.outstanding);
        for (sender, raw) in self.source.drain(..take) {
            let lane = self.active.entry(sender).or_default();
            if lane.queued.is_empty() {
                ready.push(sender);
            }
            lane.queued.push_back(raw);
        }
        self.outstanding += take;

        // Each receipt frees a place at the tail. Multiple receipts from
        // the same wallet produce just one extension of its current prefix.
        let max = MempoolConfig::default().max_txs_per_sender;
        ready
            .into_iter()
            .filter_map(|sender| {
                let lane = self.active.get_mut(&sender)?;
                let end = lane.queued.len().min(max);
                if end == lane.submitted {
                    return None;
                }
                let prior = (lane.submitted != 0).then(|| (sender, lane.queued[0].clone()));
                let raws = lane.queued.range(lane.submitted..end).cloned().collect();
                lane.submitted = end;
                Some(Offer { prior, raws })
            })
            .collect()
    }

    /// Wait for the retired prefix's receipt before offering the same bytes again.
    pub fn defer(&mut self, sender: Address, count: usize) {
        let lane = self.active.get_mut(&sender).expect("outstanding wallet");
        assert!(count < lane.submitted);
        lane.submitted -= count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::wallet,
        load::{OPEN_GAS, submit_prefixes},
    };
    use alloy_consensus::transaction::Recovered;
    use alloy_primitives::{B256, U256};
    use commonware_cryptography::{Secret, Signer as _, ed25519};
    use commonware_evm::{
        GenesisAccount, Mempool, MempoolHandle,
        parallel::{BlockExecution, execute_parallel},
        rules::{
            CwBlockEnv, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, FeePolicy,
            StaticCommitteePolicy, TxAaNative, evm::STATE_GAS_PER_BYTE,
        },
        state::{PreloadedDb, build_genesis_alloc},
    };
    use commonware_parallel::Sequential;
    use commonware_utils::ordered::Set;
    use std::{collections::BTreeMap, sync::Arc};

    fn replay(db: &PreloadedDb, height: u64, raws: &[Bytes]) -> BlockExecution {
        let validators =
            Set::try_from(vec![ed25519::PrivateKey::from_seed(1).public_key()]).unwrap();
        let staking = StaticCommitteePolicy::new(validators);

        let txs = raws
            .iter()
            .cloned()
            .map(|raw| {
                let sender = TxAaNative::decode_2718(&raw).unwrap().sender;
                (raw, sender)
            })
            .collect::<Vec<_>>();
        let out = execute_parallel(
            DEFAULT_CHAIN_ID,
            &staking,
            FeePolicy::default(),
            &Sequential,
            Arc::new(db.clone_isolated()),
            height,
            B256::repeat_byte(7),
            1,
            2 * OPEN_GAS,
            DEFAULT_BASE_FEE,
            Address::ZERO,
            CwBlockEnv {
                epoch: 0,
                state_gas_per_byte: STATE_GAS_PER_BYTE,
            },
            &txs,
            |raw, sender| {
                Ok(Recovered::new_unchecked(
                    CwTxEnvelope::from(TxAaNative::decode_2718(raw).unwrap()),
                    sender,
                ))
            },
        )
        .unwrap();
        assert_eq!(out.receipts.len(), txs.len());
        for receipt in &out.receipts {
            assert!(
                receipt.status,
                "call failed at height {height} after {} gas",
                receipt.cumulative_gas_used
            );
        }
        out
    }

    #[test]
    fn a_retired_prefix_waits_for_its_receipt_before_resubmission() {
        // Fund the sender and recipient as in the transfer recording.
        let owner = wallet(&Secret::new([9; 32]), 0);
        let a = owner.address();
        let dest = Address::repeat_byte(9);
        let alloc = [a, dest]
            .map(|address| {
                (
                    address,
                    GenesisAccount {
                        balance: U256::from(10u128.pow(23)),
                        ..Default::default()
                    },
                )
            })
            .into_iter()
            .collect();
        let mut db = PreloadedDb::from_genesis_alloc(
            &build_genesis_alloc(&alloc, &[], &[]),
            Default::default(),
        );

        // Open the account and admit two consecutive payments.
        let opening = sign(&owner, Call::opening(a), 0, 1);
        db.apply_diff(&replay(&db, 1, &[opening]).diff);
        let raws = [1, 2, 3].map(|n| sign(&owner, Call::transfer(dest), n, 1));
        let pool = Arc::new(Mempool::new(MempoolConfig {
            state_gas_per_byte: STATE_GAS_PER_BYTE,
            ..Default::default()
        }));
        let handle = MempoolHandle::new(Arc::clone(&pool));
        let mut window = Window::new(raws.iter().cloned().map(|raw| (a, raw)).collect(), 0, 2);
        let initial = window.release(std::iter::empty());
        submit_prefixes(&handle, &Sequential, &db, 1, &mut window, initial);
        assert_eq!(handle.pending_nonce(a, 0), Some(3));

        // The pool has retired both payments. The generator has observed
        // only the first receipt, so neither source can supply the third key.
        let first = replay(&db, 2, &raws[..1]);
        db.apply_diff(&first.diff);
        let second = replay(&db, 3, &raws[1..2]);
        pool.prune_nonces(&second.committed_nonces);
        let stale = window.release([(&a, &raws[0])].into_iter());
        assert_eq!(stale[0].raws, raws[2..]);
        submit_prefixes(&handle, &Sequential, &db, 1, &mut window, stale);
        assert_eq!(handle.pending_nonce(a, 0), None);

        // The next receipt restores the same signed request, exactly once.
        db.apply_diff(&second.diff);
        let current = window.release([(&a, &raws[1])].into_iter());
        assert_eq!(current[0].raws, raws[2..]);
        submit_prefixes(&handle, &Sequential, &db, 1, &mut window, current);
        assert_eq!(handle.pending_nonce(a, 0), Some(4));
    }

    #[test]
    fn release_waits_for_last_opening_then_extends_the_confirmed_wallet() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let raw = |i| Bytes::from(vec![i]);
        let fresh = |raws| Offer { prior: None, raws };
        let source = VecDeque::from([
            (a, raw(0)),
            (b, raw(1)),
            (a, raw(2)),
            (a, raw(3)),
            (b, raw(4)),
            (a, raw(5)),
        ]);
        let mut window = Window::new(source, 2, 3);

        // Both wallets must open before the first burst.
        assert_eq!(
            window.release(std::iter::empty()),
            [fresh(vec![raw(0)]), fresh(vec![raw(1)])]
        );
        assert!(window.release([(&b, &raw(1))].into_iter()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(0))].into_iter()),
            [fresh(vec![raw(2), raw(3)]), fresh(vec![raw(4)])]
        );

        // A receipt from A releases its third request while the second is pending.
        assert!(window.release([(&b, &raw(4))].into_iter()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(2))].into_iter()),
            [Offer {
                prior: Some((a, raw(3))),
                raws: vec![raw(5)]
            }]
        );

        // The pending payment retired before admission. Retry once its
        // receipt advances the sender's snapshot, preserving the signature.
        window.defer(a, 1);
        assert!(window.release(std::iter::empty()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(3))].into_iter()),
            [fresh(vec![raw(5)])]
        );
        assert!(window.release([(&a, &raw(5))].into_iter()).is_empty());
        assert!(window.drained());
    }

    #[test]
    fn queued_receipts_release_one_extension_against_the_latest_prefix() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let raw = |i| Bytes::from(vec![i]);
        let source = VecDeque::from([
            (a, raw(0)),
            (a, raw(1)),
            (b, raw(2)),
            (a, raw(3)),
            (b, raw(4)),
        ]);
        let mut window = Window::new(source, 0, 3);
        let opened = window.release(std::iter::empty());
        assert_eq!(opened[0].raws, [raw(0), raw(1)]);
        assert_eq!(opened[1].raws, [raw(2)]);

        // A still has a pending payment. B has none after the next block.
        window.acknowledge([(&a, &raw(0))].into_iter());
        let next = window.release([(&b, &raw(2))].into_iter());
        assert_eq!(
            next,
            [
                Offer {
                    prior: Some((a, raw(1))),
                    raws: vec![raw(3)]
                },
                Offer {
                    prior: None,
                    raws: vec![raw(4)]
                },
            ]
        );

        // Receipt processing is independent of the number of refills.
        window.acknowledge([(&a, &raw(1)), (&b, &raw(4))].into_iter());
        assert!(window.release([(&a, &raw(3))].into_iter()).is_empty());
        assert!(window.drained());
    }

    #[test]
    fn a_receipt_can_make_room_for_another_request_from_the_same_wallet() {
        let a = Address::repeat_byte(1);
        let raw = |i| Bytes::from(vec![i]);
        let source = (0..4).map(|i| (a, raw(i))).collect();
        let mut window = Window::new(source, 0, 2);
        let initial = window.release(std::iter::empty());
        assert_eq!(initial[0].raws, [raw(0), raw(1)]);

        // Leave the second request pending and submit only the new tail.
        let extend = window.release([(&a, &raw(0))].into_iter());
        assert_eq!(extend.len(), 1);
        assert_eq!(extend[0].prior, Some((a, raw(1))));
        assert_eq!(extend[0].raws, [raw(2)]);

        // One block can consume the entire prefix. Its two receipts
        // release the remaining request only once.
        let next = window.release([(&a, &raw(1)), (&a, &raw(2))].into_iter());
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].prior, None);
        assert_eq!(next[0].raws, [raw(3)]);
    }

    #[test]
    fn recorded_calls_pay_for_cold_state_and_use_real_wots_prefixes() {
        // One trader switches pools. Another takes the opposite side.
        let seed = Secret::new([8; 32]);
        let owners = [wallet(&seed, 0), wallet(&seed, 1)];
        let mut alloc = BTreeMap::new();
        for w in &owners {
            alloc.insert(
                w.address(),
                GenesisAccount {
                    balance: U256::from(10u128.pow(23)),
                    ..Default::default()
                },
            );
        }
        let rows = [(0u32, 1i32), (0, -2), (1, -1)]
            .map(|(i, t)| [i.to_le_bytes(), t.to_le_bytes()].concat())
            .concat();
        let profile = Activity::load(Workload::Clob, &rows, 3);
        assert_eq!((profile.wallets, profile.markets, profile.count), (2, 2, 3));
        Workload::Clob.install(&mut alloc, 2, Some(&profile));
        let mut db = PreloadedDb::from_genesis_alloc(
            &build_genesis_alloc(&alloc, &[], &[]),
            Default::default(),
        );
        let pool = Mempool::new(MempoolConfig {
            state_gas_per_byte: STATE_GAS_PER_BYTE,
            ..Default::default()
        });

        // Replay opening, order and transfer blocks with the normal rules.
        let open = owners
            .iter()
            .map(|owner| sign(owner, Call::opening(owner.address()), 0, 1))
            .collect();
        let orders = vec![
            sign(&owners[0], Call::order(0, 1, 1, true, true), 1, 1),
            sign(&owners[0], Call::order(0, 2, 2, false, true), 2, 1),
            sign(&owners[1], Call::order(1, 1, 1, false, true), 1, 1),
        ];
        let transfer = vec![sign(&owners[1], Call::transfer(owners[0].address()), 2, 1)];
        for (i, raws) in [open, orders, transfer].into_iter().enumerate() {
            for result in pool.submit_batch_with_db(&raws, &db, 1, &Sequential) {
                result.expect("admission");
            }
            let out = replay(&db, i as u64 + 1, &raws);
            for r in &out.receipts {
                assert_eq!(r.logs.len(), usize::from(i == 1));
            }
            pool.prune_nonces(&out.committed_nonces);
            db.apply_diff(&out.diff);
        }
    }
}
