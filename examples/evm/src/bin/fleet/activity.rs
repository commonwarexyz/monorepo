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
    config::wallet,
    load::{MAX_BATCH, Payment, prepare_payment},
    workload::{Call, Workload},
};
use alloy_primitives::{Address, Bytes, hex};
use commonware_cryptography::Secret;
use commonware_evm::MempoolConfig;
use commonware_parallel::Strategy;
use commonware_utils::NZUsize;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    num::NonZeroUsize,
};

// Bound the work between offers to wallets that just received a receipt.
const ROWS_PER_BATCH: usize = 16_384;

#[derive(Clone, Serialize, Deserialize)]
pub struct Activity {
    pub wallets: usize,
    pub count: usize,
    pub markets: usize,
    window: usize,
    per_sender: NonZeroUsize,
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
    pub fn load(
        workload: Workload,
        data: &[u8],
        window: usize,
        per_sender: Option<NonZeroUsize>,
    ) -> Self {
        let count = data.len() / 8;
        assert!(count > 0 && window > 0);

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
            window: window.min(count),
            per_sender: per_sender
                .unwrap_or_else(|| NZUsize!(MempoolConfig::default().max_txs_per_sender)),
            rows: Some(hex::encode(data)),
        }
    }

    /// Size the replay pool for outstanding calls and one registration per
    /// validator. The generator uses the same per-wallet limit as the pool.
    pub fn mempool(&self, validators: usize) -> MempoolConfig {
        let mut pool = MempoolConfig::default();
        let bytes_per_call = pool.max_bytes.div_ceil(pool.max_txs);
        let calls = self.window.min(self.count);
        let bytes = calls
            .checked_mul(bytes_per_call)
            .expect("replay byte budget");
        let entries = calls.checked_add(validators).expect("replay queue size");
        pool.max_bytes = pool.max_bytes.max(bytes);
        pool.max_txs = pool.max_txs.max(entries);
        pool.max_txs_per_sender = self.per_sender.get();
        pool
    }

    pub fn prepare(
        &self,
        workload: Workload,
        seed: &Secret<[u8; 32]>,
        addresses: &[Address],
        strategy: &impl Strategy,
        trusted_relay: bool,
    ) -> Window {
        let wallets = strategy.map_collect_vec(0..self.wallets, |i| {
            let wallet = wallet(seed, i);
            assert_eq!(wallet.address(), addresses[i]);
            wallet
        });

        // Open every wallet using the real transaction handler. Wait for the
        // last opening to finalize before submitting any of the recorded calls.
        let mut signed = strategy.map_collect_vec(&wallets, |owner| {
            (
                owner.address(),
                prepare_payment(owner, Call::opening(owner.address()), 0, 1, trusted_relay),
            )
        });

        // Reserve a distinct position for each row in source order before
        // signing. A hot wallet may appear thousands of times in one trace.
        let data =
            hex::decode(self.rows.as_ref().expect("generator activity")).expect("activity hex");
        let mut cursors = vec![0u64; wallets.len()];
        let mut positions = HashSet::new();
        let requests = records(&data)
            .map(|(from, to)| {
                cursors[from] += 1;
                let first = matches!(workload, Workload::Clob)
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
            let call = match workload {
                Workload::Transfer => Call::transfer(addresses[to as usize]),
                Workload::Clob => Call::order(
                    from as u64,
                    nonce,
                    u64::from(to.unsigned_abs()),
                    to > 0,
                    first,
                ),
            };
            (
                owner.address(),
                prepare_payment(owner, call, nonce, 1, trusted_relay),
            )
        });
        signed.extend(calls);
        Window::new(
            signed.into(),
            self.wallets,
            self.window,
            self.per_sender.get(),
        )
    }
}

#[derive(Default)]
struct Sender {
    queued: VecDeque<Payment>,
    submitted: usize,
    awaiting_reply: bool,
}

/// A contiguous group of payments. Only a wallet with an outstanding
/// prefix can have a suffix deferred while that prefix retires.
#[derive(Debug, PartialEq)]
pub struct Offer {
    pub sender: Address,
    pub prior: usize,
    pub(super) payments: Vec<Payment>,
}

/// Keep one submitted prefix per wallet. Only an applied receipt releases
/// a place in the window. The mempool decides which calls share a block.
///
/// ```text
/// source     A1  A2  B1  A3  C1  ...
/// window    [A1  A2  B1]             submit A1,A2 and B1
/// B1 lands  [A1  A2  A3]             extend A2 with A3
/// A1 lands  [A2  A3  C1]             submit C1
/// ```
pub struct Window {
    source: VecDeque<(Address, Payment)>,
    active: HashMap<Address, Sender>,
    ready: Vec<Address>,
    openings: usize,
    outstanding: usize,
    capacity: usize,
    per_sender: usize,
}

impl Window {
    fn new(
        source: VecDeque<(Address, Payment)>,
        openings: usize,
        capacity: usize,
        per_sender: usize,
    ) -> Self {
        Self {
            source,
            active: HashMap::new(),
            ready: Vec::new(),
            openings,
            outstanding: 0,
            capacity,
            per_sender,
        }
    }

    /// Uniform traffic starts with every queue populated. Each receipt
    /// releases exactly one payment from that same wallet.
    pub(super) fn uniform(senders: &[Address], queues: Vec<VecDeque<Payment>>) -> Self {
        assert_eq!(senders.len(), queues.len());
        let total = queues.iter().map(VecDeque::len).sum();
        let active = senders
            .iter()
            .copied()
            .zip(queues)
            .map(|(owner, queued)| {
                (
                    owner,
                    Sender {
                        queued,
                        ..Default::default()
                    },
                )
            })
            .collect();
        Self {
            source: VecDeque::new(),
            active,
            ready: senders.to_vec(),
            openings: 0,
            outstanding: total,
            capacity: total,
            per_sender: 1,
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
            let payment = lane.queued.pop_front().expect("submitted payment");
            assert_eq!(&payment.raw, raw);
            lane.submitted -= 1;
            self.outstanding -= 1;
            self.openings = self.openings.saturating_sub(1);
            if lane.awaiting_reply {
                continue;
            }
            if lane.queued.is_empty() {
                self.active.remove(sender);
            } else if lane.queued.len() > lane.submitted {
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
        let take = remaining
            .min(self.capacity - self.outstanding)
            .min(ROWS_PER_BATCH);

        // The first new row can extend a fully submitted prefix. A deferred
        // suffix still needs a receipt from its own wallet.
        for (sender, payment) in self.source.drain(..take) {
            let lane = self.active.entry(sender).or_default();
            if !lane.awaiting_reply && lane.queued.len() == lane.submitted {
                ready.push(sender);
            }
            lane.queued.push_back(payment);
        }
        self.outstanding += take;

        // A wallet can have several batches in the pool. Wait for the verdict
        // on each prefix before offering its next batch.
        let max = self.per_sender;
        ready
            .into_iter()
            .filter_map(|sender| {
                let lane = self.active.get_mut(&sender)?;
                let end = lane.queued.len().min(max).min(lane.submitted + MAX_BATCH);
                if lane.awaiting_reply || end == lane.submitted {
                    return None;
                }
                let prior = lane.submitted;
                lane.awaiting_reply = true;
                let payments = lane.queued.range(lane.submitted..end).cloned().collect();
                lane.submitted = end;
                Some(Offer {
                    sender,
                    prior,
                    payments,
                })
            })
            .collect()
    }

    /// Unlock just this wallet. Receipts can overtake replies on the submission stream.
    ///
    /// ```text
    ///   queued          A1 A2 A3
    ///   submitted       A1 A2    + A3 sent, awaiting reply
    ///   receipts        A1 A2      submitted = 1
    ///   A3 refused                 submitted = 0, offer A3 again
    /// ```
    pub fn resolve(&mut self, sender: Address, prior: usize, offered: usize, refused: usize) {
        let lane = self.active.get_mut(&sender).expect("outstanding wallet");
        assert!(lane.awaiting_reply);
        assert!(refused <= offered && refused <= lane.submitted);
        assert!(refused == 0 || prior > 0, "initial payment admission");
        let advanced = lane.submitted < prior + offered;
        lane.awaiting_reply = false;
        lane.submitted -= refused;
        if lane.queued.is_empty() {
            self.active.remove(&sender);
        } else if lane.queued.len() > lane.submitted && (refused == 0 || advanced) {
            self.ready.push(sender);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::wallet,
        load::{Batch, OPEN_GAS, accepted, groups, sign},
    };
    use alloy_consensus::transaction::Recovered;
    use alloy_primitives::{B256, U256};
    use commonware_cryptography::{Signer as _, ed25519};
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

    fn payment(raw: Bytes) -> Payment {
        Payment { raw, public: None }
    }

    fn signed_bytes(payments: &[Payment]) -> Vec<Bytes> {
        payments.iter().map(|payment| payment.raw.clone()).collect()
    }

    fn window(
        source: impl IntoIterator<Item = (Address, Bytes)>,
        openings: usize,
        capacity: usize,
        per_sender: usize,
    ) -> Window {
        Window::new(
            source
                .into_iter()
                .map(|(sender, raw)| (sender, payment(raw)))
                .collect(),
            openings,
            capacity,
            per_sender,
        )
    }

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
                state_gas_per_byte: STATE_GAS_PER_BYTE,
                require_access_lists: true,
                ..Default::default()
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
    fn a_larger_window_preserves_sender_limits_and_room_for_registrations() {
        // A short recording bounds demand even with an oversized window.
        let rows = [(0u32, 1i32), (1, 0)]
            .map(|(i, t)| [i.to_le_bytes(), t.to_le_bytes()].concat())
            .concat();
        let mut trace = Activity::load(Workload::Transfer, &rows, usize::MAX, None);
        let default = MempoolConfig::default();
        assert_eq!(trace.window, 2);
        assert_eq!(trace.mempool(4).max_txs, default.max_txs);

        // The pool admits all outstanding users alongside the epoch traffic.
        trace.count = 2 * default.max_txs;
        trace.window = trace.count;
        let pool = trace.mempool(50);
        assert_eq!(pool.max_txs, trace.window + 50);
        assert_eq!(pool.max_bytes, 2 * default.max_bytes);
        assert_eq!(pool.max_txs_per_sender, default.max_txs_per_sender);
    }

    #[test]
    fn replay_shares_the_sender_limit_with_the_validator() {
        // A single wallet has two orders ready when its opening lands.
        let rows = [0u32.to_le_bytes(), 1i32.to_le_bytes()].concat().repeat(2);
        let trace = Activity::load(Workload::Clob, &rows, 2, Some(NZUsize!(1)));
        let seed = Secret::new([6; 32]);
        let sender = wallet(&seed, 0).address();
        let mut window = trace.prepare(Workload::Clob, &seed, &[sender], &Sequential, false);
        let opening = Batch::new(window.release(std::iter::empty()));
        opening.replies.apply(vec![true], &mut window);

        // The wallet needs one receipt per order even with room in the global window.
        assert_eq!(trace.mempool(4).max_txs_per_sender, 1);
        let first = Batch::new(window.release([(&sender, &opening.payments[0].raw)].into_iter()));
        assert_eq!(first.payments.len(), 1);
        first.replies.apply(vec![true], &mut window);
        assert!(window.release(std::iter::empty()).is_empty());
        let second = Batch::new(window.release([(&sender, &first.payments[0].raw)].into_iter()));
        assert_eq!(second.payments.len(), 1);
        assert_ne!(
            signed_bytes(&first.payments),
            signed_bytes(&second.payments)
        );
    }

    #[test]
    fn replay_keeps_each_public_hint_with_the_exact_signed_payment_on_retry() {
        let rows = [0u32.to_le_bytes(), 1i32.to_le_bytes()].concat().repeat(3);
        let trace = Activity::load(Workload::Clob, &rows, 2, Some(NZUsize!(2)));
        let seed = Secret::new([6; 32]);
        let owner = wallet(&seed, 0);
        let sender = owner.address();
        let mut window = trace.prepare(Workload::Clob, &seed, &[sender], &Sequential, true);

        // The opening carries its key in the signed bytes.
        let opening = Batch::new(window.release(std::iter::empty()));
        assert_eq!(opening.payments[0].public, None);
        opening.replies.apply(vec![true], &mut window);

        // Every registered call carries the public key for its own cursor.
        let payments =
            Batch::new(window.release([(&sender, &opening.payments[0].raw)].into_iter()));
        assert_eq!(payments.payments.len(), 2);
        for (index, payment) in payments.payments.iter().enumerate() {
            let cursor = index as u64 + 1;
            assert_eq!(TxAaNative::decode_2718(&payment.raw).unwrap().nonce, cursor);
            assert_eq!(payment.public.as_ref(), Some(&owner.public_key_at(cursor)));
        }
        payments.replies.apply(vec![true; 2], &mut window);

        // The last call can be refused until the older call's receipt arrives.
        let tail = Batch::new(window.release([(&sender, &payments.payments[0].raw)].into_iter()));
        assert_eq!(tail.payments[0].public, Some(owner.public_key_at(3)));
        tail.replies.apply(vec![false], &mut window);
        assert!(window.release(std::iter::empty()).is_empty());
        let retry = Batch::new(window.release([(&sender, &payments.payments[1].raw)].into_iter()));
        assert_eq!(retry.payments, tail.payments);
    }

    #[test]
    fn one_wallet_can_fill_several_batches_in_nonce_order() {
        // The pool allows one more call than a single request can carry.
        let sender = Address::repeat_byte(1);
        let raw = |i: usize| Bytes::from(i.to_le_bytes().to_vec());
        let source = (0..MAX_BATCH + 2).map(|i| (sender, raw(i)));
        let mut window = window(source, 0, MAX_BATCH + 2, MAX_BATCH + 1);
        let first = Batch::new(window.release(std::iter::empty()));
        assert_eq!(first.payments.len(), MAX_BATCH);
        assert!(window.release(std::iter::empty()).is_empty());

        // An admission reply opens the next batch. A receipt frees a wallet slot.
        first.replies.apply(vec![true; MAX_BATCH], &mut window);
        let next = Batch::new(window.release(std::iter::empty()));
        assert_eq!(signed_bytes(&next.payments), [raw(MAX_BATCH)]);
        next.replies.apply(vec![true], &mut window);
        assert!(window.release(std::iter::empty()).is_empty());
        let last = Batch::new(window.release([(&sender, &first.payments[0].raw)].into_iter()));
        assert_eq!(signed_bytes(&last.payments), [raw(MAX_BATCH + 1)]);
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
        let pool = Arc::new(Mempool::with_rules(
            MempoolConfig::default(),
            DEFAULT_CHAIN_ID,
            commonware_evm::Fork {
                state_gas_per_byte: STATE_GAS_PER_BYTE,
                ..Default::default()
            },
        ));
        let handle = MempoolHandle::new(Arc::clone(&pool));
        let submit = |window: &mut Window, db: &PreloadedDb, offers| {
            let batch = Batch::new(offers);
            let results =
                handle.submit_batch_with_db(&signed_bytes(&batch.payments), db, 1, &Sequential);
            batch.replies.apply(accepted(results), window);
        };
        let mut window = window(raws.iter().cloned().map(|raw| (a, raw)), 0, 2, 2);
        let initial = window.release(std::iter::empty());
        submit(&mut window, &db, initial);
        assert_eq!(handle.pending_nonce(a, 0), Some(3));

        // The pool has retired both payments. The generator has observed
        // only the first receipt, so neither source can supply the third key.
        let first = replay(&db, 2, &raws[..1]);
        db.apply_diff(&first.diff);
        let second = replay(&db, 3, &raws[1..2]);
        pool.prune_nonces(&second.committed_nonces);
        let stale = window.release([(&a, &raws[0])].into_iter());
        assert_eq!(signed_bytes(&stale[0].payments), raws[2..]);
        submit(&mut window, &db, stale);
        assert_eq!(handle.pending_nonce(a, 0), None);

        // The next receipt restores the same signed request, exactly once.
        db.apply_diff(&second.diff);
        let current = window.release([(&a, &raws[1])].into_iter());
        assert_eq!(signed_bytes(&current[0].payments), raws[2..]);
        submit(&mut window, &db, current);
        assert_eq!(handle.pending_nonce(a, 0), Some(4));
    }

    #[test]
    fn any_receipt_can_extend_a_pending_wallet_after_opening() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let raw = |i| Bytes::from(vec![i]);
        let fresh = |sender, raws: Vec<Bytes>| Offer {
            sender,
            prior: 0,
            payments: raws.into_iter().map(payment).collect(),
        };
        let source = VecDeque::from([
            (a, raw(0)),
            (b, raw(1)),
            (a, raw(2)),
            (a, raw(3)),
            (b, raw(4)),
            (a, raw(5)),
        ]);
        let mut window = window(source, 2, 3, 3);

        // Both wallets must open before the first burst.
        assert_eq!(
            window.release(std::iter::empty()),
            [fresh(a, vec![raw(0)]), fresh(b, vec![raw(1)])]
        );
        window.resolve(a, 0, 1, 0);
        window.resolve(b, 0, 1, 0);
        assert!(window.release([(&b, &raw(1))].into_iter()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(0))].into_iter()),
            [fresh(a, vec![raw(2), raw(3)]), fresh(b, vec![raw(4)])]
        );

        window.resolve(a, 0, 2, 0);
        window.resolve(b, 0, 1, 0);

        // B frees a place. A can extend its pending prefix before either
        // payment from A has a receipt.
        assert_eq!(
            window.release([(&b, &raw(4))].into_iter()),
            [Offer {
                sender: a,
                prior: 2,
                payments: vec![payment(raw(5))]
            }]
        );

        // If admission lost the oldest payment, wait for its receipt.
        window.resolve(a, 2, 1, 1);
        assert!(window.release(std::iter::empty()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(2))].into_iter()),
            [Offer {
                sender: a,
                prior: 1,
                payments: vec![payment(raw(5))]
            }]
        );

        // The pending payment retired before admission. Retry once its
        // receipt advances the sender's snapshot, preserving the signature.
        window.resolve(a, 1, 1, 1);
        assert!(window.release(std::iter::empty()).is_empty());
        assert_eq!(
            window.release([(&a, &raw(3))].into_iter()),
            [fresh(a, vec![raw(5)])]
        );
        window.resolve(a, 0, 1, 0);
        assert!(window.release([(&a, &raw(5))].into_iter()).is_empty());
        assert!(window.drained());
    }

    #[test]
    fn a_uniform_receipt_releases_only_its_own_wallet() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let raw = |i| Bytes::from(vec![i]);
        let mut window = Window::uniform(
            &[a, b],
            vec![
                VecDeque::from([raw(1), raw(2)].map(payment)),
                VecDeque::from([raw(3), raw(4)].map(payment)),
            ],
        );

        // An early receipt from B cannot release A's next payment.
        let batch = Batch::new(window.release(std::iter::empty()));
        assert_eq!(signed_bytes(&batch.payments), [raw(1), raw(3)]);
        batch.replies.apply(vec![true, true], &mut window);
        let batch = Batch::new(window.release([(&b, &raw(3))].into_iter()));
        assert_eq!(signed_bytes(&batch.payments), [raw(4)]);
        batch.replies.apply(vec![true], &mut window);
        let batch = Batch::new(window.release([(&b, &raw(4)), (&a, &raw(1))].into_iter()));
        assert_eq!(signed_bytes(&batch.payments), [raw(2)]);
        batch.replies.apply(vec![true], &mut window);
        window.acknowledge([(&a, &raw(2))].into_iter());
        assert!(window.drained());
    }

    #[test]
    fn batch_boundaries_preserve_whole_wallet_offers() {
        let offer = |n| Offer {
            sender: Address::repeat_byte(n as u8),
            prior: 0,
            payments: vec![payment(Bytes::from_static(b"signed")); n],
        };

        // A single free slot cannot hold the next pair of consecutive nonces.
        let batches = groups(vec![
            offer(16),
            offer(MAX_BATCH - 17),
            offer(2),
            offer(MAX_BATCH - 2),
        ]);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0], [offer(16), offer(MAX_BATCH - 17)]);
        assert_eq!(batches[1], [offer(2), offer(MAX_BATCH - 2)]);
    }

    #[test]
    fn batch_replies_defer_only_the_refused_wallet_suffix() {
        let a = Address::repeat_byte(1);
        let raw = |i| Bytes::from(vec![i]);
        let b = Address::repeat_byte(2);
        let source = [
            (a, raw(0)),
            (b, raw(1)),
            (b, raw(2)),
            (a, raw(3)),
            (a, raw(4)),
            (b, raw(5)),
        ];
        let mut window = window(source, 0, 3, 3);
        let first = Batch::new(window.release(std::iter::empty()));
        first.replies.apply(vec![true; 3], &mut window);

        // Retire B's first two payments and submit A's next two behind A0.
        let second = Batch::new(window.release([(&b, &raw(1)), (&b, &raw(2))].into_iter()));
        assert_eq!(signed_bytes(&second.payments), [raw(3), raw(4)]);
        let ok = || Ok(B256::ZERO);
        let stale = || Err(commonware_evm::MempoolError::InvalidNonce);
        second
            .replies
            .apply(accepted(vec![ok(), stale()]), &mut window);
        assert!(window.release(std::iter::empty()).is_empty());

        // A receipt releases only A's refused tail, alongside the new B payment.
        let next = Batch::new(window.release([(&a, &raw(0))].into_iter()));
        assert_eq!(signed_bytes(&next.payments), [raw(4), raw(5)]);
    }

    #[test]
    fn receipts_can_retire_the_whole_prefix_during_admission() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let raw = |i| Bytes::from(vec![i]);
        let source = [(a, raw(1)), (a, raw(2)), (b, raw(3)), (a, raw(4))];
        let mut window = window(source, 0, 3, 3);

        // B's receipt lets the sender offer A4 behind A1 and A2.
        let first = window.release(std::iter::empty());
        assert_eq!(signed_bytes(&first[0].payments), [raw(1), raw(2)]);
        assert_eq!(signed_bytes(&first[1].payments), [raw(3)]);
        window.resolve(a, 0, 2, 0);
        window.resolve(b, 0, 1, 0);
        let extension = window.release([(&b, &raw(3))].into_iter());
        assert_eq!(extension[0].prior, 2);
        assert_eq!(signed_bytes(&extension[0].payments), [raw(4)]);

        // The receipts arrive before the refusal of A4. Only A4 remains.
        window.acknowledge([(&a, &raw(1)), (&a, &raw(2))].into_iter());
        window.resolve(a, 2, 1, 1);
        assert_eq!(
            window.release(std::iter::empty()),
            [Offer {
                sender: a,
                prior: 0,
                payments: vec![payment(raw(4))],
            }]
        );
        assert!(window.release(std::iter::empty()).is_empty());
        window.resolve(a, 0, 1, 0);
        window.acknowledge([(&a, &raw(4))].into_iter());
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
        let mut window = window(source, 0, 3, 3);
        let opened = window.release(std::iter::empty());
        assert_eq!(signed_bytes(&opened[0].payments), [raw(0), raw(1)]);
        assert_eq!(signed_bytes(&opened[1].payments), [raw(2)]);

        window.resolve(a, 0, 2, 0);
        window.resolve(b, 0, 1, 0);

        // A still has a pending payment. B has none after the next block.
        window.acknowledge([(&a, &raw(0))].into_iter());
        let next = window.release([(&b, &raw(2))].into_iter());
        assert_eq!(
            next,
            [
                Offer {
                    sender: a,
                    prior: 1,
                    payments: vec![payment(raw(3))]
                },
                Offer {
                    sender: b,
                    prior: 0,
                    payments: vec![payment(raw(4))]
                },
            ]
        );

        window.resolve(a, 1, 1, 0);
        window.resolve(b, 0, 1, 0);

        // Receipt processing is independent of the number of refills.
        window.acknowledge([(&a, &raw(1)), (&b, &raw(4))].into_iter());
        assert!(window.release([(&a, &raw(3))].into_iter()).is_empty());
        assert!(window.drained());
    }

    #[test]
    fn a_receipt_can_make_room_for_another_request_from_the_same_wallet() {
        let a = Address::repeat_byte(1);
        let raw = |i| Bytes::from(vec![i]);
        let source = (0..4).map(|i| (a, raw(i)));
        let mut window = window(source, 0, 2, 2);
        let initial = window.release(std::iter::empty());
        assert_eq!(signed_bytes(&initial[0].payments), [raw(0), raw(1)]);

        window.resolve(a, 0, 2, 0);

        // Leave the second request pending and submit only the new tail.
        let extend = window.release([(&a, &raw(0))].into_iter());
        assert_eq!(extend.len(), 1);
        assert_eq!(extend[0].prior, 1);
        window.resolve(a, 1, 1, 0);
        assert_eq!(signed_bytes(&extend[0].payments), [raw(2)]);

        // One block can consume the entire prefix. Its two receipts
        // release the remaining request only once.
        let next = window.release([(&a, &raw(1)), (&a, &raw(2))].into_iter());
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].prior, 0);
        assert_eq!(signed_bytes(&next[0].payments), [raw(3)]);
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
        let profile = Activity::load(Workload::Clob, &rows, 3, None);
        assert_eq!((profile.wallets, profile.markets, profile.count), (2, 2, 3));
        Workload::Clob.install(&mut alloc, 2, Some(&profile));
        let mut db = PreloadedDb::from_genesis_alloc(
            &build_genesis_alloc(&alloc, &[], &[]),
            Default::default(),
        );
        let pool = Mempool::with_rules(
            MempoolConfig::default(),
            DEFAULT_CHAIN_ID,
            commonware_evm::Fork {
                state_gas_per_byte: STATE_GAS_PER_BYTE,
                ..Default::default()
            },
        );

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
