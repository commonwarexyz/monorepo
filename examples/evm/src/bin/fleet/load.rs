//! Keep one ordered queue per wallet. The validator reads the state for admission.
//!
//! ```text
//!     signed requests          applied receipts
//!            |                       |
//!            +------> window <-------+
//!                       |
//!             one offer per wallet
//!                       |
//!             +---------+--------+
//!             |                  |
//!           A1 A2 A3          B1 C1 D1
//!             |                  |
//!             +--> validator <---+
//! ```

use super::{
    activity::{Offer, Window},
    config::{Settings, secret, wallet},
    workload::Call,
};
use alloy_primitives::{Address, B256, Bytes, TxKind};
use commonware_evm::{
    MempoolError,
    rules::{AaAuthMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, TxAaNative, aa::wots::wallet::Wallet},
};
use commonware_parallel::Strategy;
use std::{collections::VecDeque, ops::Range};

pub const OPEN_GAS: u64 = 2_000_000;

pub const MAX_BATCH: usize = 4096;
pub const IN_FLIGHT: usize = 8;

pub fn prepare(
    config: &Settings,
    wallet_seed: &str,
    senders: &[Address],
    strategy: &impl Strategy,
) -> Window {
    let seed = secret(wallet_seed);
    if let Some(activity) = &config.activity {
        return activity.prepare(
            config.workload,
            &seed,
            senders,
            strategy,
            config.trusted_relay,
        );
    }

    // Give each disposable wallet to one worker for all its signatures.
    let queues = strategy.map_collect_vec(0..senders.len(), |index| {
        let wallet = wallet(&seed, index);
        assert_eq!(wallet.address(), senders[index]);
        (0..config.rounds)
            .map(|step| {
                // An earlier round outbids a later one, so every wallet gets a turn.
                prepare_payment(
                    &wallet,
                    config.workload.call(index as u64, step as u64),
                    step as u64,
                    (config.rounds - step) as u128,
                    config.trusted_relay,
                )
            })
            .collect::<VecDeque<_>>()
    });
    Window::uniform(senders, queues)
}

pub fn groups(offers: Vec<Offer>) -> Vec<Vec<Offer>> {
    // Keep a wallet's entire offer in one request. No two concurrent
    // submissions can depend on each other's acceptance.
    let mut groups = Vec::new();
    let mut group = Vec::new();
    let mut count = 0;
    for offer in offers {
        assert!((1..=MAX_BATCH).contains(&offer.payments.len()));
        if count + offer.payments.len() > MAX_BATCH {
            groups.push(std::mem::take(&mut group));
            count = 0;
        }
        count += offer.payments.len();
        group.push(offer);
    }
    if !group.is_empty() {
        groups.push(group);
    }
    groups
}

pub(super) struct Batch {
    pub(super) payments: Vec<Payment>,
    pub(super) replies: Replies,
}

pub(super) struct Replies(Vec<(Address, usize, Range<usize>)>);

impl Batch {
    // Each wallet occupies a contiguous range of the request and its reply.
    //
    //   request    A1 A2 A3 B1 C1 C2
    //   replies    0  1  2  3  4  5
    pub(super) fn new(group: Vec<Offer>) -> Self {
        let mut payments = Vec::with_capacity(group.iter().map(|offer| offer.payments.len()).sum());
        let mut ranges = Vec::with_capacity(group.len());
        for offer in group {
            let start = payments.len();
            payments.extend(offer.payments);
            ranges.push((offer.sender, offer.prior, start..payments.len()));
        }
        Self {
            payments,
            replies: Replies(ranges),
        }
    }
}

impl Replies {
    // Only a wallet with a prior submission can have a deferred suffix.
    pub fn apply(self, accepted: Vec<bool>, window: &mut Window) {
        assert_eq!(
            self.0.last().map_or(0, |(_, _, range)| range.end),
            accepted.len()
        );
        for (sender, prior, range) in self.0 {
            let verdicts = &accepted[range];
            let confirmed = verdicts.iter().take_while(|&&ok| ok).count();
            let refused = &verdicts[confirmed..];
            assert!(refused.iter().all(|&ok| !ok));
            window.resolve(sender, prior, verdicts.len(), refused.len());
        }
    }
}

pub fn accepted(results: Vec<Result<B256, MempoolError>>) -> Vec<bool> {
    results
        .into_iter()
        .map(|result| match result {
            Ok(_) => true,
            Err(MempoolError::InvalidNonce | MempoolError::InvalidTransaction(_)) => false,
            Err(err) => panic!("admission failed: {err}"),
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Payment {
    pub(super) raw: Bytes,
    pub(super) public: Option<Bytes>,
}

pub(super) fn prepare_payment(
    wallet: &Wallet,
    call: Call,
    nonce: u64,
    tip: u128,
    trusted_relay: bool,
) -> Payment {
    let raw = sign(wallet, call, nonce, tip);
    let public = (trusted_relay && nonce != 0).then(|| wallet.public_key_at(nonce));
    Payment { raw, public }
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
