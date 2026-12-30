//! The order book holds one bid and ask per market. Each wallet represents one trader.
//! Every order emits a log, including orders that rest without a fill.

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, U256, address, hex};
use clap::ValueEnum;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_evm::{FinalizedBlock, GenesisAccount};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

const MARKETS: usize = 4096;
const BOOK: Address = address!("000000000000000000000000000000000000c10b");
// Runtime returned by clob_contract_initcode() in examples/evm/src/evm/clob.rs
// at a88a3e168f. The 12-byte constructor is omitted from the genesis allocation.
const RUNTIME: &[u8] = &hex!(
    "5f35805f5260081b806001176080528060021760a05260031760c052602035806020525f5160201b17600160"
    "401b1760e05260c05154604052606035806060528060801c610120526fffffffffffffffffffffffffffffff"
    "ff166101405260805f20610100525f6101605261012051610180526040356101015760805154806fffffffff"
    "ffffffffffffffffffffffff1680156100f3578160801c806101205190106100f15780610180526101405182"
    "81106100b85750815b80610160528083038260801b176080515580610140510380156100e657610120516080"
    "1b1760a051556100e8565b505b50505050610184565b505b505060605160a05155610184565b60a05154806f"
    "ffffffffffffffffffffffffffffffff16801561017a578160801c8061012051106101785780610180526101"
    "405182811061013f5750815b80610160528083038260801b1760a05155806101405103801561016d57610120"
    "5160801b176080515561016f565b505b50505050610184565b505b5050606051608051555b61016051610180"
    "51028060050261271090040160e05154806fffffffffffffffffffffffffffffffff1682016001016fffffff"
    "ffffffffffffffffffffffffff169060801c610160510160801b1760e051555060405160801c60010160801b"
    "610180511760c05155610100515f5163434c4f426040610160a361016051610120526040610100f3"
);

#[derive(Clone, Copy, Debug, ValueEnum, Serialize, Deserialize)]
pub enum Workload {
    Transfer,
    Clob,
}

pub struct Call {
    pub target: Address,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
    pub gas: u64,
}

// Spread the disjoint recipients over the account index. Sequential low
// addresses all share the same partition and translated key.
fn recipient(trader: u64) -> Address {
    let seed = 100_000 + 500_000 + trader;
    Address::from_slice(&Sha256::hash(&[&seed.to_le_bytes()]).as_ref()[12..])
}

impl Workload {
    pub fn install(self, alloc: &mut BTreeMap<Address, GenesisAccount>, traders: usize) -> Check {
        if matches!(self, Self::Transfer) {
            let balances: HashMap<_, _> = (0..traders)
                .map(|i| (recipient(i as u64), U256::ZERO))
                .collect();
            assert_eq!(balances.len(), traders);
            assert!(alloc.keys().all(|a| !balances.contains_key(a)));
            return Check::Transfers(balances);
        }
        assert!(
            alloc
                .insert(
                    BOOK,
                    GenesisAccount {
                        nonce: 1,
                        code: Bytes::from_static(RUNTIME),
                        ..Default::default()
                    }
                )
                .is_none()
        );
        Check::Orders {
            sequence: vec![0; MARKETS],
            filled: 0,
        }
    }

    pub fn amount(self) -> U256 {
        match self {
            Self::Transfer => U256::from(1_000_000_000),
            Self::Clob => U256::ZERO,
        }
    }

    pub fn call(self, trader: u64, step: u64) -> Call {
        if matches!(self, Self::Transfer) {
            return Call {
                target: recipient(trader),
                value: self.amount(),
                data: Bytes::new(),
                access_list: AccessList::default(),
                gas: 135_000,
            };
        }

        // The side alternates for each trader. Prices cross whenever the opposite side rests.
        let market = trader % MARKETS as u64 + 1;
        let buy = (trader + step) & 1 == 0;
        let price = if buy { 5_050u128 } else { 4_950 };
        let quantity = if step & 1 == 0 { 100u128 } else { 60 };
        let trader = trader + 1;
        let mut data = Vec::with_capacity(128);
        for field in [
            U256::from(market),
            U256::from(trader),
            U256::from(u8::from(buy)),
            (U256::from(price) << 128) | U256::from(quantity),
        ] {
            data.extend_from_slice(&field.to_be_bytes::<32>());
        }

        // Declare the bid, ask, sequence and trader position as ordinary EIP-2930 hints.
        let base = u128::from(market) << 8;
        let position = (1u128 << 64) | (u128::from(market) << 32) | u128::from(trader);
        let storage_keys = [base | 1, base | 2, base | 3, position]
            .into_iter()
            .map(|key| B256::from(U256::from(key)))
            .collect();
        Call {
            target: BOOK,
            value: self.amount(),
            data: data.into(),
            access_list: AccessList(vec![AccessListItem {
                address: BOOK,
                storage_keys,
            }]),
            gas: 200_000,
        }
    }
}

pub enum Check {
    Transfers(HashMap<Address, U256>),
    Orders { sequence: Vec<u64>, filled: u64 },
}

impl Check {
    pub fn applied(&mut self, block: &FinalizedBlock) -> u64 {
        let (sequence, filled) = match self {
            Self::Orders { sequence, filled } => (sequence, filled),
            Self::Transfers(balances) => {
                assert!(block.receipts.iter().all(|r| r.logs.is_empty()));
                let mut credited = U256::ZERO;
                for write in &block.diff.accounts {
                    if let Some(balance) = balances.get_mut(&write.address) {
                        assert!(write.exists && write.balance > *balance);
                        credited += write.balance - *balance;
                        *balance = write.balance;
                    }
                }
                assert_eq!(
                    credited,
                    Workload::Transfer.amount() * U256::from(block.transactions.len())
                );
                return 0;
            }
        };

        // Verify the event and the final sequence number for every market written in this block.
        let mut fills = 0;
        let mut changed = vec![false; MARKETS];
        for receipt in &block.receipts {
            let [log] = receipt.logs.as_slice() else {
                panic!("expected one order event")
            };
            assert_eq!(log.address, BOOK);
            let [topic, market, _] = log.data.topics() else {
                panic!("unexpected order topics")
            };
            assert_eq!(U256::from_be_bytes(topic.0), U256::from(0x434c4f42));
            let index = U256::from_be_bytes(market.0).to::<usize>() - 1;
            changed[index] = true;
            sequence[index] += 1;
            assert_eq!(log.data.data.len(), 64);
            let qty = U256::from_be_slice(&log.data.data[..32]);
            assert!(qty <= U256::from(100));
            fills += u64::from(!qty.is_zero());
        }
        for write in block.diff.storage.iter().filter(|w| w.address == BOOK) {
            let key = write.slot.to::<u128>();
            if key < (1u128 << 64) && key & 255 == 3 {
                let index = (key >> 8) as usize - 1;
                assert!(std::mem::take(&mut changed[index]));
                assert_eq!((write.value >> 128usize).to::<u64>(), sequence[index]);
            }
        }
        assert!(!changed.contains(&true));
        *filled += fills;
        fills
    }

    pub fn finish(&self, total: usize) {
        match self {
            Self::Transfers(balances) => {
                let expected = Workload::Transfer.amount() * U256::from(total / balances.len());
                assert!(balances.values().all(|&value| value == expected));
            }
            Self::Orders { sequence, filled } => {
                assert_eq!(sequence.iter().sum::<u64>(), total as u64);
                assert!(*filled > 0, "no orders crossed");
            }
        }
    }
}
