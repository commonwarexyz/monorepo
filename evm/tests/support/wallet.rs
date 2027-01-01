//! One full-access key signs every nonce in these test accounts.

use alloy_consensus::TxEip1559;
use alloy_primitives::Bytes;
use commonware_cryptography::Secret;
use commonware_evm_rules::{DEFAULT_CHAIN_ID, TxAaNative, aa::wots::wallet::Wallet};

pub fn wallet(seed: u8) -> Wallet {
    Wallet::native(&Secret::new([seed; 32]), DEFAULT_CHAIN_ID)
}

pub fn payment(wallet: &Wallet, tx: TxEip1559) -> TxAaNative {
    assert_eq!(tx.chain_id, DEFAULT_CHAIN_ID);
    wallet
        .payment(
            TxAaNative {
                chain_id: tx.chain_id,
                sender: wallet.address(),
                auth_mode: 0,
                nonce_key: 0,
                nonce: tx.nonce,
                max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
                max_fee_per_gas: tx.max_fee_per_gas,
                gas_limit: tx.gas_limit,
                to: tx.to,
                value: tx.value,
                data: tx.input,
                access_list: tx.access_list,
                access_mode: 0,
                bootstrap_spec: Bytes::new(),
                signers: Vec::new(),
            },
            1,
            tx.nonce,
            |_| true,
        )
        .unwrap()
}
