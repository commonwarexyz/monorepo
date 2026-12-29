//! Canonical transaction receipts, exact Keccak-256 logs bloom, and Ethereum MPT receipt roots.

use alloy_consensus::{Eip658Value, Receipt, ReceiptEnvelope, ReceiptWithBloom};
use alloy_primitives::{B256, Bloom, Log, keccak256, logs_bloom};
use alloy_rlp::Encodable as _;

/// Canonical EIP-658 transaction receipt supporting standard Ethereum types (`0x00..=0x04`)
/// as well as native AA / post-quantum type `0x7a`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalReceipt {
    /// EIP-2718 transaction type byte (`0x00`..=`0x04`, or `0x7a`).
    pub tx_type: u8,
    /// Execution status (`true` = success, `false` = reverted/halted).
    pub status: bool,
    /// Cumulative block gas used after this transaction.
    pub cumulative_gas_used: u64,
    /// Exact Keccak-256 bloom of `logs`.
    pub logs_bloom: Bloom,
    /// Emitted EVM logs.
    pub logs: Vec<Log>,
}

impl CanonicalReceipt {
    /// Builds a [`CanonicalReceipt`] and computes its exact Keccak-256 logs bloom.
    pub fn new(tx_type: u8, status: bool, cumulative_gas_used: u64, logs: Vec<Log>) -> Self {
        let bloom = compute_logs_bloom(&logs);
        Self {
            tx_type,
            status,
            cumulative_gas_used,
            logs_bloom: bloom,
            logs,
        }
    }

    /// Computes the canonical EIP-2718 encoded bytes of this receipt.
    pub fn encoded_2718(&self) -> Vec<u8> {
        let inner = ReceiptWithBloom {
            receipt: Receipt {
                status: Eip658Value::Eip658(self.status),
                cumulative_gas_used: self.cumulative_gas_used,
                logs: self.logs.clone(),
            },
            logs_bloom: self.logs_bloom,
        };
        let mut out = Vec::new();
        if self.tx_type != 0 {
            out.push(self.tx_type);
        }
        inner.encode(&mut out);
        out
    }

    /// Computes the Keccak-256 hash of this receipt's canonical encoding.
    pub fn hash(&self) -> B256 {
        keccak256(self.encoded_2718())
    }

    /// Converts standard Ethereum receipts (`0x00..=0x04`) into `alloy_consensus::ReceiptEnvelope`.
    /// Returns `None` for custom transaction types such as `0x7a`.
    pub fn to_ethereum_envelope(&self) -> Option<ReceiptEnvelope> {
        let with_bloom = ReceiptWithBloom {
            receipt: Receipt {
                status: Eip658Value::Eip658(self.status),
                cumulative_gas_used: self.cumulative_gas_used,
                logs: self.logs.clone(),
            },
            logs_bloom: self.logs_bloom,
        };
        match self.tx_type {
            0x00 => Some(ReceiptEnvelope::Legacy(with_bloom)),
            0x01 => Some(ReceiptEnvelope::Eip2930(with_bloom)),
            0x02 => Some(ReceiptEnvelope::Eip1559(with_bloom)),
            0x03 => Some(ReceiptEnvelope::Eip4844(with_bloom)),
            0x04 => Some(ReceiptEnvelope::Eip7702(with_bloom)),
            _ => None,
        }
    }
}

/// Computes the exact Ethereum Keccak-256 logs bloom over `logs`.
pub fn compute_logs_bloom(logs: &[Log]) -> Bloom {
    if logs.is_empty() {
        return Bloom::ZERO;
    }
    logs_bloom(logs.iter())
}

/// Computes the block-level Keccak-256 logs bloom and canonical Ethereum ordered MPT receipts root.
pub fn compute_receipts_root(receipts: &[CanonicalReceipt]) -> (Bloom, B256) {
    let mut block_bloom = Bloom::ZERO;
    let mut encoded = Vec::with_capacity(receipts.len());
    for receipt in receipts {
        block_bloom.accrue_bloom(&receipt.logs_bloom);
        encoded.push(receipt.encoded_2718());
    }
    (
        block_bloom,
        alloy_trie::root::ordered_trie_root_encoded(&encoded),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, LogData};

    #[test]
    fn receipt_bloom_and_envelope_roundtrip() {
        let log = Log {
            address: Address::with_last_byte(0x42),
            data: LogData::new_unchecked(
                vec![B256::with_last_byte(0x01)],
                Bytes::from_static(b"hi"),
            ),
        };
        let receipt = CanonicalReceipt::new(0x02, true, 21_000, vec![log]);
        assert_ne!(receipt.logs_bloom, Bloom::ZERO);
        let env = receipt.to_ethereum_envelope().expect("eip1559");
        assert_eq!(*env.logs_bloom(), receipt.logs_bloom);
        assert_eq!(env.cumulative_gas_used(), 21_000);

        let aa_receipt = CanonicalReceipt::new(0x7a, true, 42_000, vec![]);
        assert!(aa_receipt.to_ethereum_envelope().is_none());
        assert_eq!(aa_receipt.encoded_2718()[0], 0x7a);
    }
}
